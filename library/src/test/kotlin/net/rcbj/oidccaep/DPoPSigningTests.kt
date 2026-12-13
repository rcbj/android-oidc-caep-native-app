// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT
//
// What the library signs: DPoP proofs with every algorithm in dpopAlgorithms, verified with the library's own
// verifier and by StubOP through sign-in; key loading (JWK, PKCS #8) and what it refuses; the DPoP alg checks.
//
// With OUTBOUND_ARTIFACTS_DIR set, every proof made here is written there in the iya-sts harness input format
// (sig-interop-vectors OUTBOUND_SPEC.md section 11), for tools/sts-verify.mjs to run iya-sts's own DPoP verifier over.

package net.rcbj.oidccaep

import kotlinx.coroutines.runBlocking
import kotlinx.serialization.json.JsonObject
import org.bouncycastle.asn1.teletrust.TeleTrusTObjectIdentifiers
import org.bouncycastle.crypto.generators.ECKeyPairGenerator
import org.bouncycastle.crypto.params.ECKeyGenerationParameters
import org.bouncycastle.crypto.params.ECNamedDomainParameters
import org.bouncycastle.crypto.params.Ed25519PrivateKeyParameters
import org.bouncycastle.crypto.params.Ed448PrivateKeyParameters
import org.bouncycastle.crypto.params.MLDSAParameters
import org.bouncycastle.crypto.params.MLDSAPrivateKeyParameters
import org.bouncycastle.crypto.params.SLHDSAParameters
import org.bouncycastle.crypto.params.SLHDSAPrivateKeyParameters
import org.bouncycastle.crypto.params.X25519PrivateKeyParameters
import org.bouncycastle.crypto.util.PrivateKeyInfoFactory
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import java.io.File
import java.net.URI
import java.security.KeyPairGenerator
import java.security.SecureRandom
import java.security.spec.ECGenParameterSpec
import java.time.Instant

class DPoPSigningTests {
    private val tokenURL = URI("https://as.example.test/oauth2/token")
    private val now = Instant.ofEpochSecond(1_797_033_600)

    /** Writes a harness input file when OUTBOUND_ARTIFACTS_DIR is set. */
    private fun artifact(name: String, body: JsonObject) {
        val dir = System.getenv("OUTBOUND_ARTIFACTS_DIR")?.takeIf { it.isNotEmpty() } ?: return
        File(dir, "dpop").apply { mkdirs() }.resolve("$name.json").writeText(body.jsonString(pretty = true))
    }

    private fun verifyProof(proof: String, alg: String): JsonObject {
        val jws = CompactJWS(proof)
        assertEquals("dpop+jwt", jws.header.string("typ"))
        assertEquals(alg, jws.alg)
        val jwk = jws.header["jwk"].objectValue!!
        assertTrue("$alg: private members in the proof's jwk", listOf("d", "p", "q", "dp", "dq", "qi", "k", "priv").none { jwk[it] != null })
        assertTrue("$alg: proof does not verify", VerificationKey(jwk).verify(alg, jws.signature, jws.signingInput))
        if (jwk.string("kty") == "AKP") assertEquals(alg, jwk.string("alg"))
        return parseJsonObject(jws.payload)
    }

    /** Every offered algorithm signs a proof the library's own verifier accepts; each is written for the iya-sts harness. */
    @Test fun testEveryDPoPAlgorithmSignsAVerifiableProof() = runBlocking {
        assertEquals(signingAlgorithms, dpopAlgorithms)
        for (alg in dpopAlgorithms) {
            val key = DPoPKey.loadOrCreate(MemoryKeyStore(), alg)
            assertEquals(alg, key.alg)
            val proof = key.proof("POST", tokenURL, now = now)
            val claims = verifyProof(proof, alg)
            assertEquals("POST", claims.string("htm"))
            assertEquals(tokenURL.toString(), claims.string("htu"))
            assertEquals(jwkThumbprint(CompactJWS(proof).header["jwk"].objectValue!!), key.thumbprint)
            artifact(alg, jsonObjectOf("kind" to "dpop", "alg" to alg, "description" to "DPoP proof made by android-oidc-caep-native-app, $alg",
                "now" to now.epochSecond, "htm" to "POST", "htu" to tokenURL.toString(), "proof" to proof,
                // iya-sts in product mode accepts ES256K only where the realm lists it (OUTBOUND_SPEC section 2, rule 4).
                "expect" to (if (alg == "ES256K") null else "accepted"),
                "expect_by_mode" to (if (alg == "ES256K") jsonObjectOf("development" to "accepted", "product" to "refused") else null)))
            if (alg == "ML-DSA-65" || alg == "ES256") {
                val rs = URI("https://as.example.test/oauth2/userinfo")
                val withAth = key.proof("GET", rs, accessToken = "outbound-access-token-1", now = now)
                assertEquals(Base64URL.encode(sha256("outbound-access-token-1")), verifyProof(withAth, alg).string("ath"))
                artifact("$alg--with-ath", jsonObjectOf("kind" to "dpop", "alg" to alg, "now" to now.epochSecond, "htm" to "GET", "htu" to rs.toString(),
                    "access_token" to "outbound-access-token-1", "proof" to withAth, "expect" to "accepted"))
            }
        }
    }

    /** Every algorithm signs in through StubOP, which checks each proof and its key binding. */
    @Test fun testSignInWithEveryDPoPAlgorithm() = runBlocking {
        for (alg in dpopAlgorithms) {
            val op = StubOP()
            op.metadataOverrides = jsonObjectOf("dpop_signing_alg_values_supported" to dpopAlgorithms)
            val client = makeClient(op, dpop = false) { it.copy(dpop = DPoPOptions(alg = alg)) }
            assertEquals(alg, client.dpopKey!!.alg)
            val ts = try { client.authorize(StubBrowser(op)).tokenSet } catch (e: Exception) { throw AssertionError("$alg: $e", e) }
            assertTrue(alg, ts.isDPoPBound)
            assertEquals("user-1", client.userinfo(ts).string("sub"))
        }
    }

    /** iya-sts refuses an Ed448 DPoP key (rcbj/iya-sts#2708), so the library refuses to make that proof. */
    @Test fun testEd448IsRefusedForDPoPNamingTheIssue() = runBlocking {
        val e = try { DPoPKey(SoftwareSigner.generate("EdDSA", curve = "Ed448")); null } catch (x: OIDCError) { x }
        assertEquals("dpop_not_supported", e?.code)
        assertTrue(e!!.message.contains("iya-sts#2708"))
        // EdDSA from a store is Ed25519.
        assertEquals("Ed25519", DPoPKey.loadOrCreate(MemoryKeyStore(), "EdDSA").publicJWK.string("crv"))
        // RFC 9864's fully specified name is refused by iya-sts in JOSE, and is not a DPoP algorithm here.
        assertTrue("Ed25519" !in dpopAlgorithms)
    }

    @Test fun testTheDPoPAlgorithmIsCheckedAgainstTheKeyAndTheProvider() = runBlocking {
        val op = StubOP() // advertises ES256 only
        // Explicit alg the provider does not list.
        assertThrowsCode("dpop_not_supported") { makeClient(op, dpop = false) { it.copy(dpop = DPoPOptions(alg = "ML-DSA-65")) } }
        // A key that signs one alg, an option naming another.
        val key = DPoPKey(SoftwareSigner.generate("ES384"))
        assertThrowsCode("invalid_argument") { makeClient(op, dpop = false) { it.copy(dpop = DPoPOptions(alg = "ES256", key = key)) } }
        // A key whose alg the provider does not list.
        assertThrowsCode("dpop_not_supported") { makeClient(op, dpop = false) { it.copy(dpop = DPoPOptions(key = key)) } }
        // A store that cannot make the alg.
        val ksOnly = object : DPoPKeyStore by MemoryKeyStore() { override val supportedAlgorithms = listOf("ES384") }
        op.metadataOverrides = jsonObjectOf("dpop_signing_alg_values_supported" to listOf("ES256", "ES384"))
        assertThrowsCode("dpop_not_supported") { makeClient(op, dpop = false) { it.copy(dpop = DPoPOptions(keyStore = ksOnly, alg = "ES256")) } }
        // Default: the store's first algorithm the provider lists.
        assertEquals("ES384", makeClient(op, dpop = false) { it.copy(dpop = DPoPOptions(keyStore = ksOnly)) }.dpopKey!!.alg)
        // No advertised list: the explicit alg is used as is.
        op.metadataRemovals = setOf("dpop_signing_alg_values_supported")
        assertEquals("SLH-DSA-SHA2-128s", makeClient(op, dpop = false) { it.copy(dpop = DPoPOptions(alg = "SLH-DSA-SHA2-128s")) }.dpopKey!!.alg)
    }

    /** Every algorithm's key survives its private JWK: same public key, and its signatures verify. */
    @Test fun testPrivateJWKRoundTripForEveryAlgorithm() {
        val input = "header.payload".encodeToByteArray()
        for (alg in signingAlgorithms) {
            val signer = SoftwareSigner.generate(alg)
            val again = SoftwareSigner.fromJWK(signer.privateJWK, if (alg.startsWith("RS") || alg.startsWith("PS")) alg else null)
            assertEquals(alg, signer.publicJWK, again.publicJWK)
            assertEquals(alg, again.alg)
            assertTrue(alg, VerificationKey(signer.publicJWK).verify(alg, again.sign(input), input))
        }
    }

    /** The -03 private key forms of the ECDSA composites load, and sign in the -07 encoding. */
    @Test fun testCompositeKeysSignTheDraft07Encoding() {
        val input = "header.payload".encodeToByteArray()
        for (alg in listOf("ML-DSA-44-ES256", "ML-DSA-65-ES256", "ML-DSA-65-ES384", "ML-DSA-87-ES384")) {
            val s = SoftwareSigner.generate(alg)
            val c = Composite.of(alg)!!
            val pub = Base64URL.decode(s.publicJWK.string("pub")!!)!!
            assertEquals(alg, 2 * c.curve!!.fieldSize + 1, pub.size - c.mldsa.publicKeySize)
            assertEquals(0x04.toByte(), pub[c.mldsa.publicKeySize])
            val sig = s.sign(input)
            assertTrue(alg, parseDERSignature(sig.copyOfRange(c.mldsa.signatureSize, sig.size)) != null)
            // The -03 form: the ML-DSA seed and the bare scalar.
            val priv = Base64URL.decode(s.privateJWK.string("priv")!!)!!
            val d = org.bouncycastle.asn1.sec.ECPrivateKey.getInstance(org.bouncycastle.asn1.ASN1Sequence.getInstance(priv.copyOfRange(32, priv.size))).key
            val f = c.curve!!.fieldSize
            val raw = d.toByteArray().let { if (it.size > f) it.copyOfRange(it.size - f, it.size) else it }
            val bare = priv.copyOfRange(0, 32) + ByteArray(f - raw.size) + raw
            val from03 = SoftwareSigner.fromJWK(jsonObjectOf("kty" to "AKP", "alg" to alg, "priv" to Base64URL.encode(bare)))
            assertEquals(s.publicJWK, from03.publicJWK)
        }
    }

    @Test fun testPKCS8KeysLoadByOIDAndTheAlgorithmComesFromTheKey() {
        val input = "header.payload".encodeToByteArray()
        fun check(der: ByteArray, alg: String, requested: String? = null) {
            val s = SoftwareSigner.fromPKCS8(der, requested)
            assertEquals(alg, s.alg)
            assertTrue(alg, VerificationKey(s.publicJWK).verify(alg, s.sign(input), input))
        }
        val rsa = KeyPairGenerator.getInstance("RSA").apply { initialize(2048) }.generateKeyPair().private.encoded
        check(rsa, "RS256")
        for (a in listOf("RS384", "RS512", "PS256", "PS384", "PS512")) check(rsa, a, a)
        for ((curve, alg) in listOf("secp256r1" to "ES256", "secp384r1" to "ES384", "secp521r1" to "ES512")) {
            check(KeyPairGenerator.getInstance("EC").apply { initialize(ECGenParameterSpec(curve)) }.generateKeyPair().private.encoded, alg)
        }
        val random = SecureRandom()
        fun ecPKCS8(oid: org.bouncycastle.asn1.ASN1ObjectIdentifier): ByteArray {
            val domain = ECNamedDomainParameters.lookup(oid)
            return PrivateKeyInfoFactory.createPrivateKeyInfo(ECKeyPairGenerator().apply { init(ECKeyGenerationParameters(domain, random)) }.generateKeyPair().private).encoded
        }
        // secp256k1 is ES256K, never ES256 (the curve by its OID, not its size); brainpool is refused.
        check(ecPKCS8(org.bouncycastle.asn1.sec.SECObjectIdentifiers.secp256k1), "ES256K")
        runBlocking { assertThrowsCode("invalid_key") { SoftwareSigner.fromPKCS8(ecPKCS8(TeleTrusTObjectIdentifiers.brainpoolP256r1)) } }
        check(PrivateKeyInfoFactory.createPrivateKeyInfo(Ed25519PrivateKeyParameters(random)).encoded, "EdDSA")
        check(PrivateKeyInfoFactory.createPrivateKeyInfo(Ed448PrivateKeyParameters(random)).encoded, "EdDSA")
        for ((params, alg) in listOf(MLDSAParameters.ml_dsa_44 to "ML-DSA-44", MLDSAParameters.ml_dsa_65 to "ML-DSA-65", MLDSAParameters.ml_dsa_87 to "ML-DSA-87")) {
            val key = MLDSAPrivateKeyParameters(params, ByteArray(32).also(random::nextBytes))
            check(PrivateKeyInfoFactory.createPrivateKeyInfo(key).encoded, alg)
        }
        for ((params, alg) in listOf(SLHDSAParameters.sha2_128s to "SLH-DSA-SHA2-128s", SLHDSAParameters.shake_128s to "SLH-DSA-SHAKE-128s")) {
            val key = org.bouncycastle.crypto.generators.SLHDSAKeyPairGenerator().apply {
                init(org.bouncycastle.crypto.params.SLHDSAKeyGenerationParameters(random, params))
            }.generateKeyPair().private as SLHDSAPrivateKeyParameters
            check(PrivateKeyInfoFactory.createPrivateKeyInfo(key).encoded, alg)
        }
        // X25519 cannot sign.
        runBlocking { assertThrowsCode("invalid_key") { SoftwareSigner.fromPKCS8(PrivateKeyInfoFactory.createPrivateKeyInfo(X25519PrivateKeyParameters(random)).encoded) } }
    }

    @Test fun testUnusableKeysAndMismatchedAlgsAreRefused() = runBlocking {
        // RSA under 2048 bits.
        val small = KeyPairGenerator.getInstance("RSA").apply { initialize(1024) }.generateKeyPair().private.encoded
        assertThrowsCode("invalid_key") { SoftwareSigner.fromPKCS8(small) }
        // X25519 / X448 as a JWK.
        for (crv in listOf("X25519", "X448")) {
            assertThrowsCode("invalid_key") { SoftwareSigner.fromJWK(jsonObjectOf("kty" to "OKP", "crv" to crv, "d" to Base64URL.encode(ByteArray(if (crv == "X448") 56 else 32) { 1 }))) }
        }
        // An alg the key does not sign; an RSA alg on an EC key; an AKP key without alg; a pub that is not the priv's.
        val ec = SoftwareSigner.generate("ES256")
        assertThrowsCode("invalid_key") { SoftwareSigner.fromJWK(ec.privateJWK, "ES384") }
        assertThrowsCode("invalid_key") { SoftwareSigner.fromJWK(ec.privateJWK, "PS256") }
        val ml = SoftwareSigner.generate("ML-DSA-44")
        assertThrowsCode("invalid_key") { SoftwareSigner.fromJWK(ml.privateJWK.with("alg", null)) }
        assertThrowsCode("invalid_key") { SoftwareSigner.fromJWK(ml.privateJWK.with("pub", SoftwareSigner.generate("ML-DSA-44").publicJWK.string("pub"))) }
        assertThrowsCode("invalid_key") { SoftwareSigner.fromJWK(ml.privateJWK, "ML-DSA-65") }
        assertThrowsCode("invalid_argument") { SoftwareSigner.generate("HS256") }
        // RSA keys made here are 3072 bits.
        val rsa = SoftwareSigner.generate("PS256")
        assertEquals(384, Base64URL.decode(rsa.publicJWK.string("n")!!)!!.size)
    }

    @Test fun testSoftwareKeyStoreKeepsTheKeyAcrossInstances() = runBlocking {
        val tokens = MemoryTokenStore()
        val first = DPoPKey.loadOrCreate(SoftwareKeyStore(tokens), "ML-DSA-65")
        val second = DPoPKey.loadOrCreate(SoftwareKeyStore(tokens), "ML-DSA-65")
        assertEquals(first.thumbprint, second.thumbprint)
        // Asked for another algorithm, the store makes a new key in its place.
        val other = DPoPKey.loadOrCreate(SoftwareKeyStore(tokens), "ES256")
        assertNotEquals(first.thumbprint, other.thumbprint)
        assertEquals(null, SoftwareKeyStore(tokens).load("ML-DSA-65"))
        SoftwareKeyStore(tokens).delete()
        assertEquals(null, SoftwareKeyStore(tokens).load("ES256"))
        assertTrue(SoftwareKeyStore(tokens).isExtractable)
        assertEquals(dpopAlgorithms, SoftwareKeyStore(tokens).supportedAlgorithms)
    }

    /** The guard: every algorithm offered for signing has a passing sign+verify test (the tests above iterate this same list). */
    @Test fun testEveryOfferedSigningAlgorithmIsVerifiable() {
        val input = "guard".encodeToByteArray()
        val failures = signingAlgorithms.filter { alg ->
            val s = SoftwareSigner.generate(alg)
            !(alg in asymmetricJWSAlgorithms && VerificationKey(s.publicJWK).verify(alg, s.sign(input), input))
        }
        if (failures.isNotEmpty()) fail("offered for signing without a passing sign+verify: $failures")
    }
}
