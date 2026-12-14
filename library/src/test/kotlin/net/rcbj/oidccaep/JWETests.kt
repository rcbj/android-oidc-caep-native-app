// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT
//
// JWE decryption: every iya-sts outbound vector (src/test/resources/outbound-vectors/jwe) through decryptJWE, keys this
// library generates round-tripped through the test encryptor, the guard over the accepted algs and encs, and encrypted
// ID tokens and UserInfo responses through sign-in against StubOP.

package net.rcbj.oidccaep

import kotlinx.coroutines.runBlocking
import kotlinx.serialization.json.JsonObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import java.io.File

class JWETests {
    private val vectorDir: File by lazy { File(javaClass.classLoader!!.getResource("outbound-vectors/jwe")!!.toURI()) }
    private val vectors: List<Pair<String, JsonObject>> by lazy {
        vectorDir.listFiles()!!.filter { it.name.endsWith(".json") }.sortedBy { it.name }.map { it.name to (parseJson(it.readBytes()) as JsonObject) }
    }

    private fun hex(b: ByteArray) = b.joinToString("") { "%02x".format(it) }

    /** Decrypts one vector with its own key, CBC allowed, every alg/enc allowed. */
    private fun open(v: JsonObject): DecryptedJWE {
        val key = JWEDecryptionKey.fromJWK(v["recipient_private_jwk"].objectValue!!)
        return decryptJWE(v.string("jwe")!!, listOf(key), JWEPolicy(jweKeyManagementAlgorithms.toSet(), jweContentEncryptionAlgorithms.toSet()))
    }

    /** Runs every vector; returns the algs and encs that had a valid vector decrypt. */
    private fun runVectors(): Pair<Set<String>, Set<String>> {
        val algs = mutableSetOf<String>()
        val encs = mutableSetOf<String>()
        val failures = mutableListOf<String>()
        for ((file, v) in vectors) {
            val alg = v.string("alg")!!
            val enc = v.string("enc")
            val valid = v.string("expect") == "decrypts" || v["expect_by_mode"] != null
            try {
                val out = open(v)
                if (!valid) { failures += "$file: a wrong-key vector decrypted"; continue }
                if (out.plaintext.decodeToString() != v.string("plaintext")) { failures += "$file: wrong plaintext"; continue }
                algs += alg
                enc?.let { encs += it }
            } catch (e: JOSEError.DecryptionFailed) {
                if (valid) failures += "$file: valid vector refused: $e"
                else if (e.message != "decryption operation failed") failures += "$file: not the uniform error: ${e.message}"
            } catch (e: Exception) {
                failures += "$file: ${if (valid) "valid vector refused" else "a wrong-key vector failed with a non-uniform error"}: $e"
            }
        }
        if (failures.isNotEmpty()) fail(failures.joinToString("\n"))
        return algs to encs
    }

    @Test fun testEveryJWEVectorDecryptsAndEveryWrongKeyTwinFailsUniformly() {
        runVectors()
        assertTrue(vectors.size >= 132)
    }

    /** The guard: every alg and enc this library accepts has a passing iya-sts vector. */
    @Test fun testEveryAcceptedAlgAndEncHasAPassingVector() {
        val (algs, encs) = runVectors()
        assertEquals(emptyList<String>(), jweKeyManagementAlgorithms.filter { it !in algs })
        assertEquals(emptyList<String>(), jweContentEncryptionAlgorithms.filter { it !in encs })
    }

    /** Each key loaded from a vector's private JWK makes exactly the vector's public key (seed expansion, hybrids included). */
    @Test fun testPrivateKeysMakeThePublishedPublicKeys() {
        for ((file, v) in vectors.filter { !it.first.contains("--wrong-key") }) {
            val pub = v["recipient_public_jwk"].objectValue!!
            val key = JWEDecryptionKey.fromJWK(v["recipient_private_jwk"].objectValue!!)
            for (m in listOf("pub", "x", "y", "n", "e", "crv", "kty", "alg", "kid")) assertEquals("$file $m", pub.string(m), key.publicJWK.string(m))
            assertEquals("$file use", "enc", key.publicJWK.string("use"))
            assertTrue(file, key.publicJWK["priv"] == null && key.publicJWK["d"] == null)
        }
    }

    /** OUTBOUND_SPEC section 8.2 byte for byte: the KMAC256 input and output the vectors record. */
    @Test fun testMLKEMKDFMatchesTheVectorIntermediates() {
        var checked = 0
        for ((file, v) in vectors) {
            val i = v["intermediate"]?.objectValue ?: continue
            if (file.contains("--wrong-key")) continue
            val ss = i.string("kem_shared_secret_hex")!!.chunked(2).map { it.toInt(16).toByte() }.toByteArray()
            val alg = v.string("alg")!!
            val id = if (alg.contains("+")) alg else v.string("enc")!!
            val out = mlkemKDF(ss, id, i["kmac_output_octets"]!!.longValue!!.toInt())
            assertEquals(file, i.string("derived_key_hex"), hex(out))
            checked++
        }
        assertEquals(24, checked)
    }

    @Test fun testCBCNeedsTheOptIn() {
        val (file, v) = vectors.first { it.first == "ML-KEM-768__A128CBC-HS256.json" }
        val key = JWEDecryptionKey.fromJWK(v["recipient_private_jwk"].objectValue!!)
        try {
            decryptJWE(v.string("jwe")!!, listOf(key), JOSEPolicyDefault(v.string("alg")!!))
            fail("$file: CBC decrypted without the opt-in")
        } catch (e: JOSEError.AlgNotAllowed) {
        }
    }

    private fun JOSEPolicyDefault(alg: String) = JWEDecryptionOptions(emptyList()).policy(alg, null)

    @Test fun testTheNestedIDTokenVerifiesWithItsSigner() {
        val v = vectors.first { it.first == "HPKE-10-KE__A256GCM--nested-id-token.json" }.second
        val inner = open(v).plaintext.decodeToString()
        val jws = CompactJWS(inner)
        assertEquals("ML-DSA-65", jws.alg)
        assertTrue(VerificationKey(v["as_signing_jwk"].objectValue!!).verify("ML-DSA-65", jws.signature, jws.signingInput))
    }

    @Test fun testHeaderPolicy() {
        val v = vectors.first { it.first == "ML-KEM-768__A256GCM.json" }.second
        val key = JWEDecryptionKey.fromJWK(v["recipient_private_jwk"].objectValue!!)
        val jwe = v.string("jwe")!!
        // Another registered alg, or another registered enc: refused before any key is used.
        try { decryptJWE(jwe, listOf(key), JWEPolicy(setOf("ML-KEM-1024"), setOf("A256GCM"))); fail() } catch (e: JOSEError.AlgNotAllowed) {}
        try { decryptJWE(jwe, listOf(key), JWEPolicy(setOf("ML-KEM-768"), setOf("A128GCM"))); fail() } catch (e: JOSEError.AlgNotAllowed) {}
        // zip and crit are refused.
        val parts = jwe.split(".").toMutableList()
        for (extra in listOf("zip" to "DEF", "crit" to listOf("x"))) {
            val h = (parseJson(Base64URL.decode(parts[0])!!) as JsonObject).with(extra.first, extra.second)
            val forged = (listOf(Base64URL.encode(h.jsonBytes())) + parts.drop(1)).joinToString(".")
            try { decryptJWE(forged, listOf(key), JWEPolicy(setOf("ML-KEM-768"), setOf("A256GCM"))); fail(extra.first) } catch (e: JOSEError.NotSupported) {}
        }
        // A tampered header fails like a wrong key: the header is the AAD.
        val h = (parseJson(Base64URL.decode(parts[0])!!) as JsonObject).with("typ", "JOSE")
        val tampered = (listOf(Base64URL.encode(h.jsonBytes())) + parts.drop(1)).joinToString(".")
        try { decryptJWE(tampered, listOf(key), JWEPolicy(setOf("ML-KEM-768"), setOf("A256GCM"))); fail() } catch (e: JOSEError.DecryptionFailed) {}
        // No key for the alg.
        try { decryptJWE(jwe, emptyList(), JWEPolicy(setOf("ML-KEM-768"), setOf("A256GCM"))); fail() } catch (e: JOSEError.NoMatchingKey) {}
    }

    /** Keys this library generates, for every alg (and every enc on a direct and a key-wrapping alg), round-tripped. */
    @Test fun testGeneratedKeysForEveryAlgDecrypt() {
        val plaintext = "header.payload.signature".encodeToByteArray()
        val all = JWEPolicy(jweKeyManagementAlgorithms.toSet(), jweContentEncryptionAlgorithms.toSet())
        for (alg in jweKeyManagementAlgorithms) {
            val integrated = HPKESuite.of(alg)?.second == false
            val encs = when {
                integrated -> listOf(null)
                alg in listOf("ML-KEM-768", "ECDH-ES", "ML-KEM-768+A192KW", "ECDH-ES+A256KW", "HPKE-10-KE", "RSA-OAEP-256") -> jweContentEncryptionAlgorithms
                else -> listOf("A256GCM")
            }
            val curves = if (alg.startsWith("ECDH-ES")) listOf("P-256", "P-384", "P-521") else listOf("P-256")
            for (curve in curves) {
                val key = JWEDecryptionKey.generate(alg, curve = curve)
                // The key survives its private JWK.
                val again = JWEDecryptionKey.fromJWK(key.privateJWK)
                assertEquals(alg, key.publicJWK, again.publicJWK)
                for (enc in encs) {
                    val jwe = testEncryptJWE(plaintext, key.publicJWK, alg, enc)
                    val out = try { decryptJWE(jwe, listOf(again), all) } catch (e: Exception) { throw AssertionError("$alg $enc $curve: $e", e) }
                    assertEquals("$alg $enc", plaintext.decodeToString(), out.plaintext.decodeToString())
                    // Another key of the same alg: the uniform failure.
                    try {
                        decryptJWE(jwe, listOf(JWEDecryptionKey.generate(alg, kid = key.kid, curve = curve)), all)
                        fail("$alg $enc decrypted with another key")
                    } catch (e: JOSEError.DecryptionFailed) {}
                }
            }
        }
    }

    @Test fun testKeysAreBoundToTheirAlgAndRefuseBadInput() = runBlocking {
        val k = JWEDecryptionKey.generate("ML-KEM-768")
        assertTrue(k.canDecrypt("ML-KEM-768"))
        assertTrue(!k.canDecrypt("ML-KEM-768+A192KW") && !k.canDecrypt("HPKE-15"))
        val ec = JWEDecryptionKey.generate("ECDH-ES")
        assertTrue(ec.canDecrypt("ECDH-ES+A128KW") && !ec.canDecrypt("HPKE-0"))
        assertEquals(null, ec.publicJWK.string("alg"))
        assertEquals("ML-KEM-768", k.publicJWK.string("alg"))
        assertThrowsCode("invalid_argument") { JWEDecryptionKey.generate("RSA1_5") }
        assertThrowsCode("invalid_argument") { JWEDecryptionKey.fromJWK(k.privateJWK.with("use", "sig")) }
        assertThrowsCode("invalid_argument") { JWEDecryptionKey.fromJWK(k.privateJWK.with("pub", JWEDecryptionKey.generate("ML-KEM-768").publicJWK.string("pub"))) }
        // A 1024-bit RSA key is refused.
        val small = java.security.KeyPairGenerator.getInstance("RSA").apply { initialize(1024) }.generateKeyPair().private as java.security.interfaces.RSAPrivateCrtKey
        fun b(v: java.math.BigInteger) = Base64URL.encode(v.toByteArray().let { if (it[0] == 0.toByte()) it.copyOfRange(1, it.size) else it })
        assertThrowsCode("invalid_argument") {
            JWEDecryptionKey.fromJWK(jsonObjectOf("kty" to "RSA", "n" to b(small.modulus), "e" to b(small.publicExponent), "d" to b(small.privateExponent),
                "p" to b(small.primeP), "q" to b(small.primeQ), "dp" to b(small.primeExponentP), "dq" to b(small.primeExponentQ), "qi" to b(small.crtCoefficient)))
        }
        // loadOrCreate keeps the key.
        val store = MemoryTokenStore()
        val first = JWEDecryptionKey.loadOrCreate(store, "HPKE-10")
        assertEquals(first.publicJWK, JWEDecryptionKey.loadOrCreate(store, "HPKE-10").publicJWK)
    }

    // MARK: - Through the client

    private fun encryptedClient(op: StubOP, key: JWEDecryptionKey, alg: String, enc: String?, userinfo: Boolean = false) = runBlocking {
        makeClient(op) {
            it.copy(encryption = JWEDecryptionOptions(listOf(key), idTokenEncryptedResponseAlg = alg, idTokenEncryptedResponseEnc = enc,
                userinfoEncryptedResponseAlg = if (userinfo) alg else null, userinfoEncryptedResponseEnc = if (userinfo) enc else null))
        }
    }

    @Test fun testSignInWithEncryptedIDTokensAndUserInfo() = runBlocking {
        for ((alg, enc) in listOf("ML-KEM-768" to "A256GCM", "HPKE-10" to null, "HPKE-10-KE" to "A256GCM", "ECDH-ES+A256KW" to "A128GCM", "RSA-OAEP-256" to null)) {
            val op = StubOP()
            val key = JWEDecryptionKey.generate(alg)
            op.encryptIDToken = { testEncryptJWE(it.encodeToByteArray(), key.publicJWK, alg, enc ?: if (HPKESuite.of(alg)?.second == false) null else "A256GCM", cty = "JWT") }
            op.userinfoJWT = { testEncryptJWE(it.encodeToByteArray(), key.publicJWK, alg, enc ?: if (HPKESuite.of(alg)?.second == false) null else "A256GCM", cty = "JWT") }
            val client = encryptedClient(op, key, alg, enc, userinfo = true)
            val ts = client.authorize(StubBrowser(op)).tokenSet
            // The token set keeps the signed ID token.
            assertEquals("$alg", 3, ts.idToken!!.split(".").size)
            assertEquals("user-1", ts.claims?.string("sub"))
            assertEquals("Alice Example", client.userinfo(ts).string("name"))
            // A refresh with an encrypted ID token works the same way.
            val refreshed = client.refresh(ts)
            assertEquals(3, refreshed.idToken!!.split(".").size)
            assertTrue(client.securityFeatures.idToken.contains("encrypted $alg"))
        }
    }

    @Test fun testEncryptionDowngradesAndUnsignedContentAreRefused() = runBlocking {
        val key = JWEDecryptionKey.generate("HPKE-15")
        // Registered for encryption, a plain signed ID token arrives.
        var op = StubOP()
        assertThrowsCode("invalid_id_token") { encryptedClient(op, key, "HPKE-15", null).authorize(StubBrowser(op)) }
        // An encrypted ID token for a client that registered none.
        op = StubOP()
        op.encryptIDToken = { testEncryptJWE(it.encodeToByteArray(), key.publicJWK, "HPKE-15", null) }
        assertThrowsCode("invalid_id_token") { makeClient(op).authorize(StubBrowser(op)) }
        // Encrypted, but the content is the bare claims (not a signed JWT).
        op = StubOP()
        op.encryptIDToken = { jws -> testEncryptJWE(CompactJWS(jws).payload, key.publicJWK, "HPKE-15", null) }
        assertThrowsCode("invalid_id_token") { encryptedClient(op, key, "HPKE-15", null).authorize(StubBrowser(op)) }
        // Encrypted to another key: the uniform failure, as invalid_id_token.
        op = StubOP()
        val other = JWEDecryptionKey.generate("HPKE-15")
        op.encryptIDToken = { testEncryptJWE(it.encodeToByteArray(), other.publicJWK, "HPKE-15", null) }
        val e = try { encryptedClient(op, key, "HPKE-15", null).authorize(StubBrowser(op)); null } catch (x: OIDCError) { x }
        assertEquals("invalid_id_token", e?.code)
        assertTrue(e!!.message.contains("decryption operation failed"))
        // UserInfo registered for encryption answered in plain JSON.
        op = StubOP()
        op.encryptIDToken = { testEncryptJWE(it.encodeToByteArray(), key.publicJWK, "HPKE-15", null) }
        val client = encryptedClient(op, key, "HPKE-15", null, userinfo = true)
        val ts = client.authorize(StubBrowser(op)).tokenSet
        assertThrowsCode("invalid_userinfo") { client.userinfo(ts) }
    }

    @Test fun testEncryptionSettingsAreChecked() = runBlocking {
        val op = StubOP()
        val key = JWEDecryptionKey.generate("ML-KEM-512")
        // No key for the alg; an unknown alg; CBC without the opt-in; an enc on integrated HPKE.
        assertThrowsCode("invalid_argument") { encryptedClient(op, key, "ML-KEM-768", null) }
        assertThrowsCode("invalid_argument") { encryptedClient(op, key, "RSA1_5", null) }
        assertThrowsCode("invalid_argument") { encryptedClient(op, key, "ML-KEM-512", "A128CBC-HS256") }
        assertThrowsCode("invalid_argument") { encryptedClient(op, JWEDecryptionKey.generate("HPKE-14"), "HPKE-14", "A256GCM") }
        // The provider's advertised list, when it has one, must name the alg.
        op.metadataOverrides = jsonObjectOf("id_token_encryption_alg_values_supported" to listOf("RSA-OAEP-256"))
        assertThrowsCode("encryption_not_supported") { encryptedClient(op, key, "ML-KEM-512", null) }
        op.metadataOverrides = jsonObjectOf("id_token_encryption_alg_values_supported" to listOf("ML-KEM-512"))
        encryptedClient(op, key, "ML-KEM-512", null)
        // CBC with the opt-in.
        clearDiscoveryCache()
        val o = OIDCClientOptions(clientID = CLIENT_ID, redirectURI = REDIRECT, idTokenSignedResponseAlg = op.idTokenAlg, transport = op,
            encryption = JWEDecryptionOptions(listOf(key), "ML-KEM-512", "A128CBC-HS256", allowCbc = true))
        OIDCClient.discover(java.net.URI("$ISSUER/.well-known/openid-configuration"), o)
        Unit
    }

    @Test fun testRegistrationMetadataNamesTheKeysAndAlgs() {
        val k1 = JWEDecryptionKey.generate("HPKE-10")
        val k2 = JWEDecryptionKey.generate("RSA-OAEP-256")
        val m = JWEDecryptionOptions(listOf(k1, k2), "HPKE-10", null, "RSA-OAEP-256", "A256GCM").registrationMetadata()
        assertEquals("HPKE-10", m.string("id_token_encrypted_response_alg"))
        assertEquals(null, m["id_token_encrypted_response_enc"])
        assertEquals("A256GCM", m.string("userinfo_encrypted_response_enc"))
        val keys = m["jwks"].objectValue!!["keys"].arrayValue!!.map { it.objectValue!! }
        assertEquals(listOf(k1.kid, k2.kid), keys.map { it.string("kid") })
        assertTrue(keys.all { it.string("use") == "enc" && it["d"] == null && it["priv"] == null && it["p"] == null })
    }
}
