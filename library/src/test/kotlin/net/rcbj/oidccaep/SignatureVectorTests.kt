// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT
//
// Every JWS interop vector (src/test/resources/sig-interop-vectors, signed by iya-sts) through the SET receiver's
// public verification path, SSFReceiver.validateSet; the ID token path through StubOP with the library's own signers;
// and the allow-list checked against both.

package net.rcbj.oidccaep

import kotlinx.coroutines.runBlocking
import kotlinx.serialization.json.JsonObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import java.time.Instant

private const val VECTOR_ISSUER = "https://sts.example.test/realms/interop"
private const val VECTOR_AUDIENCE = "https://receiver.example.test/ssf"

/** An SSF transmitter that serves only its metadata and a fixed JWKS. */
private class VectorTransmitter(private val jwks: JsonObject) : HttpTransport {
    override suspend fun send(request: HttpRequest, timeoutSeconds: Double): HttpResponse {
        val url = request.url.toString()
        val body = when {
            url.contains("/.well-known/ssf-configuration") -> jsonObjectOf(
                "issuer" to VECTOR_ISSUER, "jwks_uri" to "$VECTOR_ISSUER/ssf/jwks",
                "delivery_methods_supported" to listOf(Delivery.POLL))
            url == "$VECTOR_ISSUER/ssf/jwks" -> jwks
            else -> return HttpResponse(request.url, 404)
        }
        return HttpResponse(request.url, 200, mapOf("content-type" to "application/json"), body.jsonBytes())
    }
}

class SignatureVectorTests {
    private fun resource(path: String): ByteArray =
        javaClass.classLoader!!.getResourceAsStream("sig-interop-vectors/$path")?.use { it.readBytes() } ?: error("missing vector $path")

    private fun vector(file: String): JsonObject = parseJson(resource(file)) as JsonObject

    private val jwsVectors: List<JsonObject> by lazy {
        (parseJson(resource("index.json")) as JsonObject)["vectors"].arrayValue!!.mapNotNull { it.objectValue }
            .filter { it.string("kind") == "jws" }
    }

    /** Validates [token] as a SET from a transmitter publishing [jwks], at the vectors' fixed time. */
    private suspend fun validate(token: String, jwks: JsonObject): List<SecurityEvent> {
        val receiver = SSFReceiver(SSFReceiverConfiguration(
            transmitterIssuer = VECTOR_ISSUER, audience = listOf(VECTOR_AUDIENCE), transport = VectorTransmitter(jwks),
            onEventReceived = null, now = { Instant.parse("2026-12-12T00:01:00Z") }))
        return receiver.validateSet(token)
    }

    /** Runs every JWS vector and returns the algorithms that had a valid vector verify. */
    private fun runVectors(): Set<String> = runBlocking {
        val passed = mutableSetOf<String>()
        val failures = mutableListOf<String>()
        for (entry in jwsVectors) {
            val file = entry.string("file")!!
            val v = vector(file)
            val alg = v.string("alg")!!
            val token = v.string("token")!!
            val jwks = v["jwks"].objectValue!!
            val valid = v.string("expect") == "valid"
            try {
                val events = validate(token, jwks)
                if (alg !in asymmetricJWSAlgorithms) failures += "$file: $alg is not on the allow-list but verified"
                else if (!valid) failures += "$file: an invalid vector verified"
                else if (events.size != 1 || events[0].type != CAEP.SESSION_REVOKED) failures += "$file: unexpected events $events"
                else passed += alg
            } catch (e: OIDCError) {
                // A bad signature, and an algorithm a public client does not accept (HS*), are the receiver's invalid_key.
                if (valid && alg in asymmetricJWSAlgorithms) failures += "$file: valid vector refused: ${e.message}"
                else if (e.code != "invalid_key") failures += "$file: refused with ${e.code} (${e.message}), expected invalid_key"
            }
        }
        if (failures.isNotEmpty()) fail(failures.joinToString("\n"))
        passed
    }

    @Test fun testEveryJWSVectorThroughTheSETReceiver() {
        val passed = runVectors()
        assertTrue(jwsVectors.size >= 140)
        // Ed25519 and Ed448 are both EdDSA; the vectors for each verified.
        assertTrue("EdDSA" in passed)
    }

    /** The allow-list holds nothing the suite does not prove: each algorithm has a valid iya-sts vector that verified. */
    @Test fun testEveryAllowListedAlgorithmHasAPassingVector() {
        val passed = runVectors()
        // iya-sts never emits RFC 9864's "Ed25519" in a JWS (SPEC section 1), so there is no vector for it: the round
        // trip in testEveryAllowListedAlgorithmVerifiesAnIDTokenAndASET is its proof.
        val missing = asymmetricJWSAlgorithms.filter { it !in passed && it != "Ed25519" }
        assertTrue("allow-listed without a passing vector: $missing", missing.isEmpty())
        assertEquals(asymmetricJWSAlgorithms, supportedIDTokenAlgorithms)
        assertTrue(asymmetricJWSAlgorithms.none { it.startsWith("HS") })
    }

    @Test fun testBothEdDSACurvesUnderOneJWKSTheKeyChoosesTheCurve() = runBlocking {
        val ed25519 = vector("jws/EdDSA-ed25519.json")
        val ed448 = vector("jws/EdDSA-ed448.json")
        val keys = ed25519["jwks"]!!.objectValue!!["keys"].arrayValue!! + ed448["jwks"]!!.objectValue!!["keys"].arrayValue!!
        val jwks = jsonObjectOf("keys" to keys)
        assertEquals(1, validate(ed25519.string("token")!!, jwks).size)
        assertEquals(1, validate(ed448.string("token")!!, jwks).size)
    }

    @Test fun testCrvMustMatchTheKeyActuallyUsed() = runBlocking {
        val ed448 = vector("jws/EdDSA-ed448.json")
        val key = ed448["jwks"]!!.objectValue!!["keys"].arrayValue!![0].objectValue!!
        // The Ed448 key labelled Ed25519: refused (wrong length for the curve), never verified as the other curve.
        assertThrowsCode("invalid_key") { validate(ed448.string("token")!!, jsonObjectOf("keys" to listOf(key.with("crv", "Ed25519")))) }
        // RFC 9864's Ed25519 is the Ed25519 curve alone: an Ed448 key under it is not a candidate.
        val k = VerificationKey(key)
        val jws = CompactJWS(ed448.string("token")!!)
        assertTrue(k.verify("EdDSA", jws.signature, jws.signingInput))
        assertFalse(k.verify("Ed25519", jws.signature, jws.signingInput))
        assertFalse(jwkIsUsableFor(key.with("alg", null), "Ed25519"))
    }

    @Test fun testAnAKPKeyIsBoundToItsAlgorithm() = runBlocking {
        val v = vector("jws/ML-DSA-44.json")
        val key = v["jwks"]!!.objectValue!!["keys"].arrayValue!![0].objectValue!!
        for (other in listOf(key.with("alg", "ML-DSA-65"), key.with("alg", null))) {
            assertThrowsCode("invalid_key") { validate(v.string("token")!!, jsonObjectOf("keys" to listOf(other))) }
        }
        val jws = CompactJWS(v.string("token")!!)
        assertFalse(VerificationKey(key).verify("ML-DSA-65", jws.signature, jws.signingInput))
        assertTrue(VerificationKey(key).verify("ML-DSA-44", jws.signature, jws.signingInput))
    }

    @Test fun testCompositeMessageRepresentativeMatchesTheVectors() {
        var checked = 0
        for (entry in jwsVectors.filter { it.string("expect") == "valid" }) {
            val v = vector(entry.string("file")!!)
            val hex = v["composite"]?.objectValue?.string("message_representative_hex") ?: continue
            val c = Composite.of(v.string("alg")!!)!!
            val jws = CompactJWS(v.string("token")!!)
            assertEquals(entry.string("file"), hex, c.messageRepresentative(jws.signingInput).joinToString("") { "%02x".format(it) })
            checked++
        }
        assertTrue(checked >= 11)
    }

    @Test fun testDERSignatureParsing() {
        assertEquals(java.math.BigInteger.ONE to java.math.BigInteger.TWO, parseDERSignature(byteArrayOf(0x30, 6, 2, 1, 1, 2, 1, 2)))
        assertEquals(null, parseDERSignature(byteArrayOf(0x30, 6, 2, 1, 1, 2, 1, 2, 0))) // trailing octet
        assertEquals(null, parseDERSignature(byteArrayOf(0x30, 6, 2, 1, 1, 2, 1, -1))) // negative s
        assertEquals(null, parseDERSignature(ByteArray(64)))
    }

    /**
     * Every allow-listed algorithm beyond RSA (which the RS and PS vectors cover) signs an ID token, verified through
     * sign-in, and a SET, verified by the receiver, with keys the suite makes itself.
     */
    @Test fun testEveryAllowListedAlgorithmVerifiesAnIDTokenAndASET() = runBlocking {
        for (alg in asymmetricJWSAlgorithms.filter { !it.startsWith("RS") && !it.startsWith("PS") }) {
            val op = StubOP()
            val signer: JWSSigner = if (alg in listOf("ES256", "ES384", "ES512")) SoftwareECSigner.generate(alg) else testSigner(alg)
            op.signer = signer
            op.idTokenAlg = alg
            op.metadataOverrides = jsonObjectOf("id_token_signing_alg_values_supported" to listOf(alg))
            val client = makeClient(op)
            val ts = try { client.authorize(StubBrowser(op)).tokenSet } catch (e: Exception) { throw AssertionError("$alg: sign-in failed: $e", e) }
            assertEquals(alg, decodeProtectedHeader(ts.idToken!!).string("alg"))
            op.ssfSigner = signer
            val receiver = SSFReceiver(SSFReceiverConfiguration(transmitterIssuer = ISSUER, audience = listOf(CLIENT_ID), transport = op, onEventReceived = null))
            assertEquals(alg, 1, receiver.validateSet(op.makeSET(CAEP.SESSION_REVOKED)).size)
        }
    }

    @Test fun testCompositesAcceptBothECDSAEncodingsAndNeedBothHalves() = runBlocking {
        for (alg in listOf("ML-DSA-44-ES256", "ML-DSA-65-ES256", "ML-DSA-65-ES384", "ML-DSA-87-ES384")) {
            for (draft07 in listOf(true, false)) {
                val signer = TestCompositeSigner(alg, draft07)
                val input = "header.payload".encodeToByteArray()
                val sig = signer.sign(input)
                val key = VerificationKey(signer.publicJWK)
                assertTrue("$alg draft07=$draft07", key.verify(alg, sig, input))
                val trad = sig.copyOf().also { it[it.size - 1] = (it[it.size - 1].toInt() xor 1).toByte() }
                val ml = sig.copyOf().also { it[100] = (it[100].toInt() xor 1).toByte() }
                assertFalse(key.verify(alg, trad, input))
                assertFalse(key.verify(alg, ml, input))
            }
        }
    }

    /** at_hash per alg: every row of the table in SPEC.md's addendum, against a hash computed here independently. */
    @Test fun testAtHashUsesTheHashOfEveryRowOfTheTable() {
        val access = "access-token-value"
        val data = access.encodeToByteArray()
        fun half(d: ByteArray) = Base64URL.encode(d.copyOf(d.size / 2))
        val sha256 = half(java.security.MessageDigest.getInstance("SHA-256").digest(data))
        val sha384 = half(java.security.MessageDigest.getInstance("SHA-384").digest(data))
        val sha512 = half(java.security.MessageDigest.getInstance("SHA-512").digest(data))
        val shake = Base64URL.encode(ByteArray(114).also {
            org.bouncycastle.crypto.digests.SHAKEDigest(256).run { update(data, 0, data.size); doFinal(it, 0, 114) } }.copyOf(57))
        val table = listOf(
            listOf("RS256", "PS256", "ES256", "HS256", "ES256K") to sha256,
            listOf("RS384", "PS384", "ES384", "HS384") to sha384,
            listOf("RS512", "PS512", "ES512", "HS512") to sha512,
            listOf("EdDSA", "Ed25519") to sha512,
            listOf("ML-DSA-44") to sha256,
            listOf("ML-DSA-65") to sha384,
            listOf("ML-DSA-87") to sha512,
            listOf("SLH-DSA-SHA2-128s", "SLH-DSA-SHAKE-128s") to sha256,
            listOf("ML-DSA-44-ES256", "ML-DSA-65-ES256") to sha256,
            listOf("ML-DSA-65-ES384", "ML-DSA-87-ES384") to sha384,
            listOf("ML-DSA-44-Ed25519", "ML-DSA-65-Ed25519") to sha512,
            listOf("ML-DSA-87-Ed448") to shake,
            listOf("anything-else", "Ed448", "ESP256") to sha256,
        )
        for ((algs, expected) in table) for (alg in algs) assertEquals(alg, expected, tokenHash(access, alg))
        assertEquals(76, shake.length)
        // Every allow-listed algorithm is a row of its own, not the fallback.
        assertTrue(asymmetricJWSAlgorithms.all { a -> table.dropLast(1).any { a in it.first } })
    }
}
