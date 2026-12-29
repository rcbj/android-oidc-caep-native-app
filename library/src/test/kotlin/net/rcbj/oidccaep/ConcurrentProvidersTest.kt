// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT
//
// Both providers at once: threads released together by a barrier verify iya-sts's JWS vectors and decrypt JWEs, with
// Provider.STANDARD (Nimbus) and Provider.IYA algorithms interleaved, and every negative twin still refused.

package net.rcbj.oidccaep

import kotlinx.serialization.json.JsonObject
import org.junit.Assert.assertEquals
import org.junit.Test
import java.util.Collections
import java.util.concurrent.CyclicBarrier
import java.util.concurrent.TimeUnit

class ConcurrentProvidersTest {
    private fun resource(path: String): ByteArray =
        javaClass.classLoader!!.getResourceAsStream("sig-interop-vectors/$path")!!.use { it.readBytes() }

    private fun jws(file: String): Pair<JsonObject, String> {
        val v = parseJson(resource("jws/$file")) as JsonObject
        return v["jwks"].objectValue!!["keys"].arrayValue!![0].objectValue!! to v.string("token")!!
    }

    @Test fun testMixedProvidersInParallel() {
        // name, expected result, the work.
        val tasks = mutableListOf<Triple<String, Boolean, () -> Boolean>>()
        for (alg in listOf("RS256", "PS256", "ES256", "ES512", "ES256K", "EdDSA-ed25519", "EdDSA-ed448", "ML-DSA-65", "ML-DSA-44-ES256-draft07")) {
            for ((suffix, valid) in listOf("" to true, "--sig-flipped" to false)) {
                val (jwk, token) = jws("$alg$suffix.json")
                tasks += Triple("$alg$suffix", valid) {
                    VerificationKey(jwk).verify(com.nimbusds.jose.JWSObject.parse(token))
                }
            }
        }
        val all = JWEPolicy(jweKeyManagementAlgorithms.toSet(), jweContentEncryptionAlgorithms.toSet())
        for ((alg, enc) in listOf("RSA-OAEP-256" to "A256GCM", "ECDH-ES" to "A128CBC-HS256", "ECDH-ES+A256KW" to "A256GCM",
            "ML-KEM-768" to "A256GCM", "HPKE-10-KE" to "A256GCM", "HPKE-10" to null)) {
            val key = JWEDecryptionKey.generate(alg)
            val other = JWEDecryptionKey.generate(alg, kid = key.kid)
            val plaintext = "plaintext for $alg"
            val jwe = testEncryptJWE(plaintext.encodeToByteArray(), key.publicJWK, alg, enc)
            tasks += Triple("$alg decrypts", true) { decryptJWE(jwe, listOf(key), all).plaintext.decodeToString() == plaintext }
            tasks += Triple("$alg wrong key", false) {
                try {
                    decryptJWE(jwe, listOf(other), all)
                    true
                } catch (e: JOSEError.DecryptionFailed) {
                    false
                }
            }
        }
        val threads = 16
        val rounds = 5
        val barrier = CyclicBarrier(threads)
        val failures = Collections.synchronizedList(mutableListOf<String>())
        val workers = (0 until threads).map { t ->
            Thread {
                barrier.await(60, TimeUnit.SECONDS)
                repeat(rounds) { r ->
                    for (i in tasks.indices) {
                        val (name, expected, work) = tasks[(i + t * 7 + r) % tasks.size]
                        val got = try { work() } catch (e: Exception) { failures += "$name: $e"; continue }
                        if (got != expected) failures += "$name: expected $expected, got $got"
                    }
                }
            }.apply { start() }
        }
        workers.forEach { it.join(300_000) }
        assertEquals(emptyList<String>(), failures.toList())
    }
}
