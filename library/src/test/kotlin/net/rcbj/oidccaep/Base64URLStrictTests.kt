// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT
//
// Base64url segments are decoded strictly: a last character whose unused bits are not zero decodes to the same
// octets as the canonical one, and is refused in every segment of a JWS and a JWE, in JWK members, and on both the
// Provider.STANDARD (Nimbus) and Provider.IYA routes.

package net.rcbj.oidccaep

import kotlinx.coroutines.runBlocking
import kotlinx.serialization.json.JsonObject
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test

private const val ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"

/** The same octets with the last character's lowest unused bit set, or null when the last character has none. */
internal fun nonCanonical(segment: String): String? {
    if (segment.length % 4 == 0) return null
    val last = ALPHABET.indexOf(segment.last())
    return segment.dropLast(1) + ALPHABET[last + 1]
}

class Base64URLStrictTests {
    private fun resource(path: String): ByteArray =
        javaClass.classLoader!!.getResourceAsStream("sig-interop-vectors/$path")!!.use { it.readBytes() }

    private fun jwsVector(name: String): Pair<JsonObject, String> {
        val v = parseJson(resource("jws/$name.json")) as JsonObject
        return v["jwks"].objectValue!!["keys"].arrayValue!![0].objectValue!! to v.string("token")!!
    }

    private fun replacePart(token: String, index: Int, value: String): String =
        token.split(".").toMutableList().also { it[index] = value }.joinToString(".")

    @Test fun testTheDecoderIsStrictAndTheLaxDecodersAreNot() {
        assertArrayEquals(byteArrayOf(1, 2), Base64URL.decode("AQI"))
        assertNull(Base64URL.decode("AQJ"))
        assertArrayEquals(byteArrayOf(1), Base64URL.decode("AQ"))
        assertNull(Base64URL.decode("AR"))
        assertNull(Base64URL.decode("A Q I"))
        // The platform's and Nimbus's decoders give the same octets for the non-canonical form: the reason the
        // check is this library's own, on every route.
        assertArrayEquals(byteArrayOf(1, 2), java.util.Base64.getUrlDecoder().decode("AQJ"))
        assertArrayEquals(byteArrayOf(1, 2), com.nimbusds.jose.util.Base64URL("AQJ").decode())
    }

    /** The signature segment, for a Nimbus row and for iya rows, through the receiver and through the Nimbus route. */
    @Test fun testANonCanonicalJWSSegmentIsRefused() = runBlocking {
        // RS256 and PS256 vectors have no segment with unused bits (each a multiple of three octets): ES256 is the Nimbus row.
        for (name in listOf("ES256", "ES384", "EdDSA-ed25519", "ES256K", "ML-DSA-44")) {
            val (jwk, token) = jwsVector(name)
            assertTrue(name, VerificationKey(jwk).verify(com.nimbusds.jose.JWSObject.parse(token)))
            val parts = token.split(".")
            var tried = 0
            for (i in parts.indices) {
                val bad = nonCanonical(parts[i]) ?: continue
                tried++
                val forged = replacePart(token, i, bad)
                assertFalse("$name segment $i via Nimbus", VerificationKey(jwk).verify(com.nimbusds.jose.JWSObject.parse(forged)))
                try {
                    CompactJWS(forged)
                    fail("$name segment $i parsed")
                } catch (e: JOSEError.Invalid) {
                }
            }
            assertTrue("$name: no segment with unused bits", tried > 0)
        }
    }

    @Test fun testANonCanonicalJWKMemberIsRefused() {
        for (name in listOf("ES256", "EdDSA-ed25519", "ML-DSA-44")) {
            val (jwk, _) = jwsVector(name)
            val member = listOf("x", "pub", "y").first { jwk.string(it) != null && nonCanonical(jwk.string(it)!!) != null }
            try {
                VerificationKey(jwk.with(member, nonCanonical(jwk.string(member)!!)))
                fail("$name: non-canonical $member accepted")
            } catch (e: JOSEError.Invalid) {
            }
        }
    }

    /** Every JWE segment with unused bits, for Nimbus algs and iya algs, through decryptJWE and through the Nimbus route. */
    @Test fun testANonCanonicalJWESegmentIsRefused() {
        val all = JWEPolicy(jweKeyManagementAlgorithms.toSet(), jweContentEncryptionAlgorithms.toSet())
        for ((alg, enc) in listOf("RSA-OAEP-256" to "A256GCM", "ECDH-ES+A128KW" to "A128CBC-HS256", "ML-KEM-768+A192KW" to "A256GCM",
            "HPKE-10-KE" to "A128GCM", "HPKE-10" to null)) {
            val key = JWEDecryptionKey.generate(alg)
            // A plaintext length per run, so the ciphertext segment has unused bits.
            val jwe = testEncryptJWE("x".repeat(17).encodeToByteArray(), key.publicJWK, alg, enc)
            assertEquals(alg, "x".repeat(17), decryptJWE(jwe, listOf(key), all).plaintext.decodeToString())
            val parts = jwe.split(".")
            var tried = 0
            for (i in parts.indices) {
                val bad = nonCanonical(parts[i]) ?: continue
                tried++
                val forged = replacePart(jwe, i, bad)
                try {
                    decryptJWE(forged, listOf(key), all)
                    fail("$alg segment $i decrypted")
                } catch (e: JOSEError) {
                }
                if (enc != null) {
                    val nimbus = try { com.nimbusds.jose.JWEObject.parse(forged) } catch (e: Exception) { null }
                    if (nimbus != null) {
                        val header = parseJson(Base64URL.decode(parts[0])!!) as JsonObject
                        val opened = try {
                            nimbus.decrypt(net.rcbj.oidccaep.crypto.RoutedJWEDecrypter(key, header, java.security.SecureRandom()))
                            true
                        } catch (e: Exception) {
                            false
                        }
                        assertFalse("$alg segment $i decrypted via Nimbus", opened)
                    }
                }
            }
            assertTrue("$alg: no segment with unused bits", tried > 0)
            assertNotNull(jwe)
        }
    }
}
