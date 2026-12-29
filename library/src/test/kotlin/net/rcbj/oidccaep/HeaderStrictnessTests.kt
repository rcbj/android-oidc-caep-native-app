// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT
//
// Protected headers are read once, strictly, before a provider is chosen: a member named twice is refused for a JWS
// and for every JWE alg (Integrated HPKE included, which Nimbus does not parse), and the ECDH-ES `apu` and `apv` must
// be canonical base64url before they reach the Concat KDF.

package net.rcbj.oidccaep

import kotlinx.serialization.json.JsonObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test

class HeaderStrictnessTests {
    private fun withHeaderText(token: String, edit: (String) -> String): String {
        val parts = token.split(".").toMutableList()
        parts[0] = Base64URL.encode(edit(Base64URL.decode(parts[0])!!.decodeToString()).encodeToByteArray())
        return parts.joinToString(".")
    }

    @Test fun testDuplicateMembersAreFound() {
        assertFalse(hasDuplicateMembers("""{"alg":"ES256","kid":"a","epk":{"x":"1","y":"2"},"l":[{"a":1},{"a":2}]}"""))
        assertTrue(hasDuplicateMembers("""{"alg":"ES256","alg":"none"}"""))
        assertTrue(hasDuplicateMembers("""{"alg":"ES256","\u0061lg":"none"}"""))
        assertTrue(hasDuplicateMembers("""{"epk":{"x":"1","x":"2"}}"""))
        assertTrue(hasDuplicateMembers("""{"l":[{"a":1,"a":2}]}"""))
        assertFalse(hasDuplicateMembers("""{ "a" : "b\"c" , "b" : true }"""))
        assertFalse(hasDuplicateMembers("""{"a":[],"b":{},"c":[[1,2],{"d":null}],"e":-1.5e3}"""))
        assertFalse(hasDuplicateMembers(deep(MAX_HEADER_DEPTH - 1)))
        assertTrue(hasDuplicateMembers(deep(MAX_HEADER_DEPTH)))
        assertTrue(hasDuplicateMembers(deep(50_000)))
    }

    /** A header whose member holds [arrays] nested arrays: [depth] containers with the header object itself. */
    private fun deep(arrays: Int) = "{\"alg\":\"ES256\",\"a\":" + "[".repeat(arrays) + "]".repeat(arrays) + "}"

    /** Nesting deep enough to exhaust a recursive scanner is refused, as an invalid header, through both entry points. */
    @Test fun testADeeplyNestedHeaderIsRefused() {
        val header = Base64URL.encode(deep(50_000).encodeToByteArray())
        try {
            CompactJWS("$header.e30.AAAA")
            fail("JWS")
        } catch (e: JOSEError.Invalid) {
        }
        val jweHeader = Base64URL.encode(deep(50_000).replace("\"ES256\"", "\"ML-KEM-768\",\"enc\":\"A256GCM\"").encodeToByteArray())
        try {
            decryptJWE("$jweHeader.AAAA.AAAAAAAAAAAAAAAA.AAAA.AAAAAAAAAAAAAAAAAAAAAA", listOf(JWEDecryptionKey.generate("ML-KEM-768")),
                JWEPolicy(setOf("ML-KEM-768"), setOf("A256GCM")))
            fail("JWE")
        } catch (e: JOSEError.Invalid) {
        }
    }

    @Test fun testAJWSHeaderWithAMemberNamedTwiceIsRefused() {
        val v = parseJson(javaClass.classLoader!!.getResourceAsStream("sig-interop-vectors/jws/ES256.json")!!.readBytes()) as JsonObject
        val token = v.string("token")!!
        for (dup in listOf("\"alg\":\"ES384\",", "\"\\u0061lg\":\"ES384\",", "\"kid\":\"x\",\"kid\":\"y\",")) {
            val forged = withHeaderText(token) { it.replaceFirst("{", "{$dup") }
            try {
                CompactJWS(forged)
                fail(dup)
            } catch (e: JOSEError.Invalid) {
            }
        }
    }

    @Test fun testAJWEHeaderWithAMemberNamedTwiceIsRefusedForEveryRoute() {
        val all = JWEPolicy(jweKeyManagementAlgorithms.toSet(), jweContentEncryptionAlgorithms.toSet())
        for ((alg, enc) in listOf("HPKE-10" to null, "HPKE-0" to null, "HPKE-10-KE" to "A256GCM", "ML-KEM-768" to "A256GCM",
            "RSA-OAEP-256" to "A256GCM", "ECDH-ES" to "A128GCM")) {
            val key = JWEDecryptionKey.generate(alg)
            val jwe = testEncryptJWE("plaintext".encodeToByteArray(), key.publicJWK, alg, enc)
            assertEquals(alg, "plaintext", decryptJWE(jwe, listOf(key), all).plaintext.decodeToString())
            for (dup in listOf("\"alg\":\"$alg\",", "\"cty\":\"JWT\",\"cty\":\"JWT\",")) {
                val forged = withHeaderText(jwe) { it.replaceFirst("{", "{$dup") }
                try {
                    decryptJWE(forged, listOf(key), all)
                    fail("$alg $dup")
                } catch (e: JOSEError.Invalid) {
                }
            }
        }
    }

    @Test fun testECDHAPUAndAPVMustBeCanonical() {
        val key = JWEDecryptionKey.generate("ECDH-ES+A128KW")
        val jwe = testEncryptJWE("plaintext".encodeToByteArray(), key.publicJWK, "ECDH-ES+A128KW", "A128GCM")
        val parts = jwe.split(".")
        val json = parseJson(Base64URL.decode(parts[0])!!) as JsonObject
        for (party in listOf("apu", "apv")) {
            val bad = json.with(party, "AQJ")
            val header = com.nimbusds.jose.JWEHeader.parse(bad.jsonString())
            try {
                net.rcbj.oidccaep.crypto.NimbusJoseProvider.contentEncryptionKey("ECDH-ES+A128KW", header, bad,
                    Base64URL.decode(parts[1])!!, "A128GCM", key)
                fail(party)
            } catch (e: com.nimbusds.jose.JOSEException) {
                assertEquals("$party is not base64url", e.message)
            }
            // Through decryptJWE the result is the one error. The header is the AAD, so the tag would fail here even
            // without the check: the direct provider call above is the one that pins the refusal.
            val forged = (listOf(Base64URL.encode(bad.jsonBytes())) + parts.drop(1)).joinToString(".")
            try {
                decryptJWE(forged, listOf(key), JWEPolicy(setOf("ECDH-ES+A128KW"), setOf("A128GCM")))
                fail(party)
            } catch (e: JOSEError.DecryptionFailed) {
            }
        }
        // The unchanged JWE still decrypts.
        assertEquals("plaintext", decryptJWE(jwe, listOf(key), JWEPolicy(setOf("ECDH-ES+A128KW"), setOf("A128GCM"))).plaintext.decodeToString())
    }
}
