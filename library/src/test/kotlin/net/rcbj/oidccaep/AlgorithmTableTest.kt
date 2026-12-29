// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT
//
// The algorithm table (crypto/AlgorithmTable.kt): one row for every algorithm the library verifies, signs or decrypts,
// every Provider.STANDARD row one the pinned Nimbus release supports and actually reached through Nimbus, and every
// Provider.IYA row carrying the release expected to add it: the migration checklist, printed by this test.

package net.rcbj.oidccaep

import com.nimbusds.jose.JWSAlgorithm
import com.nimbusds.jose.JWSHeader
import com.nimbusds.jose.crypto.ECDSAVerifier
import com.nimbusds.jose.crypto.RSASSAVerifier
import com.nimbusds.jose.crypto.impl.ContentCryptoProvider
import com.nimbusds.jose.crypto.impl.ECDSAProvider
import com.nimbusds.jose.crypto.impl.RSASSAProvider
import com.nimbusds.jose.crypto.impl.ECDHCryptoProvider
import com.nimbusds.jose.crypto.impl.RSACryptoProvider
import net.rcbj.oidccaep.crypto.AlgorithmTable
import net.rcbj.oidccaep.crypto.IyaJWSVerifier
import net.rcbj.oidccaep.crypto.Provider
import net.rcbj.oidccaep.crypto.RoutedJWSVerifierFactory
import net.rcbj.oidccaep.crypto.Use
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

class AlgorithmTableTest {
    private fun names(use: Use) = AlgorithmTable.rows.filter { it.use == use }.map { it.name }

    @Test fun testEveryAlgorithmHasExactlyOneRow() {
        assertEquals(AlgorithmTable.rows.size, AlgorithmTable.rows.map { it.use to it.name }.toSet().size)
        assertEquals((asymmetricJWSAlgorithms + signingAlgorithms).toSet(), names(Use.JWS).toSet())
        assertEquals(jweKeyManagementAlgorithms.toSet(), names(Use.JWE_ALG).toSet())
        assertEquals(jweContentEncryptionAlgorithms.toSet(), names(Use.JWE_ENC).toSet())
    }

    @Test fun testWhatIsRefusedHasNoRow() {
        for (alg in listOf("none", "HS256", "HS384", "HS512")) assertNull(alg, AlgorithmTable.jws(alg))
        for (alg in listOf("RSA1_5", "RSA-OAEP", "dir", "A128KW", "A256KW", "A128GCMKW", "PBES2-HS256+A128KW", "ECDH-1PU")) {
            assertNull(alg, AlgorithmTable.jweAlg(alg))
        }
    }

    /** A STANDARD row is one Nimbus supports: the proof is that its own supported sets name it. */
    @Test fun testEveryStandardRowIsSupportedByThePinnedNimbus() {
        val jws = (RSASSAProvider.SUPPORTED_ALGORITHMS + ECDSAProvider.SUPPORTED_ALGORITHMS).map { it.name }
        val jweAlg = (RSACryptoProvider.SUPPORTED_ALGORITHMS + ECDHCryptoProvider.SUPPORTED_ALGORITHMS).map { it.name }
        val jweEnc = ContentCryptoProvider.SUPPORTED_ENCRYPTION_METHODS.map { it.name }
        for (row in AlgorithmTable.rows.filter { it.provider == Provider.STANDARD }) {
            val supported = when (row.use) {
                Use.JWS -> jws
                Use.JWE_ALG -> jweAlg
                Use.JWE_ENC -> jweEnc
            }
            assertTrue("${row.name} is STANDARD but not in ${AlgorithmTable.NIMBUS}", row.name in supported)
        }
        // The version the table names is the one the build pins.
        val toml = File("../gradle/libs.versions.toml").takeIf { it.exists() } ?: File("gradle/libs.versions.toml")
        val pinned = Regex("""(?m)^nimbus\s*=\s*"([^"]+)"""").find(toml.readText())!!.groupValues[1]
        assertEquals("Nimbus JOSE+JWT $pinned", AlgorithmTable.NIMBUS)
    }

    /** A STANDARD JWS row reaches a Nimbus verifier; an IYA row reaches this library's. */
    @Test fun testTheRouteIsTheRow() {
        val rsa = java.security.KeyPairGenerator.getInstance("RSA").apply { initialize(2048) }.generateKeyPair().public
        val ec = java.security.KeyPairGenerator.getInstance("EC").apply { initialize(java.security.spec.ECGenParameterSpec("secp256r1")) }
            .generateKeyPair().public
        for (alg in listOf("RS256", "PS512")) {
            assertTrue(alg, RoutedJWSVerifierFactory.createJWSVerifier(JWSHeader(JWSAlgorithm.parse(alg)), rsa) is RSASSAVerifier)
        }
        assertTrue(RoutedJWSVerifierFactory.createJWSVerifier(JWSHeader(JWSAlgorithm.ES256), ec) is ECDSAVerifier)
        val signer = SoftwareSigner.generate("ML-DSA-44")
        val key = net.rcbj.oidccaep.crypto.IyaJoseProvider.publicKey(signer.publicJWK, "ML-DSA-44")
        assertTrue(RoutedJWSVerifierFactory.createJWSVerifier(JWSHeader(JWSAlgorithm.parse("ML-DSA-44")), key) is IyaJWSVerifier)
    }

    /** The migration checklist: every IYA row names the release expected to add it, and why it waits. */
    @Test fun testEveryIyaRowNamesTheReleaseExpectedToAddIt() {
        val iya = AlgorithmTable.rows.filter { it.provider == Provider.IYA }
        for (row in iya) {
            assertTrue("${row.name}: expectedIn", !row.expectedIn.isNullOrBlank())
            assertTrue("${row.name}: why", !row.why.isNullOrBlank())
        }
        for (row in AlgorithmTable.rows.filter { it.provider == Provider.STANDARD }) assertNull(row.name, row.expectedIn)
        println("Provider.IYA rows (move to STANDARD when the named release ships and the vectors pass):")
        for (row in iya) println("  ${row.use} ${row.name}: ${row.expectedIn}")
    }
}
