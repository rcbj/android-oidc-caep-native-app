// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

package net.rcbj.oidccaep.crypto

import com.nimbusds.jose.EncryptionMethod
import com.nimbusds.jose.JOSEException
import com.nimbusds.jose.JWEAlgorithm
import com.nimbusds.jose.JWEDecrypter
import com.nimbusds.jose.JWEHeader
import com.nimbusds.jose.JWSAlgorithm
import com.nimbusds.jose.JWSHeader
import com.nimbusds.jose.JWSVerifier
import com.nimbusds.jose.jca.JCAContext
import com.nimbusds.jose.jca.JWEJCAContext
import com.nimbusds.jose.proc.JWSVerifierFactory
import kotlinx.serialization.json.JsonObject
import net.rcbj.oidccaep.JWEDecryptionKey
import java.security.Key
import java.security.PrivateKey
import java.security.PublicKey
import java.security.SecureRandom
import javax.crypto.spec.SecretKeySpec

/**
 * What a JOSE provider does for this library: JWK import, JWS verification (through Nimbus's own [JWSVerifier]
 * interface, so both providers plug into the same extension point), JWS signing, and JWE key management. Content
 * encryption is always Nimbus's (every `enc` row is [Provider.STANDARD]).
 *
 * Neither provider holds policy: what may be verified or decrypted at all, the key size floors, key selection by `kid`,
 * the header refusals and the one uniform JWE error are the callers' (`JWS.kt`, `JWE.kt`), above both.
 */
internal interface JoseProvider {
    val provider: Provider

    /** JWK import: the public key in [jwk] for verifying [alg]. [jwk] has already passed `VerificationKey`'s checks. */
    fun publicKey(jwk: JsonObject, alg: String): PublicKey

    /** A verifier for [header]'s `alg` with [key] (from [publicKey]). */
    fun verifier(header: JWSHeader, key: PublicKey): JWSVerifier

    /** The JWS signature of [signingInput] with [alg] under [key] (for ECDSA, `r || s`). */
    fun sign(alg: String, key: PrivateKey, signingInput: ByteArray): ByteArray

    /**
     * JWE key management: the content encryption key of one JWE whose key management algorithm is [alg], for [key].
     * Throws on any failure; the caller replaces a failure with a random key (RFC 7516 section 11.5).
     */
    fun contentEncryptionKey(alg: String, header: JWEHeader, json: JsonObject, encryptedKey: ByteArray, enc: String, key: JWEDecryptionKey): ByteArray
}

/**
 * The [JWSVerifierFactory] Nimbus is given: it reads the header's `alg`, asks [AlgorithmTable] for the provider and
 * returns that provider's verifier. Stateless, built once, shared by every thread.
 */
internal object RoutedJWSVerifierFactory : JWSVerifierFactory {
    private val algorithms: Set<JWSAlgorithm> =
        AlgorithmTable.rows.filter { it.use == Use.JWS }.mapTo(LinkedHashSet()) { JWSAlgorithm.parse(it.name) }
    private val jca = JCAContext()

    override fun supportedJWSAlgorithms(): Set<JWSAlgorithm> = algorithms

    override fun getJCAContext(): JCAContext = jca

    override fun createJWSVerifier(header: JWSHeader, key: Key): JWSVerifier {
        val provider = AlgorithmTable.jws(header.algorithm.name) ?: throw JOSEException("Unsupported JWS algorithm ${header.algorithm}")
        val publicKey = key as? PublicKey ?: throw JOSEException("Not a public key")
        return AlgorithmTable.jose(provider).verifier(header, publicKey)
    }
}

/**
 * The [JWEDecrypter] Nimbus's `JWEObject.decrypt` drives, for one candidate [key]: the key management of the
 * header's `alg` from the provider [AlgorithmTable] names, then Nimbus's content decryption.
 *
 * A key management failure of either provider continues with a random content key of the right length, so that it
 * fails at the authentication tag like any other (RFC 7516 section 11.5): which step failed cannot be told apart.
 */
internal class RoutedJWEDecrypter(private val key: JWEDecryptionKey, private val json: JsonObject, private val random: SecureRandom) : JWEDecrypter {
    private val jca = JWEJCAContext()

    override fun supportedJWEAlgorithms(): Set<JWEAlgorithm> = ALGORITHMS

    override fun supportedEncryptionMethods(): Set<EncryptionMethod> = ENCRYPTION_METHODS

    override fun getJCAContext(): JWEJCAContext = jca

    override fun decrypt(
        header: JWEHeader,
        encryptedKey: com.nimbusds.jose.util.Base64URL?,
        iv: com.nimbusds.jose.util.Base64URL?,
        cipherText: com.nimbusds.jose.util.Base64URL,
        authTag: com.nimbusds.jose.util.Base64URL?,
        aad: ByteArray,
    ): ByteArray {
        // Every segment must be canonical base64url, as decryptJWE also requires: Nimbus's decoder ignores a last
        // character's unused bits.
        val segments = listOf(header.parsedBase64URL, encryptedKey, iv, cipherText, authTag)
        if (segments.any { it != null && !net.rcbj.oidccaep.Base64URL.isCanonical(it.toString()) }) throw JOSEException("Not base64url")
        val alg = header.algorithm.name
        val enc = header.encryptionMethod ?: throw JOSEException("No enc")
        if (AlgorithmTable.jweEnc(enc.name) != Provider.STANDARD) throw JOSEException("Unsupported enc")
        val provider = AlgorithmTable.jweAlg(alg) ?: throw JOSEException("Unsupported alg")
        val length = enc.cekBitLength() / 8
        val cek = try {
            AlgorithmTable.jose(provider).contentEncryptionKey(alg, header, json, encryptedKey?.decode() ?: ByteArray(0), enc.name, key)
        } catch (e: Exception) {
            null
        }?.takeIf { it.size == length } ?: ByteArray(length).also(random::nextBytes)
        return com.nimbusds.jose.crypto.impl.ContentCryptoProvider.decrypt(
            header, aad, encryptedKey, iv, cipherText, authTag, SecretKeySpec(cek, "AES"), jca,
            com.nimbusds.jose.JWEObject.MAX_DECOMPRESSED_PLAIN_TEXT_LENGTH,
        )
    }

    private companion object {
        val ALGORITHMS: Set<JWEAlgorithm> =
            AlgorithmTable.rows.filter { it.use == Use.JWE_ALG }.mapTo(LinkedHashSet()) { JWEAlgorithm.parse(it.name) }
        val ENCRYPTION_METHODS: Set<EncryptionMethod> =
            AlgorithmTable.rows.filter { it.use == Use.JWE_ENC }.mapTo(LinkedHashSet()) { EncryptionMethod.parse(it.name) }
    }
}
