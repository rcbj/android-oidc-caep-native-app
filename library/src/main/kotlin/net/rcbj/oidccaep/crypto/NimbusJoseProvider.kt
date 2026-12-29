// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

package net.rcbj.oidccaep.crypto

import com.nimbusds.jose.JOSEException
import com.nimbusds.jose.JWEHeader
import com.nimbusds.jose.JWSAlgorithm
import com.nimbusds.jose.JWSHeader
import com.nimbusds.jose.JWSVerifier
import com.nimbusds.jose.crypto.ECDSASigner
import com.nimbusds.jose.crypto.RSASSASigner
import com.nimbusds.jose.crypto.factories.DefaultJWSVerifierFactory
import com.nimbusds.jose.crypto.impl.AESKW
import com.nimbusds.jose.crypto.impl.ConcatKDF
import com.nimbusds.jose.crypto.impl.ECDH
import com.nimbusds.jose.crypto.impl.RSA_OAEP_SHA2
import com.nimbusds.jose.crypto.opts.CipherMode
import com.nimbusds.jose.crypto.utils.ECChecks
import com.nimbusds.jose.jwk.Curve
import com.nimbusds.jose.jwk.ECKey
import com.nimbusds.jose.jwk.RSAKey
import kotlinx.serialization.json.JsonObject
import net.rcbj.oidccaep.JOSEError
import net.rcbj.oidccaep.JWEDecryptionKey
import net.rcbj.oidccaep.string
import java.security.PrivateKey
import java.security.PublicKey
import java.security.interfaces.ECPrivateKey
import com.nimbusds.jose.util.Base64URL as NimbusBase64URL

/**
 * The [Provider.STANDARD] adapter: Nimbus JOSE+JWT ([AlgorithmTable.NIMBUS]) on the platform's JCA. RSASSA (PKCS #1
 * v1.5 and PSS: Nimbus asks for `RSASSA-PSS`, then Android's `SHA256withRSA/PSS` names), ECDSA on P-256/384/521,
 * RSA-OAEP-256, ECDH-ES with the Concat KDF and AES Key Wrap, and (in [RoutedJWEDecrypter]) AES-GCM and
 * AES-CBC-HMAC-SHA2. No Tink and no JCA provider is added, so nothing here reaches for EdDSA or X25519.
 */
internal object NimbusJoseProvider : JoseProvider {
    override val provider: Provider = Provider.STANDARD

    // Thread-safe and never mutated after construction.
    private val verifiers = DefaultJWSVerifierFactory()

    private fun b64(jwk: JsonObject, name: String): NimbusBase64URL =
        NimbusBase64URL(jwk.string(name) ?: throw JOSEError.Invalid("JWK member $name is missing or invalid"))

    override fun publicKey(jwk: JsonObject, alg: String): PublicKey = try {
        when (jwk.string("kty")) {
            "RSA" -> RSAKey.Builder(b64(jwk, "n"), b64(jwk, "e")).build().toRSAPublicKey()
            // ECKey checks that the point is on the curve.
            "EC" -> ECKey.Builder(Curve.parse(jwk.string("crv")), b64(jwk, "x"), b64(jwk, "y")).build().toECPublicKey()
            else -> throw JOSEError.NotSupported("Unsupported key type ${jwk.string("kty")} for $alg")
        }
    } catch (e: JOSEError) {
        throw e
    } catch (e: Exception) {
        throw JOSEError.Invalid("Invalid public key: ${e.message}")
    }

    override fun verifier(header: JWSHeader, key: PublicKey): JWSVerifier = verifiers.createJWSVerifier(header, key)

    override fun sign(alg: String, key: PrivateKey, signingInput: ByteArray): ByteArray {
        val algorithm = JWSAlgorithm.parse(alg)
        val signer = when {
            JWSAlgorithm.Family.RSA.contains(algorithm) -> RSASSASigner(key)
            JWSAlgorithm.Family.EC.contains(algorithm) -> ECDSASigner(key, Curve.forJWSAlgorithm(algorithm).first())
            else -> throw JOSEException("Unsupported JWS algorithm $alg")
        }
        return signer.sign(JWSHeader(algorithm), signingInput).decode()
    }

    override fun contentEncryptionKey(alg: String, header: JWEHeader, json: JsonObject, encryptedKey: ByteArray, enc: String, key: JWEDecryptionKey): ByteArray {
        if (alg == "RSA-OAEP-256") {
            val rsa = key.material as? JWEDecryptionKey.Material.RSA ?: throw JOSEException("Not an RSA key")
            return RSA_OAEP_SHA2.decryptCEK(rsa.key, encryptedKey, 256, CipherMode.ENCRYPT_DECRYPT, null).encoded
        }
        if (alg.startsWith("ECDH-ES")) {
            val ec = key.material as? JWEDecryptionKey.Material.EC ?: throw JOSEException("Not an EC key")
            // Policy kept from before: an EC epk on the key's own curve, coordinates of the curve's size.
            val epk = json["epk"] as? JsonObject ?: throw JOSEException("No epk")
            if (epk.string("kty") != "EC" || epk.string("crv") != ec.crv) throw JOSEException("epk on another curve")
            for (c in listOf("x", "y")) {
                val size = epk.string(c)?.let { net.rcbj.oidccaep.Base64URL.decode(it) }?.size
                if (size != ec.size) throw JOSEException("epk coordinate size")
            }
            // apu and apv go into the Concat KDF: canonical base64url only.
            for (party in listOf("apu", "apv")) {
                json.string(party)?.let { if (!net.rcbj.oidccaep.Base64URL.isCanonical(it)) throw JOSEException("$party is not base64url") }
            }
            val ephemeral = (header.ephemeralPublicKey as? ECKey)?.toECPublicKey() ?: throw JOSEException("No EC epk")
            val private = ec.jcaPrivateKey()
            if (!ECChecks.isPointOnCurve(ephemeral, private)) throw JOSEException("epk not on the curve")
            val z = ECDH.deriveSharedSecret(ephemeral, private, null)
            val shared = ECDH.deriveSharedKey(header, z, ConcatKDF("SHA-256"))
            return when (alg) {
                "ECDH-ES" -> {
                    if (encryptedKey.isNotEmpty()) throw JOSEException("ECDH-ES has no encrypted key")
                    shared.encoded
                }
                else -> AESKW.unwrapCEK(shared, encryptedKey, null).encoded
            }
        }
        throw JOSEException("Unsupported JWE algorithm $alg")
    }

    /** The JCA form of a Bouncy Castle EC private key, for Nimbus's ECDH. */
    private fun JWEDecryptionKey.Material.EC.jcaPrivateKey(): ECPrivateKey = jcaECPrivateKey(key.d, crv)
}

/** A JCA EC private key for scalar [d] on the NIST curve [crv] (P-256, P-384, P-521). */
internal fun jcaECPrivateKey(d: java.math.BigInteger, crv: String): ECPrivateKey {
    val name = when (crv) {
        "P-256" -> "secp256r1"
        "P-384" -> "secp384r1"
        "P-521" -> "secp521r1"
        else -> throw JOSEException("Unsupported curve $crv")
    }
    return java.security.KeyFactory.getInstance("EC")
        .generatePrivate(java.security.spec.ECPrivateKeySpec(d, net.rcbj.oidccaep.ecParameters(name))) as ECPrivateKey
}
