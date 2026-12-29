// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

package net.rcbj.oidccaep.crypto

import com.nimbusds.jose.JOSEException
import com.nimbusds.jose.JWEHeader
import com.nimbusds.jose.JWSAlgorithm
import com.nimbusds.jose.JWSHeader
import com.nimbusds.jose.JWSVerifier
import com.nimbusds.jose.jca.JCAContext
import kotlinx.serialization.json.JsonObject
import net.rcbj.oidccaep.BCCurve
import net.rcbj.oidccaep.Base64URL
import net.rcbj.oidccaep.Composite
import net.rcbj.oidccaep.HPKESuite
import net.rcbj.oidccaep.JOSEError
import net.rcbj.oidccaep.JWEDecryptionKey
import net.rcbj.oidccaep.aesUnwrap
import net.rcbj.oidccaep.cekLength
import net.rcbj.oidccaep.ecdsaVerify
import net.rcbj.oidccaep.eddsaVerify
import net.rcbj.oidccaep.hpkeOpen
import net.rcbj.oidccaep.hpkeRecipientInfo
import net.rcbj.oidccaep.mldsaOf
import net.rcbj.oidccaep.mldsaVerify
import net.rcbj.oidccaep.mlkemAlgs
import net.rcbj.oidccaep.mlkemKDF
import net.rcbj.oidccaep.slhdsaVerify
import net.rcbj.oidccaep.string
import org.bouncycastle.crypto.digests.SHA256Digest
import org.bouncycastle.crypto.params.ECPublicKeyParameters
import java.math.BigInteger
import java.security.PrivateKey
import java.security.PublicKey

/**
 * The [Provider.IYA] adapter: this library's own code, on Bouncy Castle's lightweight API (never a JCA provider),
 * for the rows of [AlgorithmTable] no released Nimbus does: ES256K, EdDSA and Ed25519, ML-DSA, SLH-DSA, the composite
 * ML-DSA signatures, ML-KEM and HPKE JWE. The primitives are `PQSignatures.kt`, `Signers.kt` and `JWE.kt`, as before;
 * this file is the dispatch that used to sit in `VerificationKey.verify` and `unwrapCEK`, trimmed to those rows.
 */
internal object IyaJoseProvider : JoseProvider {
    override val provider: Provider = Provider.IYA

    override fun publicKey(jwk: JsonObject, alg: String): PublicKey {
        fun bytes(name: String): ByteArray {
            val d = jwk.string(name)?.let(Base64URL::decode)
            if (d == null || d.isEmpty()) throw JOSEError.Invalid("JWK member $name is missing or invalid")
            return d
        }
        val kty = jwk.string("kty") ?: throw JOSEError.NotSupported("Unsupported key type (none)")
        val crv = jwk.string("crv")
        return when (kty) {
            "EC" -> {
                if (crv != "secp256k1") throw JOSEError.NotSupported("Unsupported EC curve ${crv ?: "(none)"} for $alg")
                val x = bytes("x")
                val y = bytes("y")
                if (x.size != 32 || y.size != 32) throw JOSEError.Invalid("Invalid EC public key")
                IyaPublicKey(kty, crv, null, BCCurve.SECP256K1.point(byteArrayOf(0x04) + x + y) ?: throw JOSEError.Invalid("Invalid EC public key"), null)
            }
            "OKP" -> IyaPublicKey(kty, crv, bytes("x"), null, null)
            "AKP" -> IyaPublicKey(kty, crv, bytes("pub"), null, jwk.string("alg"))
            else -> throw JOSEError.NotSupported("Unsupported key type $kty for $alg")
        }
    }

    override fun verifier(header: JWSHeader, key: PublicKey): JWSVerifier =
        IyaJWSVerifier(key as? IyaPublicKey ?: throw JOSEException("Not a key for ${header.algorithm}"))

    override fun sign(alg: String, key: PrivateKey, signingInput: ByteArray): ByteArray {
        val k = key as? IyaPrivateKey ?: throw JOSEException("Not a key for $alg")
        if (k.alg != alg) throw JOSEException("The key signs ${k.alg}, not $alg")
        return k.signFn(signingInput)
    }

    override fun contentEncryptionKey(alg: String, header: JWEHeader, json: JsonObject, encryptedKey: ByteArray, enc: String, key: JWEDecryptionKey): ByteArray {
        val material = key.material
        mlkemAlgs[alg]?.let { (kem, kekLength) ->
            val m = material as? JWEDecryptionKey.Material.KEM ?: throw JOSEException("Not an ML-KEM key")
            if (m.kem != kem) throw JOSEException("Another ML-KEM parameter set")
            val ct = json.string("ek")?.let(Base64URL::decode) ?: throw JOSEException("No ek")
            if (ct.size != kem.ciphertextSize) throw JOSEException("ek size")
            val ss = org.bouncycastle.crypto.kems.MLKEMExtractor(m.key).extractSecret(ct)
            return if (kekLength == 0) {
                if (encryptedKey.isNotEmpty()) throw JOSEException("Direct ML-KEM has no encrypted key")
                mlkemKDF(ss, enc, cekLength(enc))
            } else {
                aesUnwrap(mlkemKDF(ss, alg, kekLength), encryptedKey)
            }
        }
        val (suite, ke) = HPKESuite.of(alg) ?: throw JOSEException("Unsupported JWE algorithm $alg")
        if (!ke) throw JOSEException("Integrated HPKE is opened by openIntegrated")
        val ek = json.string("ek")?.let(Base64URL::decode) ?: throw JOSEException("No ek")
        return hpkeOpen(suite, material, ek, hpkeRecipientInfo(enc), ByteArray(0), encryptedKey)
    }
}

/**
 * The public key of an [Provider.IYA] JWS row, carried as a [PublicKey] so that it passes through Nimbus's
 * [com.nimbusds.jose.proc.JWSVerifierFactory] like any other: a secp256k1 point, or the raw key of an OKP or AKP JWK
 * (`x` or `pub`) with the AKP key's `alg`.
 */
internal class IyaPublicKey(
    val kty: String,
    val crv: String?,
    val raw: ByteArray?,
    val k1: ECPublicKeyParameters?,
    val akpAlg: String?,
) : PublicKey {
    override fun getAlgorithm(): String = kty
    override fun getFormat(): String? = null
    override fun getEncoded(): ByteArray? = null
}

/** A signing function of an [Provider.IYA] JWS row, carried as a [PrivateKey] (see [IyaJoseProvider.sign]). */
internal class IyaPrivateKey(val alg: String, val signFn: (ByteArray) -> ByteArray) : PrivateKey {
    override fun getAlgorithm(): String = alg
    override fun getFormat(): String? = null
    override fun getEncoded(): ByteArray? = null
}

/**
 * Nimbus's [JWSVerifier] for the [Provider.IYA] rows: the branches `VerificationKey.verify` had for them, unchanged.
 * A header with `crit` is refused here too (the callers refuse it before), as Nimbus's own verifiers do.
 */
internal class IyaJWSVerifier(private val key: IyaPublicKey) : JWSVerifier {
    private val jca = JCAContext()

    override fun supportedJWSAlgorithms(): Set<JWSAlgorithm> = ALGORITHMS

    override fun getJCAContext(): JCAContext = jca

    override fun verify(header: JWSHeader, signingInput: ByteArray, signature: com.nimbusds.jose.util.Base64URL): Boolean = try {
        if (!header.criticalParams.isNullOrEmpty()) {
            false
        } else {
            verify(header.algorithm.name, signature.decode(), signingInput)
        }
    } catch (e: Exception) {
        false
    }

    private fun verify(alg: String, signature: ByteArray, input: ByteArray): Boolean {
        val kty = key.kty
        val crv = key.crv
        val k1 = key.k1
        return when {
            kty == "EC" && alg == "ES256K" && crv == "secp256k1" && k1 != null -> signature.size == 64 &&
                ecdsaVerify(k1, SHA256Digest(), input, BigInteger(1, signature.copyOfRange(0, 32)), BigInteger(1, signature.copyOfRange(32, 64)))
            // EdDSA (RFC 8037): the key's crv names the curve. Ed25519 (RFC 9864) is that curve alone.
            kty == "OKP" && alg == "EdDSA" -> eddsaVerify(crv!!, key.raw!!, input, signature)
            kty == "OKP" && alg == "Ed25519" && crv == "Ed25519" -> eddsaVerify("Ed25519", key.raw!!, input, signature)
            kty == "AKP" && alg == key.akpAlg -> {
                val pub = key.raw!!
                mldsaOf(alg)?.let { mldsaVerify(it, pub, input, signature) }
                    ?: Composite.of(alg)?.verify(pub, input, signature)
                    ?: slhdsaVerify(alg, pub, input, signature)
            }
            else -> false
        }
    }

    private companion object {
        val ALGORITHMS: Set<JWSAlgorithm> = AlgorithmTable.rows.filter { it.use == Use.JWS && it.provider == Provider.IYA }
            .mapTo(LinkedHashSet()) { JWSAlgorithm.parse(it.name) }
    }
}
