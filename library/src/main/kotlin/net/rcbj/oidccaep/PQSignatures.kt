// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

package net.rcbj.oidccaep

import org.bouncycastle.crypto.Digest
import org.bouncycastle.crypto.digests.SHA256Digest
import org.bouncycastle.crypto.digests.SHA384Digest
import org.bouncycastle.crypto.digests.SHA512Digest
import org.bouncycastle.crypto.digests.SHAKEDigest
import org.bouncycastle.crypto.ec.CustomNamedCurves
import org.bouncycastle.crypto.params.ECDomainParameters
import org.bouncycastle.crypto.params.ECPublicKeyParameters
import org.bouncycastle.crypto.params.Ed25519PublicKeyParameters
import org.bouncycastle.crypto.params.Ed448PublicKeyParameters
import org.bouncycastle.crypto.params.MLDSAParameters
import org.bouncycastle.crypto.params.MLDSAPublicKeyParameters
import org.bouncycastle.crypto.params.ParametersWithContext
import org.bouncycastle.crypto.params.SLHDSAParameters
import org.bouncycastle.crypto.params.SLHDSAPublicKeyParameters
import org.bouncycastle.crypto.signers.ECDSASigner
import org.bouncycastle.crypto.signers.Ed25519Signer
import org.bouncycastle.crypto.signers.Ed448Signer
import org.bouncycastle.crypto.signers.MLDSASigner
import org.bouncycastle.crypto.signers.SLHDSASigner
import java.math.BigInteger

// The algorithms Android's platform providers lack on most API levels (Ed25519 below API 33, Ed448, secp256k1,
// ML-DSA, SLH-DSA), verified with BouncyCastle's lightweight API called directly. BouncyCastle is never registered
// as a JCA provider, so it cannot clash with the stripped copy Android carries (com.android.org.bouncycastle).

/** The ML-DSA parameter sets of FIPS 204 with their public key and signature sizes. */
internal enum class MLDSA(val params: MLDSAParameters, val publicKeySize: Int, val signatureSize: Int) {
    ML_DSA_44(MLDSAParameters.ml_dsa_44, 1312, 2420),
    ML_DSA_65(MLDSAParameters.ml_dsa_65, 1952, 3309),
    ML_DSA_87(MLDSAParameters.ml_dsa_87, 2592, 4627),
}

/** Pure ML-DSA (FIPS 204 ML-DSA.Verify) of [signature] over [message] with the context string [context]. */
internal fun mldsaVerify(set: MLDSA, publicKey: ByteArray, message: ByteArray, signature: ByteArray, context: ByteArray = ByteArray(0)): Boolean {
    if (publicKey.size != set.publicKeySize || signature.size != set.signatureSize) return false
    return try {
        val key = MLDSAPublicKeyParameters(set.params, publicKey)
        MLDSASigner().run {
            init(false, if (context.isEmpty()) key else ParametersWithContext(key, context))
            update(message, 0, message.size)
            verifySignature(signature)
        }
    } catch (e: Exception) {
        false
    }
}

/** Pure SLH-DSA (FIPS 205 slh_verify, empty context) for the 128s parameter sets. */
internal fun slhdsaVerify(alg: String, publicKey: ByteArray, message: ByteArray, signature: ByteArray): Boolean {
    val params = when (alg) {
        "SLH-DSA-SHA2-128s" -> SLHDSAParameters.sha2_128s
        "SLH-DSA-SHAKE-128s" -> SLHDSAParameters.shake_128s
        else -> return false
    }
    if (publicKey.size != 32 || signature.size != 7856) return false
    return try {
        SLHDSASigner().run {
            init(false, SLHDSAPublicKeyParameters(params, publicKey))
            verifySignature(message, signature)
        }
    } catch (e: Exception) {
        false
    }
}

/** PureEdDSA (RFC 8032): Ed25519 for a 32-octet key, Ed448 with an empty context for a 57-octet key. */
internal fun eddsaVerify(curve: String, publicKey: ByteArray, message: ByteArray, signature: ByteArray): Boolean = try {
    when (curve) {
        "Ed25519" -> publicKey.size == 32 && signature.size == 64 && Ed25519Signer().run {
            init(false, Ed25519PublicKeyParameters(publicKey))
            update(message, 0, message.size)
            verifySignature(signature)
        }
        "Ed448" -> publicKey.size == 57 && signature.size == 114 && Ed448Signer(ByteArray(0)).run {
            init(false, Ed448PublicKeyParameters(publicKey))
            update(message, 0, message.size)
            verifySignature(signature)
        }
        else -> false
    }
} catch (e: Exception) {
    false
}

/** The curves verified with BouncyCastle: secp256k1 (ES256K) and the composites' P-256 and P-384. */
internal enum class BCCurve(val curveName: String, val fieldSize: Int) {
    SECP256K1("secp256k1", 32),
    P256("secp256r1", 32),
    P384("secp384r1", 48);

    val domain: ECDomainParameters by lazy { ECDomainParameters(CustomNamedCurves.getByName(curveName)) }

    /** The public point from an uncompressed `0x04 || x || y` encoding, checked to be on the curve; null if it is not. */
    fun point(uncompressed: ByteArray): ECPublicKeyParameters? {
        if (uncompressed.size != 2 * fieldSize + 1 || uncompressed[0] != 0x04.toByte()) return null
        return try { ECPublicKeyParameters(domain.validatePublicPoint(domain.curve.decodePoint(uncompressed)), domain) } catch (e: Exception) { null }
    }
}

/** ECDSA verification of (r, s) over [message], hashed with [digest]. */
internal fun ecdsaVerify(key: ECPublicKeyParameters, digest: Digest, message: ByteArray, r: BigInteger, s: BigInteger): Boolean = try {
    val hash = ByteArray(digest.digestSize).also { digest.update(message, 0, message.size); digest.doFinal(it, 0) }
    ECDSASigner().run { init(false, key); verifySignature(hash, r, s) }
} catch (e: Exception) {
    false
}

/** A DER `Ecdsa-Sig-Value` (RFC 3279) as (r, s), or null when [der] is not exactly one well-formed SEQUENCE of two INTEGERs. */
internal fun parseDERSignature(der: ByteArray): Pair<BigInteger, BigInteger>? {
    var i = 0
    fun length(): Int? {
        if (i >= der.size) return null
        val first = der[i++].toInt() and 0xff
        if (first < 0x80) return first
        val n = first and 0x7f
        if (n == 0 || n > 2) return null
        var v = 0
        repeat(n) { if (i >= der.size) return null; v = (v shl 8) or (der[i++].toInt() and 0xff) }
        return v
    }
    fun integer(): BigInteger? {
        if (i >= der.size || der[i++] != 0x02.toByte()) return null
        val len = length() ?: return null
        if (len == 0 || i + len > der.size) return null
        val v = BigInteger(der.copyOfRange(i, i + len))
        i += len
        return if (v.signum() > 0) v else null
    }
    if (der.isEmpty() || der[i++] != 0x30.toByte()) return null
    val seqLen = length() ?: return null
    if (i + seqLen != der.size) return null
    val r = integer() ?: return null
    val s = integer() ?: return null
    return if (i == der.size) r to s else null
}

/** The composite ML-DSA algorithms of draft-ietf-jose-pq-composite-sigs (-07, and the two -03 kept). */
internal enum class Composite(
    val alg: String,
    val mldsa: MLDSA,
    /** The traditional half: an ECDSA curve, or null for EdDSA. */
    val curve: BCCurve?,
    /** For EdDSA: Ed25519 or Ed448. */
    val edCurve: String?,
    val label: String,
) {
    ML_DSA_44_ES256("ML-DSA-44-ES256", MLDSA.ML_DSA_44, BCCurve.P256, null, "COMPSIG-MLDSA44-ECDSA-P256-SHA256"),
    ML_DSA_65_ES256("ML-DSA-65-ES256", MLDSA.ML_DSA_65, BCCurve.P256, null, "COMPSIG-MLDSA65-ECDSA-P256-SHA512"),
    ML_DSA_65_ES384("ML-DSA-65-ES384", MLDSA.ML_DSA_65, BCCurve.P384, null, "COMPSIG-MLDSA65-ECDSA-P384-SHA512"),
    ML_DSA_87_ES384("ML-DSA-87-ES384", MLDSA.ML_DSA_87, BCCurve.P384, null, "COMPSIG-MLDSA87-ECDSA-P384-SHA512"),
    ML_DSA_44_ED25519("ML-DSA-44-Ed25519", MLDSA.ML_DSA_44, null, "Ed25519", "COMPSIG-MLDSA44-Ed25519-SHA512"),
    ML_DSA_65_ED25519("ML-DSA-65-Ed25519", MLDSA.ML_DSA_65, null, "Ed25519", "COMPSIG-MLDSA65-Ed25519-SHA512"),
    ML_DSA_87_ED448("ML-DSA-87-Ed448", MLDSA.ML_DSA_87, null, "Ed448", "COMPSIG-MLDSA87-Ed448-SHAKE256");

    /** The pre-hash PH(M) of the message representative. */
    fun prehash(message: ByteArray): ByteArray {
        val d: Digest = when {
            this == ML_DSA_44_ES256 -> SHA256Digest()
            edCurve == "Ed448" -> return ByteArray(64).also { SHAKEDigest(256).run { update(message, 0, message.size); doFinal(it, 0, 64) } }
            else -> SHA512Digest()
        }
        return ByteArray(d.digestSize).also { d.update(message, 0, message.size); d.doFinal(it, 0) }
    }

    /** M' = Prefix || Label || len(ctx) = 0 || PH(M). */
    fun messageRepresentative(message: ByteArray): ByteArray =
        PREFIX + label.encodeToByteArray() + byteArrayOf(0) + prehash(message)

    private fun ecdsaDigest(): Digest = if (curve == BCCurve.P384) SHA384Digest() else SHA256Digest()

    /** Verifies a composite signature: both halves must verify. Accepts the -07 and the -03 ECDSA encodings. */
    fun verify(publicKey: ByteArray, message: ByteArray, signature: ByteArray): Boolean {
        val m = mldsa
        if (publicKey.size <= m.publicKeySize || signature.size <= m.signatureSize) return false
        val tradKey = publicKey.copyOfRange(m.publicKeySize, publicKey.size)
        val tradSig = signature.copyOfRange(m.signatureSize, signature.size)
        val mPrime = messageRepresentative(message)
        val traditional = when {
            curve != null -> {
                val f = curve.fieldSize
                val point = when (tradKey.size) {
                    2 * f + 1 -> curve.point(tradKey)       // -07: 0x04 || x || y
                    2 * f -> curve.point(byteArrayOf(0x04) + tradKey) // -03: x || y
                    else -> null
                } ?: return false
                if (tradSig.size < 8 || tradSig.size > 2 * f + 8) return false
                val der = parseDERSignature(tradSig)
                val derOK = der != null && ecdsaVerify(point, ecdsaDigest(), mPrime, der.first, der.second)
                derOK || (tradSig.size == 2 * f &&
                    ecdsaVerify(point, ecdsaDigest(), mPrime, BigInteger(1, tradSig.copyOfRange(0, f)), BigInteger(1, tradSig.copyOfRange(f, 2 * f))))
            }
            else -> {
                val (keySize, sigSize) = if (edCurve == "Ed448") 57 to 114 else 32 to 64
                if (tradKey.size != keySize || tradSig.size != sigSize) return false
                eddsaVerify(edCurve!!, tradKey, mPrime, tradSig)
            }
        }
        if (!traditional) return false
        return mldsaVerify(m, publicKey.copyOfRange(0, m.publicKeySize), mPrime, signature.copyOfRange(0, m.signatureSize), label.encodeToByteArray())
    }

    companion object {
        /** "CompositeAlgorithmSignatures2025". */
        val PREFIX: ByteArray = "CompositeAlgorithmSignatures2025".encodeToByteArray()

        fun of(alg: String): Composite? = entries.firstOrNull { it.alg == alg }
    }
}

/** The JWS `alg` of a pure ML-DSA parameter set, or null. */
internal fun mldsaOf(alg: String): MLDSA? = when (alg) {
    "ML-DSA-44" -> MLDSA.ML_DSA_44
    "ML-DSA-65" -> MLDSA.ML_DSA_65
    "ML-DSA-87" -> MLDSA.ML_DSA_87
    else -> null
}

/** Every `alg` whose key is an AKP JWK (RFC 9964): ML-DSA, SLH-DSA and the composites. */
internal val akpAlgorithms: Set<String> =
    setOf("ML-DSA-44", "ML-DSA-65", "ML-DSA-87", "SLH-DSA-SHA2-128s", "SLH-DSA-SHAKE-128s") + Composite.entries.map { it.alg }

/** SHAKE256 with [size] octets of output. */
internal fun shake256(data: ByteArray, size: Int): ByteArray =
    ByteArray(size).also { SHAKEDigest(256).run { update(data, 0, data.size); doFinal(it, 0, size) } }
