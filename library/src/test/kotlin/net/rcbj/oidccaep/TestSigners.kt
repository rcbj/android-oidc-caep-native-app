// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT
//
// Signers for the algorithms the library only verifies, so the suite can make its own tokens with them
// (BouncyCastle's lightweight API, as the library uses it).

package net.rcbj.oidccaep

import kotlinx.serialization.json.JsonObject
import org.bouncycastle.crypto.digests.SHA256Digest
import org.bouncycastle.crypto.digests.SHA384Digest
import org.bouncycastle.crypto.generators.ECKeyPairGenerator
import org.bouncycastle.crypto.generators.Ed25519KeyPairGenerator
import org.bouncycastle.crypto.generators.Ed448KeyPairGenerator
import org.bouncycastle.crypto.generators.MLDSAKeyPairGenerator
import org.bouncycastle.crypto.generators.SLHDSAKeyPairGenerator
import org.bouncycastle.crypto.params.ECKeyGenerationParameters
import org.bouncycastle.crypto.params.ECPrivateKeyParameters
import org.bouncycastle.crypto.params.ECPublicKeyParameters
import org.bouncycastle.crypto.params.Ed25519KeyGenerationParameters
import org.bouncycastle.crypto.params.Ed25519PrivateKeyParameters
import org.bouncycastle.crypto.params.Ed25519PublicKeyParameters
import org.bouncycastle.crypto.params.Ed448KeyGenerationParameters
import org.bouncycastle.crypto.params.Ed448PrivateKeyParameters
import org.bouncycastle.crypto.params.Ed448PublicKeyParameters
import org.bouncycastle.crypto.params.MLDSAKeyGenerationParameters
import org.bouncycastle.crypto.params.MLDSAPrivateKeyParameters
import org.bouncycastle.crypto.params.MLDSAPublicKeyParameters
import org.bouncycastle.crypto.params.ParametersWithContext
import org.bouncycastle.crypto.params.ParametersWithRandom
import org.bouncycastle.crypto.params.SLHDSAKeyGenerationParameters
import org.bouncycastle.crypto.params.SLHDSAParameters
import org.bouncycastle.crypto.params.SLHDSAPublicKeyParameters
import org.bouncycastle.crypto.signers.ECDSASigner
import org.bouncycastle.crypto.signers.Ed25519Signer
import org.bouncycastle.crypto.signers.Ed448Signer
import org.bouncycastle.crypto.signers.MLDSASigner
import org.bouncycastle.crypto.signers.SLHDSASigner
import java.math.BigInteger
import java.security.SecureRandom

private val random = SecureRandom()

private fun fixed(v: BigInteger, size: Int): ByteArray {
    val b = v.toByteArray().let { if (it.size > size) it.copyOfRange(it.size - size, it.size) else it }
    return ByteArray(size - b.size) + b
}

private fun derInt(v: BigInteger): ByteArray { val b = v.toByteArray(); return byteArrayOf(0x02, b.size.toByte()) + b }

/** An EdDSA key on [curve] (Ed25519 or Ed448), signing as [alg] (`EdDSA`, or `Ed25519` for RFC 9864's name). */
class TestEdDSASigner(val curve: String, override val alg: String = "EdDSA") : JWSSigner {
    private val signFn: (ByteArray) -> ByteArray
    override val publicJWK: JsonObject

    init {
        if (curve == "Ed448") {
            val pair = Ed448KeyPairGenerator().apply { init(Ed448KeyGenerationParameters(random)) }.generateKeyPair()
            publicJWK = jsonObjectOf("kty" to "OKP", "crv" to "Ed448", "x" to Base64URL.encode((pair.public as Ed448PublicKeyParameters).encoded))
            signFn = { d -> Ed448Signer(ByteArray(0)).run { init(true, pair.private as Ed448PrivateKeyParameters); update(d, 0, d.size); generateSignature() } }
        } else {
            val pair = Ed25519KeyPairGenerator().apply { init(Ed25519KeyGenerationParameters(random)) }.generateKeyPair()
            publicJWK = jsonObjectOf("kty" to "OKP", "crv" to "Ed25519", "x" to Base64URL.encode((pair.public as Ed25519PublicKeyParameters).encoded))
            signFn = { d -> Ed25519Signer().run { init(true, pair.private as Ed25519PrivateKeyParameters); update(d, 0, d.size); generateSignature() } }
        }
    }

    override fun sign(data: ByteArray): ByteArray = signFn(data)
}

/** An ES256K (secp256k1) key. */
class TestES256KSigner : JWSSigner {
    override val alg: String = "ES256K"
    private val priv: ECPrivateKeyParameters
    override val publicJWK: JsonObject

    init {
        val pair = ECKeyPairGenerator().apply { init(ECKeyGenerationParameters(BCCurve.SECP256K1.domain, random)) }.generateKeyPair()
        priv = pair.private as ECPrivateKeyParameters
        val q = (pair.public as ECPublicKeyParameters).q.normalize()
        publicJWK = jsonObjectOf("kty" to "EC", "crv" to "secp256k1",
            "x" to Base64URL.encode(fixed(q.affineXCoord.toBigInteger(), 32)), "y" to Base64URL.encode(fixed(q.affineYCoord.toBigInteger(), 32)))
    }

    override fun sign(data: ByteArray): ByteArray {
        val h = ByteArray(32).also { SHA256Digest().run { update(data, 0, data.size); doFinal(it, 0) } }
        val (r, s) = ECDSASigner().run { init(true, ParametersWithRandom(priv, random)); generateSignature(h) }
        return fixed(r, 32) + fixed(s, 32)
    }
}

/** A pure ML-DSA or SLH-DSA key (an AKP JWK). */
class TestPQSigner(override val alg: String) : JWSSigner {
    private val signFn: (ByteArray) -> ByteArray
    override val publicJWK: JsonObject

    init {
        val set = mldsaOf(alg)
        val pub: ByteArray
        if (set != null) {
            val pair = MLDSAKeyPairGenerator().apply { init(MLDSAKeyGenerationParameters(random, set.params)) }.generateKeyPair()
            pub = (pair.public as MLDSAPublicKeyParameters).encoded
            signFn = { d -> MLDSASigner().run { init(true, ParametersWithRandom(pair.private, random)); update(d, 0, d.size); generateSignature() } }
        } else {
            val params = if (alg == "SLH-DSA-SHA2-128s") SLHDSAParameters.sha2_128s else SLHDSAParameters.shake_128s
            val pair = SLHDSAKeyPairGenerator().apply { init(SLHDSAKeyGenerationParameters(random, params)) }.generateKeyPair()
            pub = (pair.public as SLHDSAPublicKeyParameters).encoded
            signFn = { d -> SLHDSASigner().run { init(true, ParametersWithRandom(pair.private, random)); generateSignature(d) } }
        }
        publicJWK = jsonObjectOf("kty" to "AKP", "alg" to alg, "pub" to Base64URL.encode(pub))
    }

    override fun sign(data: ByteArray): ByteArray = signFn(data)
}

/** A composite ML-DSA key; [draft07] chooses the -07 (0x04 || x || y, DER) or the -03 (x || y, r || s) ECDSA encoding. */
class TestCompositeSigner(override val alg: String, private val draft07: Boolean = true) : JWSSigner {
    private val c = Composite.of(alg)!!
    private val mldsaPriv: MLDSAPrivateKeyParameters
    private val tradSign: (ByteArray) -> ByteArray
    override val publicJWK: JsonObject

    init {
        val pair = MLDSAKeyPairGenerator().apply { init(MLDSAKeyGenerationParameters(random, c.mldsa.params)) }.generateKeyPair()
        mldsaPriv = pair.private as MLDSAPrivateKeyParameters
        val tradPub: ByteArray
        val curve = c.curve
        if (curve != null) {
            val ec = ECKeyPairGenerator().apply { init(ECKeyGenerationParameters(curve.domain, random)) }.generateKeyPair()
            val q = (ec.public as ECPublicKeyParameters).q.normalize()
            val f = curve.fieldSize
            val xy = fixed(q.affineXCoord.toBigInteger(), f) + fixed(q.affineYCoord.toBigInteger(), f)
            tradPub = if (draft07) byteArrayOf(0x04) + xy else xy
            tradSign = { m ->
                val d = if (curve == BCCurve.P384) SHA384Digest() else SHA256Digest()
                val h = ByteArray(d.digestSize).also { d.update(m, 0, m.size); d.doFinal(it, 0) }
                val (r, s) = ECDSASigner().run { init(true, ParametersWithRandom(ec.private, random)); generateSignature(h) }
                if (draft07) {
                    val body = derInt(r) + derInt(s)
                    byteArrayOf(0x30, body.size.toByte()) + body
                } else {
                    fixed(r, f) + fixed(s, f)
                }
            }
        } else {
            val ed = TestEdDSASigner(c.edCurve!!)
            tradPub = Base64URL.decode(ed.publicJWK.string("x")!!)!!
            tradSign = ed::sign
        }
        publicJWK = jsonObjectOf("kty" to "AKP", "alg" to alg, "pub" to Base64URL.encode((pair.public as MLDSAPublicKeyParameters).encoded + tradPub))
    }

    override fun sign(data: ByteArray): ByteArray {
        val m = c.messageRepresentative(data)
        val ml = MLDSASigner().run {
            init(true, ParametersWithContext(ParametersWithRandom(mldsaPriv, random), c.label.encodeToByteArray()))
            update(m, 0, m.size)
            generateSignature()
        }
        return ml + tradSign(m)
    }
}

/** A test signer for any algorithm the library verifies with BouncyCastle. */
fun testSigner(alg: String): JWSSigner = when {
    alg == "EdDSA" -> TestEdDSASigner("Ed25519")
    alg == "Ed25519" -> TestEdDSASigner("Ed25519", "Ed25519")
    alg == "ES256K" -> TestES256KSigner()
    Composite.of(alg) != null -> TestCompositeSigner(alg)
    else -> TestPQSigner(alg)
}

/**
 * An RSASSA-PSS signer for SHA-256/384/512 with the platform's JCA, MGF1 over the same hash and a salt of the hash's
 * size: the stub provider's own signer. (The library's was replaced by Nimbus's RSASSASigner.)
 */
internal fun pss(bits: String): java.security.Signature {
    val hash = "SHA-$bits"
    val spec = java.security.spec.PSSParameterSpec(hash, "MGF1", java.security.spec.MGF1ParameterSpec(hash), bits.toInt() / 8, 1)
    return try {
        java.security.Signature.getInstance("RSASSA-PSS").apply { setParameter(spec) }
    } catch (e: Exception) {
        // Android's Conscrypt names it by digest.
        java.security.Signature.getInstance("SHA${bits}withRSA/PSS")
    }
}
