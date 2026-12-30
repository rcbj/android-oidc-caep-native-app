// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

package net.rcbj.oidccaep

import kotlinx.serialization.json.JsonObject
import net.rcbj.oidccaep.crypto.AlgorithmTable
import net.rcbj.oidccaep.crypto.Provider
import net.rcbj.oidccaep.crypto.jcaECPrivateKey
import org.bouncycastle.asn1.ASN1ObjectIdentifier
import org.bouncycastle.asn1.ASN1Sequence
import org.bouncycastle.asn1.DERBitString
import org.bouncycastle.asn1.DERSequence
import org.bouncycastle.asn1.sec.ECPrivateKey
import org.bouncycastle.asn1.sec.SECObjectIdentifiers
import org.bouncycastle.crypto.digests.SHA256Digest
import org.bouncycastle.crypto.digests.SHA384Digest
import org.bouncycastle.crypto.generators.ECKeyPairGenerator
import org.bouncycastle.crypto.generators.Ed25519KeyPairGenerator
import org.bouncycastle.crypto.generators.Ed448KeyPairGenerator
import org.bouncycastle.crypto.generators.SLHDSAKeyPairGenerator
import org.bouncycastle.crypto.params.AsymmetricKeyParameter
import org.bouncycastle.crypto.params.ECKeyGenerationParameters
import org.bouncycastle.crypto.params.ECNamedDomainParameters
import org.bouncycastle.crypto.params.ECPrivateKeyParameters
import org.bouncycastle.crypto.params.Ed25519KeyGenerationParameters
import org.bouncycastle.crypto.params.Ed25519PrivateKeyParameters
import org.bouncycastle.crypto.params.Ed448KeyGenerationParameters
import org.bouncycastle.crypto.params.Ed448PrivateKeyParameters
import org.bouncycastle.crypto.params.MLDSAPrivateKeyParameters
import org.bouncycastle.crypto.params.ParametersWithContext
import org.bouncycastle.crypto.params.ParametersWithRandom
import org.bouncycastle.crypto.params.RSAPrivateCrtKeyParameters
import org.bouncycastle.crypto.params.SLHDSAKeyGenerationParameters
import org.bouncycastle.crypto.params.SLHDSAParameters
import org.bouncycastle.crypto.params.SLHDSAPrivateKeyParameters
import org.bouncycastle.crypto.params.X25519PrivateKeyParameters
import org.bouncycastle.crypto.params.X448PrivateKeyParameters
import org.bouncycastle.crypto.signers.ECDSASigner
import org.bouncycastle.crypto.signers.Ed25519Signer
import org.bouncycastle.crypto.signers.Ed448Signer
import org.bouncycastle.crypto.signers.MLDSASigner
import org.bouncycastle.crypto.signers.SLHDSASigner
import org.bouncycastle.crypto.util.PrivateKeyFactory
import java.math.BigInteger
import java.security.KeyFactory
import java.security.KeyPairGenerator
import java.security.PrivateKey
import java.security.SecureRandom
import java.security.interfaces.RSAPrivateCrtKey
import java.security.interfaces.RSAPublicKey
import java.security.spec.RSAKeyGenParameterSpec
import java.security.spec.RSAPrivateCrtKeySpec
import java.security.spec.RSAPublicKeySpec

/**
 * Every JWS algorithm this library can sign with (the DPoP proofs it makes), in preference order: every asymmetric
 * algorithm iya-sts accepts for a DPoP proof (OUTBOUND_SPEC section 1.1). `EdDSA` signs with Ed25519; an Ed448 key is
 * refused for DPoP (see [DPoPKey]). The composites are signed in the -07 encoding (RFC 10073's: `0x04 || x || y`, DER
 * ECDSA half) for the five -07 names; ML-DSA-65-Ed25519 and ML-DSA-87-Ed448 are -03 names.
 */
public val signingAlgorithms: List<String> = listOf(
    "ES256", "ES384", "ES512", "EdDSA", "PS256", "PS384", "PS512", "RS256", "RS384", "RS512", "ES256K",
    "ML-DSA-44", "ML-DSA-65", "ML-DSA-87", "SLH-DSA-SHA2-128s", "SLH-DSA-SHAKE-128s",
    "ML-DSA-44-ES256", "ML-DSA-65-ES256", "ML-DSA-65-ES384", "ML-DSA-87-ES384", "ML-DSA-44-Ed25519", "ML-DSA-65-Ed25519", "ML-DSA-87-Ed448",
)

private val signingRandom = SecureRandom()

private val rsaAlgorithms = setOf("RS256", "RS384", "RS512", "PS256", "PS384", "PS512")

/** The JWK curve, the JWS alg and the field size of each EC curve a signing key may use, by curve OID. Any other curve is refused. */
private class SigningCurve(val crv: String, val alg: String, val size: Int, val oid: ASN1ObjectIdentifier)

private val signingCurves = listOf(
    SigningCurve("P-256", "ES256", 32, SECObjectIdentifiers.secp256r1),
    SigningCurve("P-384", "ES384", 48, SECObjectIdentifiers.secp384r1),
    SigningCurve("P-521", "ES512", 66, SECObjectIdentifiers.secp521r1),
    SigningCurve("secp256k1", "ES256K", 32, SECObjectIdentifiers.secp256k1),
)

private fun fixedWidth(v: BigInteger, size: Int): ByteArray {
    val b = v.toByteArray().let { if (it.size > size) it.copyOfRange(it.size - size, it.size) else it }
    return ByteArray(size - b.size) + b
}

private fun unsigned(v: BigInteger): ByteArray = v.toByteArray().let { if (it.size > 1 && it[0] == 0.toByte()) it.copyOfRange(1, it.size) else it }

/** An RFC 3279 `Ecdsa-Sig-Value` (DER), the -07 composites' ECDSA half. */
private fun ecdsaDER(r: BigInteger, s: BigInteger): ByteArray =
    DERSequence(arrayOf(org.bouncycastle.asn1.ASN1Integer(r), org.bouncycastle.asn1.ASN1Integer(s))).encoded

private fun unusable(message: String): OIDCError = OIDCError(OIDCError.Kind.GENERAL, message, code = "invalid_key")

/**
 * A signing key held in software, for every algorithm in [signingAlgorithms]: RSA (2048 bits or more; 3072 when
 * generated), ECDSA on P-256/384/521 and secp256k1 (the curve is identified by its OID or JWK `crv`, never by its
 * size), EdDSA on Ed25519 and Ed448, ML-DSA, SLH-DSA and the composite ML-DSA algorithms.
 *
 * The JWS algorithm comes from the key: the curve for EC and OKP keys, the `alg` of an AKP key. Only an RSA key leaves
 * a choice (RS256/384/512, PS256/384/512), made with the `alg` argument (default RS256). An `alg` that does not fit the
 * key is refused, and so is a key that cannot sign (X25519, X448, an RSA key under 2048 bits, any other curve).
 *
 * [privateJWK] is the key as a private JWK, for a store that keeps it ([SoftwareKeyStore]). Treat it as a secret.
 */
public class SoftwareSigner private constructor(
    override val alg: String,
    override val publicJWK: JsonObject,
    /** The private key as a JWK (RFC 7517; RFC 9964's AKP `priv` for ML-DSA, SLH-DSA and the composites). */
    public val privateJWK: JsonObject,
    private val signFn: (ByteArray) -> ByteArray,
) : JWSSigner {
    override fun sign(data: ByteArray): ByteArray = signFn(data)

    public companion object {
        /**
         * A new key for [alg] (any of [signingAlgorithms]). RSA keys are 3072 bits (iya-sts's product floor for peer
         * keys); `EdDSA` makes an Ed25519 key, or an Ed448 key when [curve] is `Ed448`.
         */
        public fun generate(alg: String, curve: String? = null): SoftwareSigner {
            if (alg !in signingAlgorithms) throw OIDCError.usage("Unsupported signing algorithm $alg (supported: ${signingAlgorithms.joinToString(", ")})")
            return when {
                alg in rsaAlgorithms -> {
                    val pair = KeyPairGenerator.getInstance("RSA").apply { initialize(RSAKeyGenParameterSpec(3072, RSAKeyGenParameterSpec.F4), signingRandom) }.generateKeyPair()
                    rsa(pair.private as RSAPrivateCrtKey, alg)
                }
                alg == "EdDSA" -> if (curve == "Ed448") {
                    ed448(Ed448KeyPairGenerator().apply { init(Ed448KeyGenerationParameters(signingRandom)) }.generateKeyPair().private as Ed448PrivateKeyParameters)
                } else {
                    ed25519(Ed25519KeyPairGenerator().apply { init(Ed25519KeyGenerationParameters(signingRandom)) }.generateKeyPair().private as Ed25519PrivateKeyParameters)
                }
                alg.startsWith("ES") -> {
                    val c = signingCurves.first { it.alg == alg }
                    val domain = ECNamedDomainParameters.lookup(c.oid)
                    val pair = ECKeyPairGenerator().apply { init(ECKeyGenerationParameters(domain, signingRandom)) }.generateKeyPair()
                    ec(pair.private as ECPrivateKeyParameters, c)
                }
                mldsaOf(alg) != null -> mldsa(alg, ByteArray(32).also(signingRandom::nextBytes))
                Composite.of(alg) != null -> {
                    val c = Composite.of(alg)!!
                    val trad: ByteArray = when {
                        c.curve != null -> {
                            val domain = ECNamedDomainParameters.lookup(if (c.curve == BCCurve.P384) SECObjectIdentifiers.secp384r1 else SECObjectIdentifiers.secp256r1)
                            val d = (ECKeyPairGenerator().apply { init(ECKeyGenerationParameters(domain, signingRandom)) }.generateKeyPair().private as ECPrivateKeyParameters).d
                            rfc5915(d, c.curve)
                        }
                        c.edCurve == "Ed448" -> Ed448PrivateKeyParameters(signingRandom).encoded
                        else -> Ed25519PrivateKeyParameters(signingRandom).encoded
                    }
                    composite(c, ByteArray(32).also(signingRandom::nextBytes) + trad)
                }
                else -> {
                    val params = slhdsaParameters(alg)!!
                    slhdsa(alg, SLHDSAKeyPairGenerator().apply { init(SLHDSAKeyGenerationParameters(signingRandom, params)) }.generateKeyPair().private as SLHDSAPrivateKeyParameters)
                }
            }
        }

        /**
         * A key from a private JWK: RSA (`d` and the CRT members), EC (`d`), OKP Ed25519/Ed448 (`d`), or AKP (`priv`:
         * the 32-octet ML-DSA seed; SLH-DSA's 64-octet private key; for a composite the ML-DSA seed followed by the
         * traditional private key, RFC 5915 `ECPrivateKey` or the -03 bare scalar for ECDSA, the RFC 8032 key for EdDSA).
         */
        public fun fromJWK(jwk: JsonObject, alg: String? = null): SoftwareSigner {
            fun bytes(name: String): ByteArray = jwk.string(name)?.let(Base64URL::decode)?.takeIf { it.isNotEmpty() }
                ?: throw unusable("The private JWK has no valid \"$name\"")
            val chosen = alg ?: jwk.string("alg")
            val signer = when (val kty = jwk.string("kty")) {
                "RSA" -> {
                    val spec = RSAPrivateCrtKeySpec(BigInteger(1, bytes("n")), BigInteger(1, bytes("e")), BigInteger(1, bytes("d")),
                        BigInteger(1, bytes("p")), BigInteger(1, bytes("q")), BigInteger(1, bytes("dp")), BigInteger(1, bytes("dq")), BigInteger(1, bytes("qi")))
                    rsa(KeyFactory.getInstance("RSA").generatePrivate(spec) as RSAPrivateCrtKey, chosen ?: "RS256")
                }
                "EC" -> {
                    val c = signingCurves.firstOrNull { it.crv == jwk.string("crv") }
                        ?: throw unusable("EC curve ${jwk.string("crv") ?: "(none)"} cannot sign (P-256, P-384, P-521 and secp256k1 can)")
                    ec(ECPrivateKeyParameters(BigInteger(1, bytes("d")), ECNamedDomainParameters.lookup(c.oid)), c)
                }
                "OKP" -> when (jwk.string("crv")) {
                    "Ed25519" -> ed25519(Ed25519PrivateKeyParameters(bytes("d").also { if (it.size != 32) throw unusable("Invalid Ed25519 private key") }))
                    "Ed448" -> ed448(Ed448PrivateKeyParameters(bytes("d").also { if (it.size != 57) throw unusable("Invalid Ed448 private key") }))
                    "X25519", "X448" -> throw unusable("A ${jwk.string("crv")} key is a key-agreement key: it cannot sign")
                    else -> throw unusable("OKP curve ${jwk.string("crv") ?: "(none)"} cannot sign")
                }
                "AKP" -> {
                    val akp = jwk.string("alg") ?: throw unusable("An AKP key must name its algorithm (alg, RFC 9964)")
                    val priv = bytes("priv")
                    when {
                        mldsaOf(akp) != null -> mldsa(akp, priv)
                        Composite.of(akp) != null -> composite(Composite.of(akp)!!, priv)
                        slhdsaParameters(akp) != null -> {
                            if (priv.size != 64) throw unusable("Invalid $akp private key")
                            slhdsa(akp, SLHDSAPrivateKeyParameters(slhdsaParameters(akp)!!, priv))
                        }
                        else -> throw unusable("AKP algorithm $akp cannot sign")
                    }.also { s -> jwk.string("pub")?.let { if (it != s.publicJWK.string("pub")) throw unusable("The AKP key's pub does not match its priv") } }
                }
                else -> throw unusable("Unsupported key type ${kty ?: "(none)"}")
            }
            return signer.checked(chosen)
        }

        /**
         * A key from a PKCS #8 `PrivateKeyInfo` (DER): RSA, EC (P-256/384/521 or secp256k1, by OID), Ed25519, Ed448,
         * ML-DSA (RFC 9881, the seed or both forms) and SLH-DSA (RFC 9909). Composite keys have no PKCS #8 form in JOSE:
         * load them from a JWK.
         */
        public fun fromPKCS8(der: ByteArray, alg: String? = null): SoftwareSigner {
            val key: AsymmetricKeyParameter = try {
                PrivateKeyFactory.createKey(der)
            } catch (e: Exception) {
                try { org.bouncycastle.pqc.crypto.util.PrivateKeyFactory.createKey(der) } catch (e2: Exception) {
                    throw unusable("Not a PKCS #8 private key this library can sign with: ${e.message}")
                }
            }
            val signer = when (key) {
                is RSAPrivateCrtKeyParameters -> rsa(KeyFactory.getInstance("RSA").generatePrivate(RSAPrivateCrtKeySpec(key.modulus, key.publicExponent,
                    key.exponent, key.p, key.q, key.dp, key.dq, key.qInv)) as RSAPrivateCrtKey, alg ?: "RS256")
                is ECPrivateKeyParameters -> {
                    val oid = (key.parameters as? ECNamedDomainParameters)?.name
                    val c = signingCurves.firstOrNull { it.oid == oid } ?: throw unusable("EC curve ${oid ?: "(unnamed)"} cannot sign (P-256, P-384, P-521 and secp256k1 can)")
                    ec(key, c)
                }
                is Ed25519PrivateKeyParameters -> ed25519(key)
                is Ed448PrivateKeyParameters -> ed448(key)
                is X25519PrivateKeyParameters, is X448PrivateKeyParameters -> throw unusable("An X25519 or X448 key is a key-agreement key: it cannot sign")
                is MLDSAPrivateKeyParameters -> {
                    val name = MLDSA.entries.first { it.params == key.parameters }.name.replace('_', '-')
                    val seed = key.seed ?: throw unusable("The ML-DSA key has no seed: this library keeps ML-DSA keys as seeds (RFC 9964)")
                    mldsa(name, seed)
                }
                is SLHDSAPrivateKeyParameters -> {
                    val name = when (key.parameters) {
                        SLHDSAParameters.sha2_128s -> "SLH-DSA-SHA2-128s"
                        SLHDSAParameters.shake_128s -> "SLH-DSA-SHAKE-128s"
                        else -> throw unusable("SLH-DSA parameter set ${key.parameters.name} is not one iya-sts accepts")
                    }
                    slhdsa(name, key)
                }
                else -> throw unusable("Unsupported private key ${key.javaClass.simpleName}")
            }
            return signer.checked(alg)
        }

        private fun SoftwareSigner.checked(requested: String?): SoftwareSigner {
            if (requested != null && requested != alg) throw unusable("The key signs $alg, not $requested")
            return this
        }

        private fun rsa(key: RSAPrivateCrtKey, alg: String): SoftwareSigner {
            if (alg !in rsaAlgorithms) throw unusable("An RSA key signs RS256/384/512 or PS256/384/512, not $alg")
            if (key.modulus.bitLength() < 2048) throw unusable("RSA keys must be at least 2048 bits")
            val pub = KeyFactory.getInstance("RSA").generatePublic(RSAPublicKeySpec(key.modulus, key.publicExponent)) as RSAPublicKey
            fun b(v: BigInteger) = Base64URL.encode(unsigned(v))
            val priv = rsaPublicJWK(pub).with("d", b(key.privateExponent)).with("p", b(key.primeP)).with("q", b(key.primeQ))
                .with("dp", b(key.primeExponentP)).with("dq", b(key.primeExponentQ)).with("qi", b(key.crtCoefficient))
            // RS* and PS* are Provider.STANDARD rows: Nimbus's RSASSASigner.
            val jose = AlgorithmTable.jose(AlgorithmTable.jws(alg)!!)
            return SoftwareSigner(alg, rsaPublicJWK(pub), priv) { data -> jose.sign(alg, key as PrivateKey, data) }
        }

        private fun ec(key: ECPrivateKeyParameters, c: SigningCurve): SoftwareSigner {
            val q = key.parameters.g.multiply(key.d).normalize()
            val pub = jsonObjectOf("kty" to "EC", "crv" to c.crv, "x" to Base64URL.encode(fixedWidth(q.affineXCoord.toBigInteger(), c.size)),
                "y" to Base64URL.encode(fixedWidth(q.affineYCoord.toBigInteger(), c.size)))
            val privateJWK = pub.with("d", Base64URL.encode(fixedWidth(key.d, c.size)))
            if (AlgorithmTable.jws(c.alg) == Provider.STANDARD) {
                // ES256/384/512: Nimbus's ECDSASigner with the JCA form of the key.
                val jcaKey = jcaECPrivateKey(key.d, c.crv)
                val jose = AlgorithmTable.jose(Provider.STANDARD)
                return SoftwareSigner(c.alg, pub, privateJWK) { data -> jose.sign(c.alg, jcaKey, data) }
            }
            // ES256K (Provider.IYA): Bouncy Castle's ECDSASigner, as before.
            val digest = { SHA256Digest() }
            return SoftwareSigner(c.alg, pub, privateJWK) { data ->
                val d = digest()
                val h = ByteArray(d.digestSize).also { d.update(data, 0, data.size); d.doFinal(it, 0) }
                val (r, s) = ECDSASigner().run { init(true, ParametersWithRandom(key, signingRandom)); generateSignature(h) }
                fixedWidth(r, c.size) + fixedWidth(s, c.size)
            }
        }

        private fun ed25519(key: Ed25519PrivateKeyParameters): SoftwareSigner {
            val pub = jsonObjectOf("kty" to "OKP", "crv" to "Ed25519", "x" to Base64URL.encode(key.generatePublicKey().encoded))
            return SoftwareSigner("EdDSA", pub, pub.with("d", Base64URL.encode(key.encoded))) { data ->
                Ed25519Signer().run { init(true, key); update(data, 0, data.size); generateSignature() }
            }
        }

        private fun ed448(key: Ed448PrivateKeyParameters): SoftwareSigner {
            val pub = jsonObjectOf("kty" to "OKP", "crv" to "Ed448", "x" to Base64URL.encode(key.generatePublicKey().encoded))
            return SoftwareSigner("EdDSA", pub, pub.with("d", Base64URL.encode(key.encoded))) { data ->
                Ed448Signer(ByteArray(0)).run { init(true, key); update(data, 0, data.size); generateSignature() }
            }
        }

        private fun mldsaKey(set: MLDSA, seed: ByteArray): MLDSAPrivateKeyParameters {
            if (seed.size != 32) throw unusable("An ML-DSA private key is its 32-octet seed (RFC 9964)")
            return MLDSAPrivateKeyParameters(set.params, seed)
        }

        private fun mldsa(alg: String, seed: ByteArray): SoftwareSigner {
            val key = mldsaKey(mldsaOf(alg)!!, seed)
            val pub = jsonObjectOf("kty" to "AKP", "alg" to alg, "pub" to Base64URL.encode(key.publicKey))
            return SoftwareSigner(alg, pub, pub.with("priv", Base64URL.encode(seed))) { data ->
                MLDSASigner().run { init(true, ParametersWithRandom(key, signingRandom)); update(data, 0, data.size); generateSignature() }
            }
        }

        private fun slhdsa(alg: String, key: SLHDSAPrivateKeyParameters): SoftwareSigner {
            val pub = jsonObjectOf("kty" to "AKP", "alg" to alg, "pub" to Base64URL.encode(key.publicKey))
            val priv = key.seed + key.prf + key.publicSeed + key.root
            return SoftwareSigner(alg, pub, pub.with("priv", Base64URL.encode(priv))) { data ->
                SLHDSASigner().run { init(true, ParametersWithRandom(key, signingRandom)); generateSignature(data) }
            }
        }

        /** RFC 5915 `ECPrivateKey` with the curve OID and no public key: the -07 composites' ECDSA private key. */
        private fun rfc5915(d: BigInteger, curve: BCCurve): ByteArray {
            val oid = if (curve == BCCurve.P384) SECObjectIdentifiers.secp384r1 else SECObjectIdentifiers.secp256r1
            return ECPrivateKey(curve.fieldSize * 8, d, null as DERBitString?, oid).encoded
        }

        private fun composite(c: Composite, priv: ByteArray): SoftwareSigner {
            if (priv.size <= 32) throw unusable("Invalid ${c.alg} private key")
            val ml = mldsaKey(c.mldsa, priv.copyOfRange(0, 32))
            val tradPriv = priv.copyOfRange(32, priv.size)
            val label = c.label.encodeToByteArray()
            val tradPub: ByteArray
            val normalizedPriv: ByteArray
            val tradSign: (ByteArray) -> ByteArray
            val curve = c.curve
            if (curve != null) {
                val f = curve.fieldSize
                // -07: an RFC 5915 ECPrivateKey; -03: the bare scalar.
                val d = if (tradPriv.size == f) BigInteger(1, tradPriv) else try {
                    ECPrivateKey.getInstance(ASN1Sequence.getInstance(tradPriv)).key
                } catch (e: Exception) {
                    throw unusable("Invalid ${c.alg} ECDSA private key")
                }
                if (d.signum() <= 0 || d >= curve.domain.n) throw unusable("Invalid ${c.alg} ECDSA private key")
                val key = ECPrivateKeyParameters(d, curve.domain)
                val q = curve.domain.g.multiply(d).normalize()
                tradPub = byteArrayOf(0x04) + fixedWidth(q.affineXCoord.toBigInteger(), f) + fixedWidth(q.affineYCoord.toBigInteger(), f)
                normalizedPriv = priv.copyOfRange(0, 32) + rfc5915(d, curve)
                tradSign = { m ->
                    val digest = if (curve == BCCurve.P384) SHA384Digest() else SHA256Digest()
                    val h = ByteArray(digest.digestSize).also { digest.update(m, 0, m.size); digest.doFinal(it, 0) }
                    val (r, s) = ECDSASigner().run { init(true, ParametersWithRandom(key, signingRandom)); generateSignature(h) }
                    ecdsaDER(r, s)
                }
            } else if (c.edCurve == "Ed448") {
                if (tradPriv.size != 57) throw unusable("Invalid ${c.alg} Ed448 private key")
                val key = Ed448PrivateKeyParameters(tradPriv)
                tradPub = key.generatePublicKey().encoded
                normalizedPriv = priv
                tradSign = { m -> Ed448Signer(ByteArray(0)).run { init(true, key); update(m, 0, m.size); generateSignature() } }
            } else {
                if (tradPriv.size != 32) throw unusable("Invalid ${c.alg} Ed25519 private key")
                val key = Ed25519PrivateKeyParameters(tradPriv)
                tradPub = key.generatePublicKey().encoded
                normalizedPriv = priv
                tradSign = { m -> Ed25519Signer().run { init(true, key); update(m, 0, m.size); generateSignature() } }
            }
            val pub = jsonObjectOf("kty" to "AKP", "alg" to c.alg, "pub" to Base64URL.encode(ml.publicKey + tradPub))
            return SoftwareSigner(c.alg, pub, pub.with("priv", Base64URL.encode(normalizedPriv))) { data ->
                val m = c.messageRepresentative(data)
                val mlSig = MLDSASigner().run {
                    init(true, ParametersWithContext(ParametersWithRandom(ml, signingRandom), label))
                    update(m, 0, m.size)
                    generateSignature()
                }
                mlSig + tradSign(m)
            }
        }
    }
}

internal fun slhdsaParameters(alg: String): SLHDSAParameters? = when (alg) {
    "SLH-DSA-SHA2-128s" -> SLHDSAParameters.sha2_128s
    "SLH-DSA-SHAKE-128s" -> SLHDSAParameters.shake_128s
    else -> null
}

