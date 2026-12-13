// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

package net.rcbj.oidccaep

import kotlinx.serialization.json.JsonObject
import org.bouncycastle.asn1.sec.SECObjectIdentifiers
import org.bouncycastle.crypto.agreement.ECDHBasicAgreement
import org.bouncycastle.crypto.agreement.X25519Agreement
import org.bouncycastle.crypto.agreement.X448Agreement
import org.bouncycastle.crypto.digests.SHA256Digest
import org.bouncycastle.crypto.digests.SHA3Digest
import org.bouncycastle.crypto.engines.AESEngine
import org.bouncycastle.crypto.engines.RFC3394WrapEngine
import org.bouncycastle.crypto.generators.ECKeyPairGenerator
import org.bouncycastle.crypto.hpke.HPKE
import org.bouncycastle.crypto.kems.MLKEMExtractor
import org.bouncycastle.crypto.macs.KMAC
import org.bouncycastle.crypto.modes.ChaCha20Poly1305
import org.bouncycastle.crypto.params.AEADParameters
import org.bouncycastle.crypto.params.ECKeyGenerationParameters
import org.bouncycastle.crypto.params.ECNamedDomainParameters
import org.bouncycastle.crypto.params.ECPrivateKeyParameters
import org.bouncycastle.crypto.params.ECPublicKeyParameters
import org.bouncycastle.crypto.params.KeyParameter
import org.bouncycastle.crypto.params.MLKEMParameters
import org.bouncycastle.crypto.params.MLKEMPrivateKeyParameters
import org.bouncycastle.crypto.params.X25519PrivateKeyParameters
import org.bouncycastle.crypto.params.X25519PublicKeyParameters
import org.bouncycastle.crypto.params.X448PrivateKeyParameters
import org.bouncycastle.crypto.params.X448PublicKeyParameters
import java.math.BigInteger
import java.security.KeyFactory
import java.security.KeyPairGenerator
import java.security.MessageDigest
import java.security.SecureRandom
import java.security.interfaces.RSAPrivateCrtKey
import java.security.interfaces.RSAPublicKey
import java.security.spec.MGF1ParameterSpec
import java.security.spec.RSAKeyGenParameterSpec
import java.security.spec.RSAPrivateCrtKeySpec
import java.security.spec.RSAPublicKeySpec
import javax.crypto.Cipher
import javax.crypto.Mac
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.IvParameterSpec
import javax.crypto.spec.OAEPParameterSpec
import javax.crypto.spec.PSource
import javax.crypto.spec.SecretKeySpec

// JWE decryption (RFC 7516) of what iya-sts encrypts to a client: ID Tokens and UserInfo responses. The wire formats
// are sig-interop-vectors OUTBOUND_SPEC.md section 8: RFC 7518 for RSA-OAEP-256 and ECDH-ES, draft-ietf-jose-pqc-kem-05
// as iya-sts reads it for ML-KEM (KMAC256 KDF, `ek` header, 64-octet d || z seed), draft-ietf-jose-hpke-encrypt-22 for
// HPKE, RFC 9180 for the classical HPKE suites and draft-ietf-hpke-pq / draft-ietf-hpke-hpke's one-stage SHAKE256 key
// schedule for the post-quantum ones, with X-Wing and the ML-KEM/ECDH hybrids of draft-irtf-cfrg-concrete-hybrid-kems.
// All of it is BouncyCastle's lightweight API (ML-KEM, X25519/X448, ECDH, KMAC, SHA-3, AES Key Wrap, ChaCha20-Poly1305,
// RFC 9180 HPKE) and the platform's AES-GCM, AES-CBC and HMAC.

/** Every JWE `alg` this library can decrypt (OUTBOUND_SPEC section 1.2). RSA1_5 and RSA-OAEP (SHA-1) are refused. */
public val jweKeyManagementAlgorithms: List<String> = listOf(
    "RSA-OAEP-256", "ECDH-ES", "ECDH-ES+A128KW", "ECDH-ES+A192KW", "ECDH-ES+A256KW",
    "ML-KEM-512", "ML-KEM-768", "ML-KEM-1024", "ML-KEM-512+A128KW", "ML-KEM-768+A192KW", "ML-KEM-1024+A256KW",
) + (0..16).map { "HPKE-$it" } + (0..16).filter { it != 4 && it != 6 }.map { "HPKE-$it-KE" }

/**
 * Every JWE `enc` this library can decrypt. The three AES-CBC-HMAC ones only with [JWEDecryptionOptions.allowCbc]
 * (the counterpart of iya-sts's `crypto.allowCbcJwe`).
 */
public val jweContentEncryptionAlgorithms: List<String> = listOf("A128GCM", "A192GCM", "A256GCM", "A128CBC-HS256", "A192CBC-HS384", "A256CBC-HS512")

private val gcmEncs = mapOf("A128GCM" to 16, "A192GCM" to 24, "A256GCM" to 32)
private val cbcEncs = mapOf("A128CBC-HS256" to 32, "A192CBC-HS384" to 48, "A256CBC-HS512" to 64)

/** The CEK length of an `enc`, in octets. */
private fun cekLength(enc: String): Int = gcmEncs[enc] ?: cbcEncs[enc] ?: throw JOSEError.NotSupported("Unsupported JWE enc $enc")

private val jweRandom = SecureRandom()

// MARK: - Suites

/** The ML-KEM parameter sets with their encapsulation key and ciphertext sizes (FIPS 203). */
internal enum class MLKEM(val params: MLKEMParameters, val publicKeySize: Int, val ciphertextSize: Int) {
    ML_KEM_512(MLKEMParameters.ml_kem_512, 800, 768),
    ML_KEM_768(MLKEMParameters.ml_kem_768, 1184, 1088),
    ML_KEM_1024(MLKEMParameters.ml_kem_1024, 1568, 1568);

    /** The decapsulation key from the 64-octet seed `d || z` (FIPS 203 ML-KEM.KeyGen_internal). */
    fun privateKey(seed: ByteArray): MLKEMPrivateKeyParameters {
        if (seed.size != 64) throw JOSEError.Invalid("An ML-KEM private key is its 64-octet seed d || z")
        return MLKEMPrivateKeyParameters(params, seed)
    }
}

/** The direct ML-KEM JWE algs and their KEM; the +AxxxKW ones with their KEK length. */
private val mlkemAlgs = mapOf(
    "ML-KEM-512" to (MLKEM.ML_KEM_512 to 0), "ML-KEM-768" to (MLKEM.ML_KEM_768 to 0), "ML-KEM-1024" to (MLKEM.ML_KEM_1024 to 0),
    "ML-KEM-512+A128KW" to (MLKEM.ML_KEM_512 to 16), "ML-KEM-768+A192KW" to (MLKEM.ML_KEM_768 to 24), "ML-KEM-1024+A256KW" to (MLKEM.ML_KEM_1024 to 32),
)

private val ecdhAlgs = mapOf("ECDH-ES" to 0, "ECDH-ES+A128KW" to 16, "ECDH-ES+A192KW" to 24, "ECDH-ES+A256KW" to 32)

/** The KEMs of the HPKE suites. */
internal enum class HPKEKem(val id: Int, val encSize: Int) {
    P256(0x0010, 65), P384(0x0011, 97), P521(0x0012, 133), X25519(0x0020, 32), X448(0x0021, 56),
    MLKEM768_P256(0x0050, 1153), XWING(0x647a, 1120), MLKEM1024_P384(0x0051, 1665),
    ML_KEM_512(0x0040, 768), ML_KEM_768(0x0041, 1088), ML_KEM_1024(0x0042, 1568);

    val isPostQuantum: Boolean get() = id >= 0x0040
}

/** An HPKE suite of draft-ietf-jose-hpke-encrypt-22 (and the hybrids of draft-reddy-cose-jose-pqc-hybrid-hpke-11). */
internal class HPKESuite(val number: Int, val kem: HPKEKem, val kdf: Int, val aead: Int) {
    /** The AEAD key length Nk. */
    val nk: Int get() = if (aead == 1) 16 else 32

    companion object {
        private const val SHAKE256 = 0x0011
        private val table = listOf(
            HPKESuite(0, HPKEKem.P256, 1, 1), HPKESuite(1, HPKEKem.P384, 2, 2), HPKESuite(2, HPKEKem.P521, 3, 2),
            HPKESuite(3, HPKEKem.X25519, 1, 1), HPKESuite(4, HPKEKem.X25519, 1, 3), HPKESuite(5, HPKEKem.X448, 3, 2),
            HPKESuite(6, HPKEKem.X448, 3, 3), HPKESuite(7, HPKEKem.P256, 1, 2),
            HPKESuite(8, HPKEKem.MLKEM768_P256, SHAKE256, 2), HPKESuite(9, HPKEKem.MLKEM768_P256, SHAKE256, 3),
            HPKESuite(10, HPKEKem.XWING, SHAKE256, 2), HPKESuite(11, HPKEKem.XWING, SHAKE256, 3),
            HPKESuite(12, HPKEKem.MLKEM1024_P384, SHAKE256, 2), HPKESuite(13, HPKEKem.MLKEM1024_P384, SHAKE256, 3),
            HPKESuite(14, HPKEKem.ML_KEM_512, SHAKE256, 1), HPKESuite(15, HPKEKem.ML_KEM_768, SHAKE256, 2), HPKESuite(16, HPKEKem.ML_KEM_1024, SHAKE256, 2),
        )

        /** The suite of an `HPKE-n` or `HPKE-n-KE` alg, and whether it is the key-encryption form. */
        fun of(alg: String): Pair<HPKESuite, Boolean>? {
            val m = Regex("^HPKE-(\\d+)(-KE)?$").matchEntire(alg) ?: return null
            val n = m.groupValues[1].toIntOrNull() ?: return null
            val ke = m.groupValues[2].isNotEmpty()
            if (ke && (n == 4 || n == 6)) return null
            return table.firstOrNull { it.number == n }?.let { it to ke }
        }
    }
}

// MARK: - Keys

/**
 * A key this client decrypts JWEs with: the private key stays here, its public half ([publicJWK], `use: enc`, with a
 * `kid`) is registered with the provider (`jwks` in the client's registration, or a `jwks_uri`).
 *
 * One key per algorithm family, as iya-sts chooses the first registered key that fits (OUTBOUND_SPEC section 8.1;
 * the `kid` does not choose it):
 * - `RSA-OAEP-256`: an RSA key (3072 bits when generated; at least 2048).
 * - `ECDH-ES` and its three `+AxxxKW` forms: one EC key (P-256 by default; P-384 or P-521), no `alg`.
 * - an ML-KEM alg, or an `HPKE-n`/`HPKE-n-KE` alg: a key bound to exactly that alg (`alg` in the JWK). An AKP key for
 *   ML-KEM and HPKE-8 to HPKE-16; an EC or OKP key on the suite's curve for HPKE-0 to HPKE-7.
 *
 * [privateJWK] holds the private key (treat it as a secret); [SoftwareKeyStore]-style persistence is
 * [loadOrCreate], which keeps it in a [TokenStore] (encrypted under an Android Keystore key with [KeystoreTokenStore]).
 */
public class JWEDecryptionKey private constructor(
    /** The alg the key is bound to, or null for an RSA key (RSA-OAEP-256) and an ECDH-ES key (all four ECDH-ES algs). */
    public val alg: String?,
    public val kid: String,
    /** The public JWK to register: `use: "enc"`, the `kid`, and the `alg` for a key bound to one. */
    public val publicJWK: JsonObject,
    /** The private JWK. A secret: store it only encrypted. */
    public val privateJWK: JsonObject,
    internal val material: Material,
) {
    internal sealed class Material {
        class RSA(val key: RSAPrivateCrtKey) : Material()
        class EC(val key: ECPrivateKeyParameters, val crv: String, val size: Int) : Material()
        class OKP(val crv: String, val raw: ByteArray) : Material()
        class KEM(val kem: MLKEM, val key: MLKEMPrivateKeyParameters) : Material()
        class Hybrid(val kem: HPKEKem, val seed: ByteArray, val publicKey: ByteArray) : Material()
    }

    /** Whether this key decrypts a JWE with [jweAlg]. */
    public fun canDecrypt(jweAlg: String): Boolean = when (material) {
        is Material.RSA -> jweAlg == "RSA-OAEP-256"
        is Material.EC -> if (alg == null) jweAlg in ecdhAlgs else jweAlg == alg
        else -> jweAlg == alg
    } && (alg == null || alg == jweAlg)

    internal fun decrypt(jweAlg: String, header: JsonObject, encryptedKey: ByteArray, enc: String?): ByteArray =
        unwrapCEK(material, jweAlg, header, encryptedKey, enc)

    public companion object {
        private val ecCurves = mapOf("P-256" to (SECObjectIdentifiers.secp256r1 to 32), "P-384" to (SECObjectIdentifiers.secp384r1 to 48),
            "P-521" to (SECObjectIdentifiers.secp521r1 to 66))

        /**
         * A new key for [alg] (any of [jweKeyManagementAlgorithms]). An ECDH-ES key is on [curve] (P-256 by default) and
         * serves all four ECDH-ES algs. [kid] defaults to the key's RFC 7638 thumbprint.
         */
        public fun generate(alg: String, kid: String? = null, curve: String = "P-256"): JWEDecryptionKey {
            if (alg !in jweKeyManagementAlgorithms) throw OIDCError.usage("Unsupported JWE alg $alg (supported: ${jweKeyManagementAlgorithms.joinToString(", ")})")
            val jwk: JsonObject = when {
                alg == "RSA-OAEP-256" -> {
                    val key = KeyPairGenerator.getInstance("RSA").apply { initialize(RSAKeyGenParameterSpec(3072, RSAKeyGenParameterSpec.F4), jweRandom) }
                        .generateKeyPair().private as RSAPrivateCrtKey
                    fun b(v: BigInteger) = Base64URL.encode(v.toByteArray().let { if (it.size > 1 && it[0] == 0.toByte()) it.copyOfRange(1, it.size) else it })
                    jsonObjectOf("kty" to "RSA", "n" to b(key.modulus), "e" to b(key.publicExponent), "d" to b(key.privateExponent), "p" to b(key.primeP),
                        "q" to b(key.primeQ), "dp" to b(key.primeExponentP), "dq" to b(key.primeExponentQ), "qi" to b(key.crtCoefficient))
                }
                alg in ecdhAlgs -> ecJWK(curve, null)
                alg in mlkemAlgs -> jsonObjectOf("kty" to "AKP", "alg" to alg, "priv" to Base64URL.encode(ByteArray(64).also(jweRandom::nextBytes)))
                else -> {
                    val suite = HPKESuite.of(alg)!!.first
                    when (suite.kem) {
                        HPKEKem.P256 -> ecJWK("P-256", alg)
                        HPKEKem.P384 -> ecJWK("P-384", alg)
                        HPKEKem.P521 -> ecJWK("P-521", alg)
                        HPKEKem.X25519 -> jsonObjectOf("kty" to "OKP", "crv" to "X25519", "alg" to alg, "d" to Base64URL.encode(X25519PrivateKeyParameters(jweRandom).encoded))
                        HPKEKem.X448 -> jsonObjectOf("kty" to "OKP", "crv" to "X448", "alg" to alg, "d" to Base64URL.encode(X448PrivateKeyParameters(jweRandom).encoded))
                        HPKEKem.ML_KEM_512, HPKEKem.ML_KEM_768, HPKEKem.ML_KEM_1024 ->
                            jsonObjectOf("kty" to "AKP", "alg" to alg, "priv" to Base64URL.encode(ByteArray(64).also(jweRandom::nextBytes)))
                        else -> jsonObjectOf("kty" to "AKP", "alg" to alg, "priv" to Base64URL.encode(ByteArray(32).also(jweRandom::nextBytes)))
                    }
                }
            }
            return fromJWK(if (kid != null) jwk.with("kid", kid) else jwk)
        }

        private fun ecJWK(curve: String, alg: String?): JsonObject {
            val (oid, size) = ecCurves[curve] ?: throw OIDCError.usage("Unsupported EC curve $curve (P-256, P-384, P-521)")
            val d = (ECKeyPairGenerator().apply { init(ECKeyGenerationParameters(ECNamedDomainParameters.lookup(oid), jweRandom)) }
                .generateKeyPair().private as ECPrivateKeyParameters).d
            return jsonObjectOf("kty" to "EC", "crv" to curve, "alg" to alg, "d" to Base64URL.encode(fixedOctets(d, size)))
        }

        /**
         * A key from a private JWK: RSA, EC (`d`; P-256/384/521), OKP X25519/X448 (`d`), or AKP (`alg` an ML-KEM or
         * HPKE alg; `priv` the 64-octet ML-KEM seed `d || z`, or the 32-octet seed of an X-Wing or ML-KEM/ECDH hybrid
         * key). The public members, when present, must match the private key.
         */
        public fun fromJWK(jwk: JsonObject): JWEDecryptionKey {
            fun bytes(name: String): ByteArray = jwk.string(name)?.let(Base64URL::decode)?.takeIf { it.isNotEmpty() }
                ?: throw OIDCError.usage("The private JWK has no valid \"$name\"")
            jwk.string("use")?.let { if (it != "enc") throw OIDCError.usage("A decryption key's use must be \"enc\", not \"$it\"") }
            val alg = jwk.string("alg")
            if (alg != null && alg !in jweKeyManagementAlgorithms) throw OIDCError.usage("Unsupported JWE alg $alg")
            val material: Material
            var pub: JsonObject
            when (val kty = jwk.string("kty")) {
                "RSA" -> {
                    if (alg != null && alg != "RSA-OAEP-256") throw OIDCError.usage("An RSA key decrypts RSA-OAEP-256, not $alg")
                    val spec = RSAPrivateCrtKeySpec(BigInteger(1, bytes("n")), BigInteger(1, bytes("e")), BigInteger(1, bytes("d")),
                        BigInteger(1, bytes("p")), BigInteger(1, bytes("q")), BigInteger(1, bytes("dp")), BigInteger(1, bytes("dq")), BigInteger(1, bytes("qi")))
                    if (spec.modulus.bitLength() < 2048) throw OIDCError.usage("RSA keys must be at least 2048 bits")
                    val key = KeyFactory.getInstance("RSA").generatePrivate(spec) as RSAPrivateCrtKey
                    material = Material.RSA(key)
                    pub = rsaPublicJWK(KeyFactory.getInstance("RSA").generatePublic(RSAPublicKeySpec(key.modulus, key.publicExponent)) as RSAPublicKey)
                }
                "EC" -> {
                    val crv = jwk.string("crv") ?: ""
                    val (oid, size) = ecCurves[crv] ?: throw OIDCError.usage("Unsupported EC curve $crv for decryption (P-256, P-384, P-521)")
                    if (alg != null) {
                        val suite = HPKESuite.of(alg)?.first
                        val fits = alg in ecdhAlgs || (suite != null && suite.kem.name == crv.replace("-", ""))
                        if (!fits) throw OIDCError.usage("An EC $crv key does not decrypt $alg")
                    }
                    val domain = ECNamedDomainParameters.lookup(oid)
                    val d = BigInteger(1, bytes("d"))
                    if (d.signum() <= 0 || d >= domain.n) throw OIDCError.usage("Invalid EC private key")
                    val q = domain.g.multiply(d).normalize()
                    material = Material.EC(ECPrivateKeyParameters(d, domain), crv, size)
                    pub = jsonObjectOf("kty" to "EC", "crv" to crv, "x" to Base64URL.encode(fixedOctets(q.affineXCoord.toBigInteger(), size)),
                        "y" to Base64URL.encode(fixedOctets(q.affineYCoord.toBigInteger(), size)))
                }
                "OKP" -> {
                    val crv = jwk.string("crv")
                    val d = bytes("d")
                    val x = when (crv) {
                        "X25519" -> { if (d.size != 32) throw OIDCError.usage("Invalid X25519 private key"); X25519PrivateKeyParameters(d).generatePublicKey().encoded }
                        "X448" -> { if (d.size != 56) throw OIDCError.usage("Invalid X448 private key"); X448PrivateKeyParameters(d).generatePublicKey().encoded }
                        else -> throw OIDCError.usage("Unsupported OKP curve ${crv ?: "(none)"} for decryption (X25519, X448)")
                    }
                    val suite = alg?.let { HPKESuite.of(it)?.first } ?: throw OIDCError.usage("An $crv key must name its HPKE alg")
                    if (suite.kem.name != crv) throw OIDCError.usage("An $crv key does not decrypt $alg")
                    material = Material.OKP(crv, d)
                    pub = jsonObjectOf("kty" to "OKP", "crv" to crv, "x" to Base64URL.encode(x))
                }
                "AKP" -> {
                    if (alg == null) throw OIDCError.usage("An AKP key must name its algorithm (alg)")
                    val priv = bytes("priv")
                    val kem = mlkemAlgs[alg]?.first ?: HPKESuite.of(alg)?.first?.kem?.let {
                        when (it) { HPKEKem.ML_KEM_512 -> MLKEM.ML_KEM_512; HPKEKem.ML_KEM_768 -> MLKEM.ML_KEM_768; HPKEKem.ML_KEM_1024 -> MLKEM.ML_KEM_1024; else -> null }
                    }
                    val suite = HPKESuite.of(alg)?.first
                    if (kem != null) {
                        val key = kem.privateKey(priv)
                        material = Material.KEM(kem, key)
                        pub = jsonObjectOf("kty" to "AKP", "pub" to Base64URL.encode(key.publicKey))
                    } else if (suite != null && suite.kem in setOf(HPKEKem.XWING, HPKEKem.MLKEM768_P256, HPKEKem.MLKEM1024_P384)) {
                        if (priv.size != 32) throw OIDCError.usage("A $alg private key is its 32-octet seed")
                        val publicKey = HybridKEM.expand(suite.kem, priv).publicKey
                        material = Material.Hybrid(suite.kem, priv, publicKey)
                        pub = jsonObjectOf("kty" to "AKP", "pub" to Base64URL.encode(publicKey))
                    } else {
                        throw OIDCError.usage("An AKP key does not decrypt $alg")
                    }
                }
                else -> throw OIDCError.usage("Unsupported key type ${kty ?: "(none)"} for decryption")
            }
            // The public members given must be the ones the private key makes.
            for ((name, value) in pub) {
                if (name == "kty") continue
                jwk.string(name)?.let { if (it != value.stringValue) throw OIDCError.usage("The JWK's $name does not match its private key") }
            }
            pub = pub.with("use", "enc")
            if (alg != null) pub = pub.with("alg", alg)
            val kid = jwk.string("kid") ?: jwkThumbprint(pub)
            pub = pub.with("kid", kid)
            val privateMembers = jwk.filterKeys { it !in pub.keys && it != "key_ops" }
            var private = pub
            for ((k, v) in privateMembers) private = private.with(k, v)
            return JWEDecryptionKey(alg, kid, pub, private, material)
        }

        /**
         * The key kept in [store] under [name], or a new one for [alg] kept there. With a [KeystoreTokenStore] the private
         * key is encrypted at rest under an Android Keystore key. A kept key for another alg is replaced.
         */
        public suspend fun loadOrCreate(store: TokenStore, alg: String, name: String = "oidc-caep-jwe-${alg.lowercase()}"): JWEDecryptionKey {
            store.getJSON(name)?.let { jwk ->
                val key = try { fromJWK(jwk) } catch (e: OIDCError) { null }
                if (key != null && key.canDecrypt(alg)) return key
            }
            val key = generate(alg)
            store.set(name, key.privateJWK.jsonBytes())
            return key
        }
    }
}

private fun fixedOctets(v: BigInteger, size: Int): ByteArray {
    val b = v.toByteArray().let { if (it.size > size) it.copyOfRange(it.size - size, it.size) else it }
    return ByteArray(size - b.size) + b
}

private fun u32(n: Int): ByteArray = byteArrayOf((n ushr 24).toByte(), (n ushr 16).toByte(), (n ushr 8).toByte(), n.toByte())
private fun u16(n: Int): ByteArray = byteArrayOf((n ushr 8).toByte(), n.toByte())

/** The one error every cryptographic failure of a decryption becomes, so that no failure is told from another. */
private fun decryptionFailed(): JOSEError = JOSEError.DecryptionFailed()

// MARK: - KDFs

/** RFC 7518 section 4.6.2 Concat KDF (NIST SP 800-56A), SHA-256. */
internal fun concatKDF(z: ByteArray, keyLength: Int, algorithmID: String, apu: ByteArray, apv: ByteArray): ByteArray {
    val id = algorithmID.encodeToByteArray()
    val otherInfo = u32(id.size) + id + u32(apu.size) + apu + u32(apv.size) + apv + u32(keyLength * 8)
    val out = java.io.ByteArrayOutputStream()
    var counter = 1
    while (out.size() < keyLength) {
        out.write(MessageDigest.getInstance("SHA-256").digest(u32(counter) + z + otherInfo))
        counter++
    }
    return out.toByteArray().copyOf(keyLength)
}

/**
 * The ML-KEM JWE KDF (OUTBOUND_SPEC section 8.2): KMAC256 keyed with the shared secret over
 * `uint32be(len(AlgorithmID)) || AlgorithmID || uint32be(L * 8)`, empty customization, L octets.
 */
internal fun mlkemKDF(sharedSecret: ByteArray, algorithmID: String, length: Int): ByteArray {
    val id = algorithmID.encodeToByteArray()
    val x = u32(id.size) + id + u32(length * 8)
    val kmac = KMAC(256, ByteArray(0))
    kmac.init(KeyParameter(sharedSecret))
    kmac.update(x, 0, x.size)
    return ByteArray(length).also { kmac.doFinal(it, 0, length) }
}

private fun aesUnwrap(kek: ByteArray, wrapped: ByteArray): ByteArray {
    val engine = RFC3394WrapEngine(AESEngine.newInstance())
    engine.init(false, KeyParameter(kek))
    return engine.unwrap(wrapped, 0, wrapped.size)
}

private fun sha3_256(data: ByteArray): ByteArray = ByteArray(32).also { SHA3Digest(256).run { update(data, 0, data.size); doFinal(it, 0) } }

// MARK: - Hybrid KEMs (X-Wing, MLKEM768-P256, MLKEM1024-P384)

/** The hybrid KEMs of draft-irtf-cfrg-concrete-hybrid-kems, as HPKE-8 to HPKE-13 use them (OUTBOUND_SPEC section 8.3). */
internal object HybridKEM {
    private val XWING_LABEL = byteArrayOf(0x5c, 0x2e, 0x2f, 0x2f, 0x5e, 0x5c)

    class Expanded(val mlkem: MLKEMPrivateKeyParameters, val tradPrivate: ByteArray, val tradPublic: ByteArray, val publicKey: ByteArray)

    private fun mlkemOf(kem: HPKEKem) = if (kem == HPKEKem.MLKEM1024_P384) MLKEM.ML_KEM_1024 else MLKEM.ML_KEM_768
    private fun curveOf(kem: HPKEKem) = if (kem == HPKEKem.MLKEM1024_P384) BCCurve.P384 else BCCurve.P256

    /** RandomScalar: the first window of the seed that is a valid scalar (rejection sampling). */
    private fun randomScalar(seed: ByteArray, size: Int, order: BigInteger): BigInteger {
        var start = 0
        while (start + size <= seed.size) {
            val k = BigInteger(1, seed.copyOfRange(start, start + size))
            if (k.signum() != 0 && k < order) return k
            start += size
        }
        throw decryptionFailed()
    }

    /** The key pair from a 32-octet seed: SHAKE256(seed) gives ML-KEM's d || z, then the traditional key's seed. */
    fun expand(kem: HPKEKem, seed: ByteArray): Expanded {
        val pq = mlkemOf(kem)
        if (kem == HPKEKem.XWING) {
            val e = shake256(seed, 96)
            val ml = pq.privateKey(e.copyOfRange(0, 64))
            val skX = e.copyOfRange(64, 96)
            val pkX = X25519PrivateKeyParameters(skX).generatePublicKey().encoded
            return Expanded(ml, skX, pkX, ml.publicKey + pkX)
        }
        val curve = curveOf(kem)
        val tradSeed = if (curve == BCCurve.P256) 128 else 48
        val e = shake256(seed, 64 + tradSeed)
        val ml = pq.privateKey(e.copyOfRange(0, 64))
        val d = randomScalar(e.copyOfRange(64, e.size), curve.fieldSize, curve.domain.n)
        val pk = curve.domain.g.multiply(d).getEncoded(false)
        return Expanded(ml, fixedOctets(d, curve.fieldSize), pk, ml.publicKey + pk)
    }

    /** Decap: the combined shared secret SHA3-256(ss_PQ || ss_T || ct_T || ek_T || Label). */
    fun decap(kem: HPKEKem, seed: ByteArray, enc: ByteArray): ByteArray {
        val k = expand(kem, seed)
        val pq = mlkemOf(kem)
        if (enc.size != kem.encSize) throw decryptionFailed()
        val ctPQ = enc.copyOfRange(0, pq.ciphertextSize)
        val ctT = enc.copyOfRange(pq.ciphertextSize, enc.size)
        val ssPQ = MLKEMExtractor(k.mlkem).extractSecret(ctPQ)
        val (ssT, label) = if (kem == HPKEKem.XWING) {
            val agreement = X25519Agreement().apply { init(X25519PrivateKeyParameters(k.tradPrivate)) }
            ByteArray(32).also { agreement.calculateAgreement(X25519PublicKeyParameters(ctT), it, 0) } to XWING_LABEL
        } else {
            val curve = curveOf(kem)
            val point = curve.point(ctT) ?: throw decryptionFailed()
            val z = ECDHBasicAgreement().apply { init(ECPrivateKeyParameters(BigInteger(1, k.tradPrivate), curve.domain)) }.calculateAgreement(point)
            fixedOctets(z, curve.fieldSize) to (if (kem == HPKEKem.MLKEM1024_P384) "MLKEM1024-P384" else "MLKEM768-P256").encodeToByteArray()
        }
        return sha3_256(ssPQ + ssT + ctT + k.tradPublic + label)
    }
}

// MARK: - HPKE

/** The HPKE `info` of the key-encryption form: "JOSE-HPKE rcpt" || 0xFF || enc || 0xFF (draft-ietf-jose-hpke-encrypt-22). */
private fun hpkeRecipientInfo(enc: String): ByteArray =
    "JOSE-HPKE rcpt".encodeToByteArray() + byteArrayOf(0xff.toByte()) + enc.encodeToByteArray() + byteArrayOf(0xff.toByte())

/** AEAD Open for the HPKE AEADs: AES-128-GCM (1), AES-256-GCM (2), ChaCha20-Poly1305 (3). */
private fun aeadOpen(aead: Int, key: ByteArray, nonce: ByteArray, aad: ByteArray, ct: ByteArray): ByteArray = when (aead) {
    3 -> {
        val c = ChaCha20Poly1305()
        c.init(false, AEADParameters(KeyParameter(key), 128, nonce, aad))
        val out = ByteArray(c.getOutputSize(ct.size))
        val n = c.processBytes(ct, 0, ct.size, out, 0)
        c.doFinal(out, n)
        out
    }
    else -> Cipher.getInstance("AES/GCM/NoPadding").run {
        init(Cipher.DECRYPT_MODE, SecretKeySpec(key, "AES"), GCMParameterSpec(128, nonce))
        updateAAD(aad)
        doFinal(ct)
    }
}

/**
 * HPKE base-mode Open of one message ([ct] with its tag) for [suite]: RFC 9180 (BouncyCastle) for the classical suites,
 * and for the post-quantum ones the KEM's Decap with the one-stage SHAKE256 key schedule of draft-ietf-hpke-hpke
 * (`CombineSecrets_OneStage`, `LabeledDerive`).
 */
private fun hpkeOpen(suite: HPKESuite, material: JWEDecryptionKey.Material, enc: ByteArray, info: ByteArray, aad: ByteArray, ct: ByteArray): ByteArray {
    if (enc.size != suite.kem.encSize) throw decryptionFailed()
    if (!suite.kem.isPostQuantum) {
        val hpke = HPKE(HPKE.mode_base, suite.kem.id.toShort(), suite.kdf.toShort(), suite.aead.toShort())
        val (sk, pk) = when (material) {
            is JWEDecryptionKey.Material.EC -> {
                fixedOctets(material.key.d, material.size) to material.key.parameters.g.multiply(material.key.d).getEncoded(false)
            }
            is JWEDecryptionKey.Material.OKP -> material.raw to if (material.crv == "X25519") {
                X25519PrivateKeyParameters(material.raw).generatePublicKey().encoded
            } else {
                X448PrivateKeyParameters(material.raw).generatePublicKey().encoded
            }
            else -> throw decryptionFailed()
        }
        return hpke.open(enc, hpke.deserializePrivateKey(sk, pk), info, aad, ct, null, null, null)
    }
    val sharedSecret = when (material) {
        is JWEDecryptionKey.Material.KEM -> {
            if (enc.size != material.kem.ciphertextSize) throw decryptionFailed()
            MLKEMExtractor(material.key).extractSecret(enc)
        }
        is JWEDecryptionKey.Material.Hybrid -> HybridKEM.decap(suite.kem, material.seed, enc)
        else -> throw decryptionFailed()
    }
    val suiteID = "HPKE".encodeToByteArray() + u16(suite.kem.id) + u16(suite.kdf) + u16(suite.aead)
    val nn = 12
    val nh = 64
    val length = suite.nk + nn + nh
    // LabeledDerive(ikm, label, context, L) = SHAKE256(ikm || "HPKE-v1" || suite_id || lengthPrefixed(label) || I2OSP(L, 2) || context, L)
    val secrets = u16(0) + u16(sharedSecret.size) + sharedSecret // lengthPrefixed(psk = "") || lengthPrefixed(shared_secret)
    val context = byteArrayOf(0) + u16(0) + u16(info.size) + info // mode_base || lengthPrefixed(psk_id = "") || lengthPrefixed(info)
    val label = "secret".encodeToByteArray()
    val secret = shake256(secrets + "HPKE-v1".encodeToByteArray() + suiteID + u16(label.size) + label + u16(length) + context, length)
    val key = secret.copyOfRange(0, suite.nk)
    val nonce = secret.copyOfRange(suite.nk, suite.nk + nn) // base_nonce XOR sequence number 0
    return aeadOpen(suite.aead, key, nonce, aad, ct)
}

// MARK: - Key management

/** The CEK for one JWE, or (for integrated HPKE) the plaintext itself: see [decryptJWE]. */
private fun unwrapCEK(material: JWEDecryptionKey.Material, alg: String, header: JsonObject, encryptedKey: ByteArray, enc: String?): ByteArray {
    if (alg == "RSA-OAEP-256") {
        val m = material as? JWEDecryptionKey.Material.RSA ?: throw decryptionFailed()
        return Cipher.getInstance("RSA/ECB/OAEPPadding").run {
            init(Cipher.DECRYPT_MODE, m.key, OAEPParameterSpec("SHA-256", "MGF1", MGF1ParameterSpec.SHA256, PSource.PSpecified.DEFAULT))
            doFinal(encryptedKey)
        }
    }
    ecdhAlgs[alg]?.let { kekLength ->
        val m = material as? JWEDecryptionKey.Material.EC ?: throw decryptionFailed()
        val epk = header["epk"].objectValue ?: throw decryptionFailed()
        if (epk.string("kty") != "EC" || epk.string("crv") != m.crv) throw decryptionFailed()
        val x = epk.string("x")?.let(Base64URL::decode) ?: throw decryptionFailed()
        val y = epk.string("y")?.let(Base64URL::decode) ?: throw decryptionFailed()
        if (x.size != m.size || y.size != m.size) throw decryptionFailed()
        val domain = m.key.parameters
        val point = try { domain.validatePublicPoint(domain.curve.decodePoint(byteArrayOf(0x04) + x + y)) } catch (e: Exception) { throw decryptionFailed() }
        val z = fixedOctets(ECDHBasicAgreement().apply { init(m.key) }.calculateAgreement(ECPublicKeyParameters(point, domain)), m.size)
        val apu = header.string("apu")?.let { Base64URL.decode(it) ?: throw decryptionFailed() } ?: ByteArray(0)
        val apv = header.string("apv")?.let { Base64URL.decode(it) ?: throw decryptionFailed() } ?: ByteArray(0)
        return if (kekLength == 0) {
            if (encryptedKey.isNotEmpty()) throw decryptionFailed()
            concatKDF(z, cekLength(enc!!), enc, apu, apv)
        } else {
            aesUnwrap(concatKDF(z, kekLength, alg, apu, apv), encryptedKey)
        }
    }
    mlkemAlgs[alg]?.let { (kem, kekLength) ->
        val m = material as? JWEDecryptionKey.Material.KEM ?: throw decryptionFailed()
        if (m.kem != kem) throw decryptionFailed()
        val ct = header.string("ek")?.let(Base64URL::decode) ?: throw decryptionFailed()
        if (ct.size != kem.ciphertextSize) throw decryptionFailed()
        val ss = MLKEMExtractor(m.key).extractSecret(ct)
        return if (kekLength == 0) {
            if (encryptedKey.isNotEmpty()) throw decryptionFailed()
            mlkemKDF(ss, enc!!, cekLength(enc))
        } else {
            aesUnwrap(mlkemKDF(ss, alg, kekLength), encryptedKey)
        }
    }
    val (suite, ke) = HPKESuite.of(alg) ?: throw decryptionFailed()
    if (!ke) throw decryptionFailed() // integrated HPKE is opened in decryptJWE
    val ek = header.string("ek")?.let(Base64URL::decode) ?: throw decryptionFailed()
    return hpkeOpen(suite, material, ek, hpkeRecipientInfo(enc!!), ByteArray(0), encryptedKey)
}

/** Opens integrated HPKE (`HPKE-n`): the JWE Encrypted Key is the encapsulated key, the ciphertext carries the tag. */
internal fun JWEDecryptionKey.openIntegrated(suite: HPKESuite, encapsulated: ByteArray, protectedB64: String, ciphertext: ByteArray): ByteArray =
    hpkeOpen(suite, material, encapsulated, ByteArray(0), protectedB64.encodeToByteArray(), ciphertext)

// MARK: - Content

/** Decrypts JWE content (RFC 7518 sections 5.2 and 5.3) with [cek]; AAD is ASCII(b64u(protected header)). */
private fun decryptContent(enc: String, cek: ByteArray, iv: ByteArray, ciphertext: ByteArray, tag: ByteArray, aad: ByteArray): ByteArray {
    if (cek.size != cekLength(enc)) throw decryptionFailed()
    gcmEncs[enc]?.let {
        if (iv.size != 12 || tag.size != 16) throw decryptionFailed()
        return Cipher.getInstance("AES/GCM/NoPadding").run {
            init(Cipher.DECRYPT_MODE, SecretKeySpec(cek, "AES"), GCMParameterSpec(128, iv))
            updateAAD(aad)
            doFinal(ciphertext + tag)
        }
    }
    // AES_CBC_HMAC_SHA2: MAC_KEY || ENC_KEY; the tag is the first half of HMAC(aad || iv || ciphertext || AL).
    val half = cek.size / 2
    if (iv.size != 16 || tag.size != half) throw decryptionFailed()
    val al = ByteArray(8).also { val bits = aad.size.toLong() * 8; for (i in 0 until 8) it[i] = (bits ushr (56 - 8 * i)).toByte() }
    val mac = Mac.getInstance("HmacSHA${half * 16}").run {
        init(SecretKeySpec(cek.copyOfRange(0, half), "HmacSHA${half * 16}"))
        doFinal(aad + iv + ciphertext + al)
    }.copyOf(half)
    if (!MessageDigest.isEqual(mac, tag)) throw decryptionFailed()
    return Cipher.getInstance("AES/CBC/PKCS5Padding").run {
        init(Cipher.DECRYPT_MODE, SecretKeySpec(cek.copyOfRange(half, cek.size), "AES"), IvParameterSpec(iv))
        doFinal(ciphertext)
    }
}

// MARK: - Decrypting a JWE

/** What a JWE may use: [algs] (the registered alg), [encs] (the registered enc, or the policy's set). */
internal class JWEPolicy(val algs: Set<String>, val encs: Set<String>)

/** A decrypted JWE: its protected header and plaintext. */
internal class DecryptedJWE(val header: JsonObject, val plaintext: ByteArray)

/**
 * Decrypts a compact JWE with the first of [keys] that fits its `alg` (and its `kid`, when one of the keys has it).
 * Header and policy problems are [JOSEError.Invalid] / [JOSEError.AlgNotAllowed]; every cryptographic failure, whatever
 * its cause (a wrong key, a bad tag, a bad key wrap, a malformed `ek` or `epk`), is the one [JOSEError.DecryptionFailed].
 */
internal fun decryptJWE(token: String, keys: List<JWEDecryptionKey>, policy: JWEPolicy): DecryptedJWE {
    val parts = token.split(".")
    if (parts.size != 5) throw JOSEError.Invalid("Invalid Compact JWE")
    val headerBytes = Base64URL.decode(parts[0]) ?: throw JOSEError.Invalid("Invalid JWE Protected Header")
    val header = (try { parseJson(headerBytes) } catch (e: Exception) { null }) as? JsonObject ?: throw JOSEError.Invalid("Invalid JWE Protected Header")
    val alg = header.string("alg") ?: throw JOSEError.Invalid("JWE header has no alg")
    val enc = header.string("enc")
    if (header["crit"] != null) throw JOSEError.NotSupported("Extension Header Parameter in crit is not recognized")
    if (header["zip"] != null) throw JOSEError.NotSupported("JWE compression (zip) is refused")
    if (alg !in jweKeyManagementAlgorithms || alg !in policy.algs) throw JOSEError.AlgNotAllowed("\"alg\" (Algorithm) Header Parameter value not allowed")
    val integrated = HPKESuite.of(alg)?.takeIf { !it.second }?.first
    if (integrated != null) {
        if (enc != null) throw JOSEError.Invalid("Integrated HPKE has no enc")
    } else if (enc == null || enc !in jweContentEncryptionAlgorithms || enc !in policy.encs) {
        throw JOSEError.AlgNotAllowed("\"enc\" (Encryption Algorithm) Header Parameter value not allowed")
    }
    val segments = parts.drop(1).map { Base64URL.decode(it) ?: throw JOSEError.Invalid("Invalid Compact JWE encoding") }
    val (encryptedKey, iv, ciphertext, tag) = segments
    val fitting = keys.filter { it.canDecrypt(alg) }
    val kid = header.string("kid")
    val candidates = fitting.filter { it.kid == kid }.ifEmpty { fitting }
    if (candidates.isEmpty()) throw JOSEError.NoMatchingKey()
    val aad = parts[0].encodeToByteArray()
    for (key in candidates) {
        val plaintext = try {
            if (integrated != null) {
                if (iv.isNotEmpty() || tag.isNotEmpty()) throw decryptionFailed()
                key.openIntegrated(integrated, encryptedKey, parts[0], ciphertext)
            } else {
                // A failed key unwrap continues with a random CEK, so it fails at the tag like any other (RFC 7516 section 11.5).
                val e = enc!!
                val cek = try { key.decrypt(alg, header, encryptedKey, e) } catch (x: Exception) { null }
                    ?.takeIf { it.size == cekLength(e) } ?: ByteArray(cekLength(e)).also(jweRandom::nextBytes)
                decryptContent(e, cek, iv, ciphertext, tag, aad)
            }
        } catch (e: Exception) {
            null
        }
        if (plaintext != null) return DecryptedJWE(header, plaintext)
    }
    throw decryptionFailed()
}
