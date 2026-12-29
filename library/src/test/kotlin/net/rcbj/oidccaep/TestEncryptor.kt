// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT
//
// A JWE encryptor for the tests only (the library decrypts and never encrypts): it encrypts to the public JWK of a key
// the library generated, so that every alg and enc can be round-tripped through keys this library makes, on top of the
// iya-sts vectors that cover keys iya-sts made. Written from OUTBOUND_SPEC.md section 8 and the public drafts.

package net.rcbj.oidccaep

import kotlinx.serialization.json.JsonObject
import org.bouncycastle.crypto.agreement.ECDHBasicAgreement
import org.bouncycastle.crypto.agreement.X25519Agreement
import org.bouncycastle.crypto.digests.SHA3Digest
import org.bouncycastle.crypto.engines.AESEngine
import org.bouncycastle.crypto.engines.RFC3394WrapEngine
import org.bouncycastle.crypto.generators.ECKeyPairGenerator
import org.bouncycastle.crypto.hpke.HPKE
import org.bouncycastle.crypto.kems.MLKEMGenerator
import org.bouncycastle.crypto.modes.ChaCha20Poly1305
import org.bouncycastle.crypto.params.AEADParameters
import org.bouncycastle.crypto.params.ECKeyGenerationParameters
import org.bouncycastle.crypto.params.ECPrivateKeyParameters
import org.bouncycastle.crypto.params.ECPublicKeyParameters
import org.bouncycastle.crypto.params.KeyParameter
import org.bouncycastle.crypto.params.MLKEMPublicKeyParameters
import org.bouncycastle.crypto.params.X25519PrivateKeyParameters
import org.bouncycastle.crypto.params.X25519PublicKeyParameters
import java.math.BigInteger
import java.security.KeyFactory
import java.security.SecureRandom
import java.security.spec.MGF1ParameterSpec
import java.security.spec.RSAPublicKeySpec
import javax.crypto.Cipher
import javax.crypto.Mac
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.IvParameterSpec
import javax.crypto.spec.OAEPParameterSpec
import javax.crypto.spec.PSource
import javax.crypto.spec.SecretKeySpec

private val rnd = SecureRandom()

private fun b(jwk: JsonObject, name: String): ByteArray = Base64URL.decode(jwk.string(name)!!)!!
private fun fixed(v: BigInteger, size: Int): ByteArray {
    val x = v.toByteArray().let { if (it.size > size) it.copyOfRange(it.size - size, it.size) else it }
    return ByteArray(size - x.size) + x
}
private fun be16(n: Int) = byteArrayOf((n ushr 8).toByte(), n.toByte())
private fun random(n: Int) = ByteArray(n).also(rnd::nextBytes)
private val cekSizes = mapOf("A128GCM" to 16, "A192GCM" to 24, "A256GCM" to 32, "A128CBC-HS256" to 32, "A192CBC-HS384" to 48, "A256CBC-HS512" to 64)

private fun curveOf(crv: String): BCCurve = when (crv) {
    "P-256" -> BCCurve.P256
    "P-384" -> BCCurve.P384
    else -> error("test encryptor: no $crv")
}

private fun ecDomain(crv: String) = when (crv) {
    "P-521" -> org.bouncycastle.crypto.params.ECNamedDomainParameters.lookup(org.bouncycastle.asn1.sec.SECObjectIdentifiers.secp521r1)
    else -> curveOf(crv).domain
}

private fun aesWrap(kek: ByteArray, key: ByteArray): ByteArray =
    RFC3394WrapEngine(AESEngine.newInstance()).run { init(true, KeyParameter(kek)); wrap(key, 0, key.size) }

/** Content encryption: returns iv, ciphertext, tag. */
private fun encryptContent(enc: String, cek: ByteArray, plaintext: ByteArray, aad: ByteArray): Triple<ByteArray, ByteArray, ByteArray> {
    if (enc.endsWith("GCM")) {
        val iv = random(12)
        val out = Cipher.getInstance("AES/GCM/NoPadding").run {
            init(Cipher.ENCRYPT_MODE, SecretKeySpec(cek, "AES"), GCMParameterSpec(128, iv)); updateAAD(aad); doFinal(plaintext)
        }
        return Triple(iv, out.copyOfRange(0, out.size - 16), out.copyOfRange(out.size - 16, out.size))
    }
    val half = cek.size / 2
    val iv = random(16)
    val ct = Cipher.getInstance("AES/CBC/PKCS5Padding").run { init(Cipher.ENCRYPT_MODE, SecretKeySpec(cek.copyOfRange(half, cek.size), "AES"), IvParameterSpec(iv)); doFinal(plaintext) }
    val al = ByteArray(8).also { val bits = aad.size.toLong() * 8; for (i in 0 until 8) it[i] = (bits ushr (56 - 8 * i)).toByte() }
    val tag = Mac.getInstance("HmacSHA${half * 16}").run { init(SecretKeySpec(cek.copyOfRange(0, half), "HmacSHA${half * 16}")); doFinal(aad + iv + ct + al) }.copyOf(half)
    return Triple(iv, ct, tag)
}

/** The HPKE suite parameters (kem id, kdf id, aead id, Nk) of an HPKE alg. */
private fun suiteOf(alg: String) = HPKESuite.of(alg)!!.first

/** Encap for the post-quantum HPKE KEMs: (shared secret, enc). */
private fun pqEncap(kem: HPKEKem, pub: ByteArray): Pair<ByteArray, ByteArray> {
    fun mlkem(set: MLKEM, ek: ByteArray): Pair<ByteArray, ByteArray> {
        val s = MLKEMGenerator(rnd).generateEncapsulated(MLKEMPublicKeyParameters(set.params, ek))
        return s.secret to s.encapsulation
    }
    return when (kem) {
        HPKEKem.ML_KEM_512 -> mlkem(MLKEM.ML_KEM_512, pub)
        HPKEKem.ML_KEM_768 -> mlkem(MLKEM.ML_KEM_768, pub)
        HPKEKem.ML_KEM_1024 -> mlkem(MLKEM.ML_KEM_1024, pub)
        HPKEKem.XWING -> {
            val (ssM, ctM) = mlkem(MLKEM.ML_KEM_768, pub.copyOfRange(0, 1184))
            val pkX = pub.copyOfRange(1184, 1216)
            val eph = X25519PrivateKeyParameters(rnd)
            val ctX = eph.generatePublicKey().encoded
            val ssX = ByteArray(32).also { X25519Agreement().run { init(eph); calculateAgreement(X25519PublicKeyParameters(pkX), it, 0) } }
            val label = byteArrayOf(0x5c, 0x2e, 0x2f, 0x2f, 0x5e, 0x5c)
            sha3(ssM + ssX + ctX + pkX + label) to (ctM + ctX)
        }
        else -> {
            val p384 = kem == HPKEKem.MLKEM1024_P384
            val set = if (p384) MLKEM.ML_KEM_1024 else MLKEM.ML_KEM_768
            val curve = if (p384) BCCurve.P384 else BCCurve.P256
            val (ssM, ctM) = mlkem(set, pub.copyOfRange(0, set.publicKeySize))
            val pkT = pub.copyOfRange(set.publicKeySize, pub.size)
            val eph = ECKeyPairGenerator().apply { init(ECKeyGenerationParameters(curve.domain, rnd)) }.generateKeyPair()
            val ctT = (eph.public as ECPublicKeyParameters).q.getEncoded(false)
            val ssT = fixed(ECDHBasicAgreement().run { init(eph.private); calculateAgreement(curve.point(pkT)) }, curve.fieldSize)
            sha3(ssM + ssT + ctT + pkT + (if (p384) "MLKEM1024-P384" else "MLKEM768-P256").encodeToByteArray()) to (ctM + ctT)
        }
    }
}

private fun sha3(d: ByteArray) = ByteArray(32).also { SHA3Digest(256).run { update(d, 0, d.size); doFinal(it, 0) } }

/** HPKE base-mode single-shot Seal: (enc, ciphertext || tag). */
private fun hpkeSeal(alg: String, recipient: JsonObject, info: ByteArray, aad: ByteArray, pt: ByteArray): Pair<ByteArray, ByteArray> {
    val s = suiteOf(alg)
    if (!s.kem.isPostQuantum) {
        val hpke = HPKE(HPKE.mode_base, s.kem.id.toShort(), s.kdf.toShort(), s.aead.toShort())
        val pk = when (recipient.string("kty")) {
            "EC" -> byteArrayOf(4) + b(recipient, "x") + b(recipient, "y")
            else -> b(recipient, "x")
        }
        val out = hpke.seal(hpke.deserializePublicKey(pk), info, aad, pt, null, null, null)
        return out[1] to out[0]
    }
    val (ss, enc) = pqEncap(s.kem, b(recipient, "pub"))
    val suiteID = "HPKE".encodeToByteArray() + be16(s.kem.id) + be16(s.kdf) + be16(s.aead)
    val len = s.nk + 12 + 64
    val label = "secret".encodeToByteArray()
    val secret = shake256(be16(0) + be16(ss.size) + ss + "HPKE-v1".encodeToByteArray() + suiteID + be16(label.size) + label + be16(len) +
        byteArrayOf(0) + be16(0) + be16(info.size) + info, len)
    val key = secret.copyOfRange(0, s.nk)
    val nonce = secret.copyOfRange(s.nk, s.nk + 12)
    val ct = if (s.aead == 3) {
        val c = ChaCha20Poly1305().apply { init(true, AEADParameters(KeyParameter(key), 128, nonce, aad)) }
        val out = ByteArray(c.getOutputSize(pt.size))
        c.doFinal(out, c.processBytes(pt, 0, pt.size, out, 0)); out
    } else {
        Cipher.getInstance("AES/GCM/NoPadding").run { init(Cipher.ENCRYPT_MODE, SecretKeySpec(key, "AES"), GCMParameterSpec(128, nonce)); updateAAD(aad); doFinal(pt) }
    }
    return enc to ct
}

/** Encrypts [plaintext] to [recipient] (a public JWK) as a compact JWE with [alg] and [enc] (null for integrated HPKE). */
fun testEncryptJWE(plaintext: ByteArray, recipient: JsonObject, alg: String, enc: String?, cty: String? = null): String {
    var header = jsonObjectOf("alg" to alg, "enc" to enc, "typ" to "JWT", "kid" to recipient.string("kid"), "cty" to cty)
    fun finish(h: JsonObject, encryptedKey: ByteArray, cek: ByteArray): String {
        val p = Base64URL.encode(h.jsonBytes())
        val (iv, ct, tag) = encryptContent(enc!!, cek, plaintext, p.encodeToByteArray())
        return listOf(p, Base64URL.encode(encryptedKey), Base64URL.encode(iv), Base64URL.encode(ct), Base64URL.encode(tag)).joinToString(".")
    }
    when {
        alg == "RSA-OAEP-256" -> {
            val pub = KeyFactory.getInstance("RSA").generatePublic(RSAPublicKeySpec(BigInteger(1, b(recipient, "n")), BigInteger(1, b(recipient, "e"))))
            val cek = random(cekSizes.getValue(enc!!))
            val ek = Cipher.getInstance("RSA/ECB/OAEPPadding").run {
                init(Cipher.ENCRYPT_MODE, pub, OAEPParameterSpec("SHA-256", "MGF1", MGF1ParameterSpec.SHA256, PSource.PSpecified.DEFAULT)); doFinal(cek)
            }
            return finish(header, ek, cek)
        }
        alg.startsWith("ECDH-ES") -> {
            val crv = recipient.string("crv")!!
            val domain = ecDomain(crv)
            val size = (domain.curve.fieldSize + 7) / 8
            val pubPoint = domain.curve.decodePoint(byteArrayOf(4) + b(recipient, "x") + b(recipient, "y"))
            val eph = ECKeyPairGenerator().apply { init(ECKeyGenerationParameters(domain, rnd)) }.generateKeyPair()
            val q = (eph.public as ECPublicKeyParameters).q.normalize()
            val z = fixed(ECDHBasicAgreement().run { init(eph.private as ECPrivateKeyParameters); calculateAgreement(ECPublicKeyParameters(pubPoint, domain)) }, size)
            header = header.with("epk", jsonObjectOf("kty" to "EC", "crv" to crv, "x" to Base64URL.encode(fixed(q.affineXCoord.toBigInteger(), size)),
                "y" to Base64URL.encode(fixed(q.affineYCoord.toBigInteger(), size))))
            val kw = mapOf("ECDH-ES+A128KW" to 16, "ECDH-ES+A192KW" to 24, "ECDH-ES+A256KW" to 32)[alg]
            return if (kw == null) {
                finish(header, ByteArray(0), concatKDF(z, cekSizes.getValue(enc!!), enc, ByteArray(0), ByteArray(0)))
            } else {
                val cek = random(cekSizes.getValue(enc!!))
                finish(header, aesWrap(concatKDF(z, kw, alg, ByteArray(0), ByteArray(0)), cek), cek)
            }
        }
        alg.startsWith("ML-KEM") -> {
            val set = when { alg.startsWith("ML-KEM-512") -> MLKEM.ML_KEM_512; alg.startsWith("ML-KEM-768") -> MLKEM.ML_KEM_768; else -> MLKEM.ML_KEM_1024 }
            val s = MLKEMGenerator(rnd).generateEncapsulated(MLKEMPublicKeyParameters(set.params, b(recipient, "pub")))
            header = header.with("ek", Base64URL.encode(s.encapsulation))
            return if (!alg.contains("+")) {
                finish(header, ByteArray(0), mlkemKDF(s.secret, enc!!, cekSizes.getValue(enc)))
            } else {
                val kek = mlkemKDF(s.secret, alg, mapOf(MLKEM.ML_KEM_512 to 16, MLKEM.ML_KEM_768 to 24, MLKEM.ML_KEM_1024 to 32).getValue(set))
                val cek = random(cekSizes.getValue(enc!!))
                finish(header, aesWrap(kek, cek), cek)
            }
        }
        alg.endsWith("-KE") -> {
            val cek = random(cekSizes.getValue(enc!!))
            val info = "JOSE-HPKE rcpt".encodeToByteArray() + byteArrayOf(-1) + enc.encodeToByteArray() + byteArrayOf(-1)
            val (encapsulated, sealedCEK) = hpkeSeal(alg, recipient, info, ByteArray(0), cek)
            return finish(header.with("ek", Base64URL.encode(encapsulated)), sealedCEK, cek)
        }
        else -> {
            val p = Base64URL.encode(header.jsonBytes())
            val (encapsulated, ct) = hpkeSeal(alg, recipient, ByteArray(0), p.encodeToByteArray(), plaintext)
            return listOf(p, Base64URL.encode(encapsulated), "", Base64URL.encode(ct), "").joinToString(".")
        }
    }
}

/**
 * RFC 7518 section 4.6.2 Concat KDF (NIST SP 800-56A), SHA-256: the test encryptor's own, independent of the Nimbus
 * one the library decrypts ECDH-ES with.
 */
internal fun concatKDF(z: ByteArray, keyLength: Int, algorithmID: String, apu: ByteArray, apv: ByteArray): ByteArray {
    fun u32(n: Int): ByteArray = byteArrayOf((n ushr 24).toByte(), (n ushr 16).toByte(), (n ushr 8).toByte(), n.toByte())
    val id = algorithmID.encodeToByteArray()
    val otherInfo = u32(id.size) + id + u32(apu.size) + apu + u32(apv.size) + apv + u32(keyLength * 8)
    val out = java.io.ByteArrayOutputStream()
    var counter = 1
    while (out.size() < keyLength) {
        out.write(java.security.MessageDigest.getInstance("SHA-256").digest(u32(counter) + z + otherInfo))
        counter++
    }
    return out.toByteArray().copyOf(keyLength)
}
