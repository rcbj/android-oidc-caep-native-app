// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

package net.rcbj.oidccaep

import android.content.Context
import android.content.SharedPreferences
import android.content.pm.PackageManager
import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyInfo
import android.security.keystore.KeyProperties
import android.security.keystore.StrongBoxUnavailableException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import kotlinx.serialization.json.JsonObject
import java.security.KeyFactory
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.PrivateKey
import java.security.Signature
import java.security.interfaces.ECPublicKey
import java.security.spec.ECGenParameterSpec
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.SecretKeyFactory
import javax.crypto.spec.GCMParameterSpec

private const val ANDROID_KEYSTORE = "AndroidKeyStore"

/** Where a Keystore key lives: StrongBox (a separate secure chip), the TEE, or software. */
public enum class KeySecurityLevel(public val description: String) {
    STRONGBOX("StrongBox (a separate secure element)"),
    TRUSTED_ENVIRONMENT("the Trusted Execution Environment (TEE)"),
    SOFTWARE("software (no secure hardware on this device)"),
    UNKNOWN("the Android Keystore"),
}

private fun securityLevelOf(key: java.security.Key): KeySecurityLevel = try {
    val info = when (key) {
        is PrivateKey -> KeyFactory.getInstance(key.algorithm, ANDROID_KEYSTORE).getKeySpec(key, KeyInfo::class.java)
        is SecretKey -> SecretKeyFactory.getInstance(key.algorithm, ANDROID_KEYSTORE).getKeySpec(key, KeyInfo::class.java) as KeyInfo
        else -> null
    }
    when {
        info == null -> KeySecurityLevel.UNKNOWN
        Build.VERSION.SDK_INT >= 31 -> when (info.securityLevel) {
            KeyProperties.SECURITY_LEVEL_STRONGBOX -> KeySecurityLevel.STRONGBOX
            KeyProperties.SECURITY_LEVEL_TRUSTED_ENVIRONMENT -> KeySecurityLevel.TRUSTED_ENVIRONMENT
            KeyProperties.SECURITY_LEVEL_SOFTWARE -> KeySecurityLevel.SOFTWARE
            else -> KeySecurityLevel.UNKNOWN
        }
        @Suppress("DEPRECATION") info.isInsideSecureHardware -> KeySecurityLevel.TRUSTED_ENVIRONMENT
        else -> KeySecurityLevel.SOFTWARE
    }
} catch (e: Exception) {
    KeySecurityLevel.UNKNOWN
}

private fun androidKeyStore(): KeyStore = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }

/** The Keystore curve, its field size and digest for each ECDSA DPoP algorithm the Keystore can hold. */
private val keystoreCurves = mapOf(
    "ES256" to Triple("secp256r1", 32, KeyProperties.DIGEST_SHA256),
    "ES384" to Triple("secp384r1", 48, KeyProperties.DIGEST_SHA384),
    "ES512" to Triple("secp521r1", 66, KeyProperties.DIGEST_SHA512),
)

/** The DPoP algorithm of a Keystore EC public key, by its curve's field size (the Keystore holds only the NIST curves). */
private fun keystoreAlgOf(pub: ECPublicKey): String? = when (pub.params.curve.field.fieldSize) {
    256 -> "ES256"
    384 -> "ES384"
    521 -> "ES512"
    else -> null
}

/**
 * A DPoP key generated in the Android Keystore: ES256 (P-256), ES384 (P-384) or ES512 (P-521). A P-256 key goes in
 * StrongBox when the device has one (StrongBox holds P-256 only), else in the TEE; P-384 and P-521 keys go in the TEE.
 * The private key never leaves the secure hardware: the app can ask it to sign, but nothing (not the app, not malware
 * running as the app) can read it out, so stolen access and refresh tokens are useless on any other device. This is
 * the Android counterpart of the Secure Enclave on Apple platforms.
 *
 * The Keystore holds no post-quantum, EdDSA or secp256k1 key: for those, use a [SoftwareKeyStore]
 * ([postQuantumDPoPKeyStore]).
 */
public class AndroidKeystoreKeyStore(
    /** The Keystore alias of the key. */
    public val alias: String = "oidc-caep-dpop",
    /** Try StrongBox first (when the device has it; P-256 only). */
    public val preferStrongBox: Boolean = true,
    private val context: Context? = null,
) : DPoPKeyStore {
    override val supportedAlgorithms: List<String> get() = listOf("ES256", "ES384", "ES512")
    override val isExtractable: Boolean get() = false

    /** Where the key currently held lives, or null when there is none. */
    public suspend fun securityLevel(): KeySecurityLevel? = withContext(Dispatchers.IO) {
        (androidKeyStore().getKey(alias, null) as? PrivateKey)?.let(::securityLevelOf)
    }

    override suspend fun load(alg: String): JWSSigner? = withContext(Dispatchers.IO) {
        if (alg !in keystoreCurves) return@withContext null
        val ks = androidKeyStore()
        val key = ks.getKey(alias, null) as? PrivateKey ?: return@withContext null
        val pub = ks.getCertificate(alias)?.publicKey as? ECPublicKey ?: return@withContext null
        if (keystoreAlgOf(pub) != alg) return@withContext null
        KeystoreSigner(alg, key, pub)
    }

    override suspend fun create(alg: String): JWSSigner = withContext(Dispatchers.IO) {
        val (curve, _, digest) = keystoreCurves[alg]
            ?: throw OIDCError.usage("The Android Keystore key store holds P-256, P-384 and P-521 keys (ES256, ES384, ES512), not $alg; use a SoftwareKeyStore")
        fun spec(strongBox: Boolean) = KeyGenParameterSpec.Builder(alias, KeyProperties.PURPOSE_SIGN)
            .setAlgorithmParameterSpec(ECGenParameterSpec(curve))
            .setDigests(digest)
            .apply { if (strongBox) setIsStrongBoxBacked(true) }
            .build()
        val generator = KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, ANDROID_KEYSTORE)
        val hasStrongBox = alg == "ES256" && (context?.packageManager?.hasSystemFeature(PackageManager.FEATURE_STRONGBOX_KEYSTORE) ?: true)
        val pair = try {
            if (preferStrongBox && hasStrongBox) {
                try {
                    generator.initialize(spec(true))
                    generator.generateKeyPair()
                } catch (e: StrongBoxUnavailableException) {
                    generator.initialize(spec(false))
                    generator.generateKeyPair()
                }
            } else {
                generator.initialize(spec(false))
                generator.generateKeyPair()
            }
        } catch (e: Exception) {
            throw OIDCError(OIDCError.Kind.GENERAL, "The Android Keystore could not create a key: ${e.message}", code = "keystore_unavailable", cause = e)
        }
        KeystoreSigner(alg, pair.private, pair.public as ECPublicKey)
    }

    override suspend fun delete(): Unit = withContext(Dispatchers.IO) {
        androidKeyStore().deleteEntry(alias)
    }
}

private class KeystoreSigner(override val alg: String, private val key: PrivateKey, publicKey: ECPublicKey) : JWSSigner {
    private val size = keystoreCurves.getValue(alg).second
    override val publicJWK: JsonObject = ecPublicJWK(publicKey, mapOf("ES256" to "P-256", "ES384" to "P-384", "ES512" to "P-521").getValue(alg), size)
    override fun sign(data: ByteArray): ByteArray {
        val der = Signature.getInstance("SHA${alg.takeLast(3)}withECDSA").run { initSign(key); update(data); sign() }
        return derToRaw(der, size)
    }
}

/** The best place for a DPoP key on this device: the Android Keystore (StrongBox when present, else the TEE). */
public fun preferredDPoPKeyStore(context: Context, alias: String = "${context.packageName}.oidc-dpop"): AndroidKeystoreKeyStore =
    AndroidKeystoreKeyStore(alias, preferStrongBox = true, context = context)

/**
 * A DPoP key store for the algorithms the Android Keystore cannot hold (ML-DSA, SLH-DSA, the composites, EdDSA,
 * ES256K, RSA): a [SoftwareKeyStore] in a [KeystoreTokenStore] of its own, so the private key is encrypted at rest
 * under an AES-256 key the Keystore holds. The trade-off against [preferredDPoPKeyStore]: the private key is decrypted
 * into the app's memory to sign, so code running as the app could read it out; a copy of the app's files cannot.
 */
public fun postQuantumDPoPKeyStore(context: Context, name: String = "${context.packageName}.oidc-dpop-software"): SoftwareKeyStore =
    SoftwareKeyStore(KeystoreTokenStore(context, fileName = "$name.keys", keyAlias = "$name.wrap"), name = "dpop-key")

/**
 * The token cache's keys in the Android Keystore: an AES-256-GCM key under [alias] and an HMAC-SHA-256 key under
 * `"$alias.index"`, generated the first time, in StrongBox when the device has one (else the TEE), never exported.
 * The Keystore chooses each envelope's nonce (it refuses a caller's IV), which the envelope records as usual.
 *
 * The constructor throws when the Keystore cannot hold the keys; [androidKeystoreCacheKeyProvider] is the version
 * that never fails.
 */
public class AndroidKeystoreCacheKeyProvider(
    public val alias: String = DEFAULT_CACHE_KEY_ALIAS,
    preferStrongBox: Boolean = true,
    context: Context? = null,
) : CacheKeyProvider {
    private val seal: CacheKeyProvider.CacheKey
    private val index: SecretKey

    init {
        val ks = androidKeyStore()
        val hasStrongBox = preferStrongBox && (context?.packageManager?.hasSystemFeature(PackageManager.FEATURE_STRONGBOX_KEYSTORE) ?: true)
        val aes = (ks.getKey(alias, null) as? SecretKey) ?: generate(KeyProperties.KEY_ALGORITHM_AES, hasStrongBox) { strongBox ->
            KeyGenParameterSpec.Builder(alias, KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .setKeySize(256)
                .apply { if (strongBox) setIsStrongBoxBacked(true) }
                .build()
        }
        val indexAlias = "$alias.index"
        index = (ks.getKey(indexAlias, null) as? SecretKey) ?: generate(KeyProperties.KEY_ALGORITHM_HMAC_SHA256, hasStrongBox) { strongBox ->
            KeyGenParameterSpec.Builder(indexAlias, KeyProperties.PURPOSE_SIGN)
                .setDigests(KeyProperties.DIGEST_SHA256)
                .apply { if (strongBox) setIsStrongBoxBacked(true) }
                .build()
        }
        // The kid names the alias, so it is the same after a relaunch; it says nothing about the key.
        seal = CacheKeyProvider.CacheKey("aks-" + Base64URL.encode(sha256(alias).copyOf(6)), aes)
    }

    private fun generate(algorithm: String, strongBox: Boolean, spec: (Boolean) -> KeyGenParameterSpec): SecretKey {
        val generator = KeyGenerator.getInstance(algorithm, ANDROID_KEYSTORE)
        if (strongBox) {
            try {
                generator.init(spec(true))
                return generator.generateKey()
            } catch (e: StrongBoxUnavailableException) {
                // No StrongBox after all: the TEE.
            }
        }
        generator.init(spec(false))
        return generator.generateKey()
    }

    /** Where the sealing key lives. */
    public fun securityLevel(): KeySecurityLevel = securityLevelOf(seal.key)

    override fun current(): CacheKeyProvider.CacheKey = seal
    override fun byId(kid: String): SecretKey? = if (kid == seal.kid) seal.key else null
    override fun indexKey(): SecretKey = index
    override fun toString(): String = "AndroidKeystoreCacheKeyProvider[alias=$alias, keys=<redacted>]"

    public companion object {
        public const val DEFAULT_CACHE_KEY_ALIAS: String = "net.rcbj.oidccaep.token-cache"
    }
}

/**
 * The default token cache keys: [AndroidKeystoreCacheKeyProvider], made the first time a key is needed. Wherever that
 * fails (no Keystore, as in a JVM or Robolectric unit test; a key that cannot be generated; a key that later stops
 * working), it falls back silently to [CacheKeyProvider.random], an in-memory key for this process: entries sealed
 * under the Keystore key then no longer open, which is no session.
 */
public fun androidKeystoreCacheKeyProvider(
    alias: String = AndroidKeystoreCacheKeyProvider.DEFAULT_CACHE_KEY_ALIAS,
    context: Context? = null,
): CacheKeyProvider = FallbackCacheKeyProvider("Android Keystore $alias, or in memory") { AndroidKeystoreCacheKeyProvider(alias, true, context) }

/**
 * Tokens (and an [AccountManager]'s account list) in the app's private storage, each value encrypted with AES-256-GCM
 * under a key held in the Android Keystore (the key never leaves it), with the item's name as associated data. They
 * survive relaunches, so every signed-in account stays signed in.
 *
 * Pair it with DPoP ([AndroidKeystoreKeyStore]): a DPoP-bound refresh token is useless without the key it is bound to.
 * Exclude the preferences file from backups (the demo turns backups off): the encryption key cannot be restored on
 * another device, so a restored file would be unreadable anyway.
 */
public class KeystoreTokenStore(
    context: Context,
    /** The SharedPreferences file the encrypted values are kept in. */
    public val fileName: String = "${context.packageName}.oidc-tokens",
    /** The Keystore alias of the encryption key. */
    public val keyAlias: String = "${context.packageName}.oidc-tokens-key",
    /**
     * The keys [TokenManager] and [AccountManager] seal entries with before this store encrypts them again: Keystore
     * keys under `"$keyAlias.cache"`, so entries survive a relaunch. An entry no key here can open (the key was lost
     * with a reinstall or a backup restored on another device, or the Keystore failed) is no session, and is kept;
     * one whose tag fails under a key held here is deleted (docs/token-cache.md).
     */
    override val cacheKeyProvider: CacheKeyProvider? = androidKeystoreCacheKeyProvider("$keyAlias.cache", context.applicationContext),
) : TokenStore {
    private val prefs: SharedPreferences = context.applicationContext.getSharedPreferences(fileName, Context.MODE_PRIVATE)
    private val casLock = synchronized(fileLocks) { fileLocks.getOrPut(fileName) { kotlinx.coroutines.sync.Mutex() } }

    /** Where the encryption key lives. */
    public suspend fun securityLevel(): KeySecurityLevel = withContext(Dispatchers.IO) { securityLevelOf(secretKey()) }

    private fun secretKey(): SecretKey {
        val ks = androidKeyStore()
        (ks.getKey(keyAlias, null) as? SecretKey)?.let { return it }
        val generator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, ANDROID_KEYSTORE)
        generator.init(KeyGenParameterSpec.Builder(keyAlias, KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setKeySize(256)
            .build())
        return generator.generateKey()
    }

    override suspend fun get(key: String): ByteArray? = withContext(Dispatchers.IO) {
        val stored = prefs.getString(key, null) ?: return@withContext null
        val blob = Base64URL.decode(stored) ?: return@withContext null
        if (blob.size < 13) return@withContext null
        try {
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(Cipher.DECRYPT_MODE, secretKey(), GCMParameterSpec(128, blob.copyOfRange(0, 12)))
            cipher.updateAAD(key.encodeToByteArray())
            cipher.doFinal(blob.copyOfRange(12, blob.size))
        } catch (e: Exception) {
            OIDCLog.log(OIDCLog.Level.WARNING, "KeystoreTokenStore: could not decrypt $key; it is ignored")
            null
        }
    }

    override suspend fun set(key: String, value: ByteArray): Unit = casLock.withLock { setUnlocked(key, value) }

    override suspend fun delete(key: String): Unit = casLock.withLock { deleteUnlocked(key) }

    private suspend fun setUnlocked(key: String, value: ByteArray): Unit = withContext(Dispatchers.IO) {
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, secretKey())
        cipher.updateAAD(key.encodeToByteArray())
        val sealed = cipher.iv + cipher.doFinal(value)
        if (!prefs.edit().putString(key, Base64URL.encode(sealed)).commit()) {
            throw OIDCError(OIDCError.Kind.GENERAL, "Could not write $key to the token store", code = "store_error")
        }
    }

    private suspend fun deleteUnlocked(key: String): Unit = withContext(Dispatchers.IO) {
        prefs.edit().remove(key).commit()
        Unit
    }

    /**
     * Atomic against every other write ([set], [delete], compare-and-set) to this file in this process: one lock per
     * file, so a sign-in written while a refresh runs is never overwritten by that refresh.
     */
    override suspend fun compareAndSet(key: String, expected: ByteArray?, next: ByteArray?): Boolean = casLock.withLock {
        val current = get(key)
        try {
            if (!sameBytes(current, expected)) return@withLock false
            if (next == null) deleteUnlocked(key) else setUnlocked(key, next)
            true
        } finally {
            current?.fill(0)
        }
    }

    override val isPersistent: Boolean get() = true
    override fun toString(): String = "KeystoreTokenStore[$fileName]"

    private companion object {
        val fileLocks = HashMap<String, kotlinx.coroutines.sync.Mutex>()
    }
}
