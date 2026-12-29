// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

package net.rcbj.oidccaep

import kotlinx.serialization.json.JsonObject
import java.io.ByteArrayOutputStream
import java.nio.ByteBuffer
import java.security.SecureRandom
import java.util.Collections
import java.util.WeakHashMap
import javax.crypto.Cipher
import javax.crypto.Mac
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

// The token cache (docs/token-cache.md): every entry a store holds is an AES-256-GCM envelope, every store key is a
// slot (an HMAC of the identifier), and the idle and absolute lifetimes are checked at every read. The format and
// the names are the same in every iya client library.

/**
 * The keys a token cache seals its entries with.
 *
 * Entries are written with [current] and read with the key their envelope names ([byId]), so a provider that rotates
 * keeps every older key it can still be asked for until the entries it sealed have expired. [indexKey] is the HMAC
 * key that turns an identifier into a store slot; it must not change when the sealing key rotates, or every entry is
 * lost.
 *
 * Defaults: [MemoryTokenStore] and [KeystoreTokenStore] use [androidKeystoreCacheKeyProvider] (an AES-256 key and an
 * HMAC key in the Android Keystore, StrongBox when the device has one, never exported), which falls back to [random]
 * wherever the Keystore cannot be used. An application's own store has no key unless it passes one
 * ([TokenCacheOptions.keyProvider]): [of] for keys from its configuration, or its own implementation that asks a KMS.
 */
public interface CacheKeyProvider {
    /** A sealing key and its identifier. [toString] never prints the key. */
    public class CacheKey(public val kid: String, public val key: SecretKey) {
        override fun toString(): String = "CacheKey[kid=$kid, key=<redacted>]"
    }

    /** The key new entries are sealed with. */
    public fun current(): CacheKey

    /** The key an envelope names, or null when this provider no longer has it. */
    public fun byId(kid: String): SecretKey?

    /** The HMAC-SHA-256 key that turns identifiers into store slots; stable across rotations of the sealing key. */
    public fun indexKey(): SecretKey

    public companion object {
        /**
         * One random AES-256 key and one random index key, generated now, held only in this object's memory, never
         * exported and never printed. Entries it sealed are unreadable to any other process and after a restart.
         */
        @JvmStatic
        public fun random(): CacheKeyProvider {
            val random = SecureRandom()
            val seal = ByteArray(32).also(random::nextBytes)
            val index = ByteArray(32).also(random::nextBytes)
            val kid = "mem-" + Base64URL.encode(sha256(seal).copyOf(6))
            try {
                return Static(mapOf(kid to seal), kid, index)
            } finally {
                seal.fill(0)
                index.fill(0)
            }
        }

        /**
         * A provider over keys the application holds (from its configuration or a secret store), for a store that
         * outlives the process or is shared. Every key is 32 bytes. The arrays are copied and may be wiped by the
         * caller afterwards.
         *
         * @param keys every sealing key that may still be needed, by kid
         * @param currentKid the kid new entries are sealed with
         * @param indexKey the 32-byte HMAC key for slots; keep it when rotating
         */
        @JvmStatic
        public fun of(keys: Map<String, ByteArray>, currentKid: String, indexKey: ByteArray): CacheKeyProvider = Static(keys, currentKid, indexKey)
    }

    /** [random] and [of]. */
    public class Static internal constructor(given: Map<String, ByteArray>, currentKid: String, indexKey: ByteArray) : CacheKeyProvider {
        private val keys: Map<String, SecretKey>
        private val current: CacheKey
        private val index: SecretKey

        init {
            if (given.isEmpty()) throw OIDCError.usage("the token cache needs at least one key")
            val out = LinkedHashMap<String, SecretKey>()
            for ((kid, bytes) in given) {
                if (kid.isEmpty()) throw OIDCError.usage("a token cache key needs a kid")
                if (bytes.size != 32) throw OIDCError.usage("the token cache key $kid is not 32 bytes")
                out[kid] = SecretKeySpec(bytes, "AES")
            }
            val chosen = out[currentKid] ?: throw OIDCError.usage("the token cache's current kid $currentKid names no key")
            if (indexKey.size != 32) throw OIDCError.usage("the token cache index key is not 32 bytes")
            keys = out
            current = CacheKey(currentKid, chosen)
            index = SecretKeySpec(indexKey, "HmacSHA256")
        }

        override fun current(): CacheKey = current
        override fun byId(kid: String): SecretKey? = keys[kid]
        override fun indexKey(): SecretKey = index
        override fun toString(): String = "CacheKeyProvider[kids=${keys.keys}, current=${current.kid}, keys=<redacted>]"
    }
}

/**
 * A provider that asks [primary] once, the first time a key is needed, and uses [CacheKeyProvider.random] instead
 * when it fails, or when a key it gave fails later ([demote]). Every failure is silent: the cache then works as a
 * memory cache does, and entries the primary sealed simply no longer open (no session).
 */
internal class FallbackCacheKeyProvider(private val label: String, private val primary: () -> CacheKeyProvider) : CacheKeyProvider {
    @Volatile private var resolved: CacheKeyProvider? = null
    @Volatile private var fellBack = false
    private val lock = Any()

    private fun resolve(): CacheKeyProvider {
        resolved?.let { return it }
        synchronized(lock) {
            resolved?.let { return it }
            val chosen = try {
                primary().also { probe(it) }
            } catch (e: Throwable) {
                fellBack = true
                CacheKeyProvider.random()
            }
            resolved = chosen
            return chosen
        }
    }

    /** A key that cannot seal or slot is found now rather than at the first write. */
    private fun probe(p: CacheKeyProvider) {
        val sealed = CacheSeal.seal(p, "probe", "probe", byteArrayOf(1))
        CacheSeal.open(p, "probe", "probe", sealed) ?: throw IllegalStateException("the key does not open what it sealed")
        CacheSeal.slot(p, "probe", "probe")
    }

    /** Stops using the primary for the rest of the process. */
    fun demote() {
        synchronized(lock) {
            if (!fellBack) {
                fellBack = true
                resolved = CacheKeyProvider.random()
            }
        }
    }

    /** Whether the in-memory random key is in use. */
    val isFallback: Boolean get() = resolve().let { fellBack }

    override fun current(): CacheKeyProvider.CacheKey = resolve().current()
    override fun byId(kid: String): SecretKey? = resolve().byId(kid)
    override fun indexKey(): SecretKey = resolve().indexKey()
    override fun toString(): String = "CacheKeyProvider[$label, keys=<redacted>]"
}

/**
 * The token cache's envelope and slot keys, on the platform's own `AES/GCM/NoPadding` and `HmacSHA256`; no cipher is
 * written here.
 *
 * An envelope is the JSON `{"v":1,"kid":…,"nonce":…,"ct":…}` (nonce and ciphertext-with-tag base64url). The
 * additional authenticated data binds it to its place: each of `"iya-token-cache/v1"`, the store's namespace, the
 * slot and the kid, as a four-byte big-endian length and the UTF-8 bytes. An envelope copied into another slot or
 * store does not open.
 */
public object CacheSeal {
    /** The format label in the additional authenticated data. */
    public const val LABEL: String = "iya-token-cache/v1"
    private const val NONCE_BYTES = 12
    private const val TAG_BITS = 128
    private val random = SecureRandom()

    /**
     * The store slot for an identifier: base64url HMAC-SHA-256 under the provider's index key, or plain SHA-256 when
     * there is no provider. The namespace is part of the input, so two kinds of identifier never share a slot.
     */
    @JvmStatic
    public fun slot(provider: CacheKeyProvider?, namespace: String, id: String): String {
        val input = framed(namespace, id)
        try {
            if (provider == null) return Base64URL.encode(sha256(input))
            val mac = Mac.getInstance("HmacSHA256")
            mac.init(provider.indexKey())
            return Base64URL.encode(mac.doFinal(input))
        } finally {
            input.fill(0)
        }
    }

    /**
     * Seals a plaintext under the provider's current key, with a fresh random nonce. A key the platform holds and
     * will not export (an Android Keystore key) chooses its own random nonce, which is what the envelope records.
     * The caller wipes the plaintext afterwards.
     */
    @JvmStatic
    public fun seal(provider: CacheKeyProvider, namespace: String, slot: String, plaintext: ByteArray): String {
        val key = provider.current()
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        val nonce: ByteArray
        if (key.key.encoded == null) {
            // The Android Keystore refuses a caller's IV (randomized encryption): it generates one.
            cipher.init(Cipher.ENCRYPT_MODE, key.key)
            nonce = cipher.iv
            if (nonce.size != NONCE_BYTES) throw IllegalStateException("the platform chose a ${nonce.size}-byte GCM nonce")
        } else {
            nonce = ByteArray(NONCE_BYTES).also(random::nextBytes)
            cipher.init(Cipher.ENCRYPT_MODE, key.key, GCMParameterSpec(TAG_BITS, nonce))
        }
        cipher.updateAAD(aad(namespace, slot, key.kid))
        val ct = cipher.doFinal(plaintext)
        return jsonObjectOf("v" to 1, "kid" to key.kid, "nonce" to Base64URL.encode(nonce), "ct" to Base64URL.encode(ct)).jsonString()
    }

    /**
     * Opens an envelope. Anything that is not an envelope this provider can open in this slot (a legacy plaintext
     * entry, another kid, a changed byte, another slot) is null, never an exception. The caller wipes the result.
     */
    @JvmStatic
    public fun open(provider: CacheKeyProvider?, namespace: String, slot: String, envelope: String?): ByteArray? {
        if (provider == null || envelope == null || !envelope.startsWith("{")) return null
        return try {
            val parsed = parseJson(envelope) as? JsonObject ?: return null
            if (parsed["v"].longValue != 1L) return null
            val kid = parsed.string("kid") ?: return null
            val nonce = parsed.string("nonce")?.let(Base64URL::decode) ?: return null
            val ct = parsed.string("ct")?.let(Base64URL::decode) ?: return null
            if (nonce.size != NONCE_BYTES) return null
            val key = provider.byId(kid) ?: return null
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(TAG_BITS, nonce))
            cipher.updateAAD(aad(namespace, slot, kid))
            cipher.doFinal(ct)
        } catch (e: Exception) {
            // Not an envelope that opens here: the caller treats it as no entry and deletes it. Nothing about the
            // entry is logged.
            null
        }
    }

    internal fun isEnvelope(text: String): Boolean = try {
        val o = parseJson(text) as? JsonObject
        o != null && o["v"] != null && o["ct"] != null && o["kid"] != null
    } catch (e: Exception) {
        false
    }

    internal fun aad(namespace: String, slot: String, kid: String): ByteArray = framed(LABEL, namespace, slot, kid)

    private fun framed(vararg parts: String): ByteArray {
        val out = ByteArrayOutputStream()
        for (part in parts) {
            val bytes = part.encodeToByteArray()
            out.write(ByteBuffer.allocate(4).putInt(bytes.size).array())
            out.write(bytes)
        }
        return out.toByteArray()
    }
}

/**
 * The token cache's settings. Every default is on and needs nothing outside the app.
 *
 * In `oidc_configuration.json`: `tokenCache.idleTimeoutSec` and `tokenCache.absoluteLifetimeSec`
 * ([OIDCAppConfiguration.tokenCache]).
 */
public data class TokenCacheOptions(
    /** An entry not read for this long (seconds) is removed when next read, and is no session. 0 turns it off. Default 24 hours. */
    public val idleTimeoutSec: Long = DEFAULT_IDLE_TIMEOUT_SEC,
    /** An entry older than this (seconds since sign-in) is removed when next read. 0 turns it off. Default 30 days. */
    public val absoluteLifetimeSec: Long = DEFAULT_ABSOLUTE_LIFETIME_SEC,
    /**
     * The keys entries are sealed with. Null: the store's own ([TokenStore.cacheKeyProvider]); an application store
     * without one keeps its entries unsealed, as before, and one warning is logged.
     */
    public val keyProvider: CacheKeyProvider? = null,
) {
    init {
        if (idleTimeoutSec < 0 || absoluteLifetimeSec < 0) throw OIDCError.usage("token cache lifetimes are seconds, 0 or more")
    }

    public companion object {
        public const val DEFAULT_IDLE_TIMEOUT_SEC: Long = 86_400
        public const val DEFAULT_ABSOLUTE_LIFETIME_SEC: Long = 2_592_000
    }
}

private val warnedStores: MutableSet<Any> = Collections.synchronizedSet(Collections.newSetFromMap(WeakHashMap()))

/** The one warning for a store whose entries stay unsealed: once per store instance. */
internal fun warnUnsealedOnce(store: Any, setting: String) {
    if (warnedStores.add(store)) {
        OIDCLog.log(OIDCLog.Level.WARNING, "Token cache: ${store::class.simpleName} has no key provider, so its entries are " +
            "kept unsealed. Set $setting to seal them.")
    }
}

/**
 * One namespace of a [TokenStore] as the library uses it: slots instead of identifiers, sealed entries when there is
 * a key provider, the lifetimes checked at every read, and compare-and-set for every write that follows a read. It
 * holds no state beyond its settings, so two caches over one store see the same entries.
 *
 * The plaintext of an entry is `{"createdAt":ms,"lastUsedAt":ms,"data":base64url}`; sealed, it is an envelope.
 */
internal class TokenCache(
    val store: TokenStore,
    val namespace: String,
    options: TokenCacheOptions,
    /** Whether the lifetimes apply to this namespace (they do not to the account list). */
    lifetimes: Boolean,
    private val nowMs: () -> Long,
) {
    val keys: CacheKeyProvider? = options.keyProvider ?: store.cacheKeyProvider
    private val idleMs = if (lifetimes) options.idleTimeoutSec * 1000 else 0
    private val absoluteMs = if (lifetimes) options.absoluteLifetimeSec * 1000 else 0

    init {
        if (keys == null) warnUnsealedOnce(store, "TokenCacheOptions.keyProvider (or TokenStore.cacheKeyProvider)")
    }

    /** One read: the slot, the bytes the store held, and what they hold. */
    class Entry(val slot: String, val stored: ByteArray, val data: ByteArray, val createdAt: Long, val lastUsedAt: Long) {
        override fun toString(): String = "Entry[slot=$slot, data=<redacted>]"
    }

    fun slot(id: String): String = CacheSeal.slot(keys, namespace, id)

    /** The live entry for [id], or null. One that does not open, or has expired, is removed. */
    suspend fun read(id: String): Entry? {
        val slot = slot(id)
        val stored = store.get(slot) ?: return null
        val entry = decode(slot, stored)
        val now = nowMs()
        if (entry == null || expired(entry, now)) {
            runCatching { store.compareAndSet(slot, stored, null) }
            entry?.data?.fill(0)
            return null
        }
        if (idleMs > 0 && entry.lastUsedAt + TOUCH_MS <= now) {
            val next = encode(slot, entry.data, entry.createdAt, now)
            // A lost race is somebody else's newer write: keep what was read.
            if (runCatching { store.compareAndSet(slot, stored, next) }.getOrDefault(false)) {
                return Entry(slot, next, entry.data, entry.createdAt, now)
            }
        }
        return entry
    }

    private fun expired(e: Entry, now: Long): Boolean {
        if (absoluteMs > 0 && e.createdAt > 0 && now - e.createdAt >= absoluteMs) return true
        return idleMs > 0 && e.lastUsedAt > 0 && now - e.lastUsedAt >= idleMs
    }

    /** Stores a new entry (a sign-in), replacing whatever the slot held. */
    suspend fun write(id: String, data: ByteArray) {
        val slot = slot(id)
        val now = nowMs()
        store.set(slot, encode(slot, data, now, now))
    }

    /** Replaces exactly what was read, keeping its `createdAt`; false when the slot changed or emptied meanwhile. */
    suspend fun replace(read: Entry, data: ByteArray): Boolean {
        val now = nowMs()
        return store.compareAndSet(read.slot, read.stored, encode(read.slot, data, if (read.createdAt > 0) read.createdAt else now, now))
    }

    suspend fun remove(id: String) = store.delete(slot(id))

    private fun encode(slot: String, data: ByteArray, createdAt: Long, lastUsedAt: Long): ByteArray {
        val body = jsonObjectOf("createdAt" to createdAt, "lastUsedAt" to lastUsedAt, "data" to Base64URL.encode(data)).jsonBytes()
        val k = keys ?: return body
        try {
            return try {
                CacheSeal.seal(k, namespace, slot, body).encodeToByteArray()
            } catch (e: Exception) {
                // A platform key that stopped working (an Android Keystore key invalidated): seal in memory instead.
                if (k !is FallbackCacheKeyProvider) throw OIDCError(OIDCError.Kind.GENERAL, "The token cache could not seal an entry", code = "store_error", cause = e)
                k.demote()
                CacheSeal.seal(k, namespace, slot, body).encodeToByteArray()
            }
        } finally {
            body.fill(0)
        }
    }

    private fun decode(slot: String, stored: ByteArray): Entry? {
        val text = stored.decodeToString()
        val body: ByteArray = if (keys != null) {
            CacheSeal.open(keys, namespace, slot, text) ?: return null
        } else {
            if (CacheSeal.isEnvelope(text)) return null
            stored.copyOf()
        }
        try {
            val o = parseJson(body) as? JsonObject ?: return null
            val data = o.string("data")?.let(Base64URL::decode) ?: return null
            return Entry(slot, stored, data, o["createdAt"].longValue ?: 0, o["lastUsedAt"].longValue ?: 0)
        } catch (e: Exception) {
            // Authenticated but not an entry this library wrote.
            return null
        } finally {
            body.fill(0)
        }
    }

    override fun toString(): String = "TokenCache[$namespace, sealed=${keys != null}]"

    companion object {
        /** `lastUsedAt` is written back at most this often. */
        const val TOUCH_MS: Long = 60_000
        const val NS_TOKENS = "oidc-tokens"
        const val NS_ACCOUNTS = "oidc-accounts"
        const val NS_TRANSACTIONS = "oidc-transactions"
    }
}
