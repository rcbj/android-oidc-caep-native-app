// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT
//
// The token cache (docs/token-cache.md): envelopes, slots, lifetimes, compare-and-set, revocation on Shared Signals,
// redaction. Not a port: the Swift library's counterpart is written beside it.

package net.rcbj.oidccaep

import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.serialization.json.JsonObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import java.time.Instant
import java.util.Collections
import java.util.concurrent.atomic.AtomicLong

/** An application's own store: plain bytes by key, no key provider, the interface's default compare-and-set. */
class PlainStore(private val provider: CacheKeyProvider? = null) : TokenStore {
    private val lock = Mutex()
    val values = HashMap<String, ByteArray>()
    override suspend fun get(key: String): ByteArray? = lock.withLock { values[key] }
    override suspend fun set(key: String, value: ByteArray): Unit = lock.withLock { values[key] = value }
    override suspend fun delete(key: String): Unit = lock.withLock { values.remove(key) }
    override val isPersistent: Boolean get() = false
    override val cacheKeyProvider: CacheKeyProvider? get() = provider
    suspend fun dump(): String = lock.withLock { values.entries.joinToString("\n") { it.key + "=" + it.value.decodeToString() } }
}

class MemoryDump(private val store: MemoryTokenStore) {
    suspend fun text(): String {
        val out = StringBuilder()
        for (key in store.keys()) out.append(key).append('=').append(store.get(key)?.decodeToString() ?: "").append('\n')
        return out.toString()
    }
}

private fun fixedKeys(vararg kids: String): CacheKeyProvider =
    CacheKeyProvider.of(kids.associateWith { kid -> ByteArray(32) { (kid.hashCode() + it).toByte() } }, kids.last(), ByteArray(32) { 7 })

class CacheSealTests {
    @Test fun testEnvelopeFormatAndBinding() {
        val keys = CacheKeyProvider.random()
        val slot = CacheSeal.slot(keys, "ns", "id")
        val env = CacheSeal.seal(keys, "ns", slot, "secret".encodeToByteArray())
        val o = parseJson(env) as JsonObject
        assertEquals(setOf("v", "kid", "nonce", "ct"), o.keys)
        assertEquals(1L, o["v"].longValue)
        assertEquals(12, Base64URL.decode(o.string("nonce")!!)!!.size)
        assertEquals("secret", CacheSeal.open(keys, "ns", slot, env)!!.decodeToString())
        // Another slot, namespace or key does not open it; neither does a changed byte.
        assertNull(CacheSeal.open(keys, "ns", "other", env))
        assertNull(CacheSeal.open(keys, "ns2", slot, env))
        assertNull(CacheSeal.open(CacheKeyProvider.random(), "ns", slot, env))
        val ct = Base64URL.decode(o.string("ct")!!)!!.also { it[0] = (it[0].toInt() xor 1).toByte() }
        assertNull(CacheSeal.open(keys, "ns", slot, o.with("ct", Base64URL.encode(ct)).jsonString()))
        assertNull(CacheSeal.open(keys, "ns", slot, "plaintext"))
        // A fresh nonce per write.
        assertNotEquals(env, CacheSeal.seal(keys, "ns", slot, "secret".encodeToByteArray()))
    }

    @Test fun testSlotsAreKeyedAndNamespaced() {
        val keys = fixedKeys("a")
        assertEquals(CacheSeal.slot(keys, "ns", "id"), CacheSeal.slot(keys, "ns", "id"))
        assertNotEquals(CacheSeal.slot(keys, "ns", "id"), CacheSeal.slot(keys, "other", "id"))
        val otherIndex = CacheKeyProvider.of(mapOf("b" to ByteArray(32)), "b", ByteArray(32) { 8 })
        assertNotEquals(CacheSeal.slot(keys, "ns", "id"), CacheSeal.slot(otherIndex, "ns", "id"))
        // Without a provider, SHA-256 of the same framing.
        val plain = CacheSeal.slot(null, "ns", "id")
        assertEquals(43, plain.length)
        assertNotEquals(plain, CacheSeal.slot(keys, "ns", "id"))
        // The framing is length-prefixed: ("ab","c") and ("a","bc") differ.
        assertNotEquals(CacheSeal.slot(null, "ab", "c"), CacheSeal.slot(null, "a", "bc"))
    }

    @Test fun testRotationReadsOldEntriesByKid() {
        val old = CacheKeyProvider.of(mapOf("k1" to ByteArray(32) { 1 }), "k1", ByteArray(32) { 9 })
        val env = CacheSeal.seal(old, "ns", "s", "x".encodeToByteArray())
        val rotated = CacheKeyProvider.of(mapOf("k1" to ByteArray(32) { 1 }, "k2" to ByteArray(32) { 2 }), "k2", ByteArray(32) { 9 })
        assertEquals("x", CacheSeal.open(rotated, "ns", "s", env)!!.decodeToString())
        assertEquals("k2", (parseJson(CacheSeal.seal(rotated, "ns", "s", "y".encodeToByteArray())) as JsonObject).string("kid"))
        assertThrowsCodeSync("invalid_argument") { CacheKeyProvider.of(mapOf("k" to ByteArray(16)), "k", ByteArray(32)) }
        assertThrowsCodeSync("invalid_argument") { CacheKeyProvider.of(mapOf("k" to ByteArray(32)), "nope", ByteArray(32)) }
        assertThrowsCodeSync("invalid_argument") { CacheKeyProvider.of(mapOf("k" to ByteArray(32)), "k", ByteArray(31)) }
    }

    @Test fun testTheKeystoreProviderFallsBackSilentlyOffDevice() {
        // A JVM has no AndroidKeyStore: the default provider uses an in-memory random key, without an error.
        val p = androidKeystoreCacheKeyProvider() as FallbackCacheKeyProvider
        val env = CacheSeal.seal(p, "ns", "s", "x".encodeToByteArray())
        assertTrue(p.isFallback)
        assertEquals("x", CacheSeal.open(p, "ns", "s", env)!!.decodeToString())
        assertTrue(p.current().kid.startsWith("mem-"))
    }

    @Test fun testNothingPrintsAKey() {
        val keys = fixedKeys("a")
        val key = keys.current()
        val raw = Base64URL.encode(key.key.encoded)
        for (text in listOf(key.toString(), keys.toString(), androidKeystoreCacheKeyProvider().toString(), CacheKeyProvider.random().toString())) {
            assertTrue(text, text.contains("<redacted>"))
            assertFalse(text.contains(raw))
        }
    }

    private fun assertThrowsCodeSync(code: String, body: () -> Unit) = runBlocking { assertThrowsCode(code) { body() } }
}

class TokenCacheStoreTests {
    private class Clock(start: Instant = Instant.now()) {
        val ms = AtomicLong(start.toEpochMilli())
        fun now(): Instant = Instant.ofEpochMilli(ms.get())
        fun advance(seconds: Long) { ms.addAndGet(seconds * 1000) }
    }

    @Test fun testTheMemoryStoreHoldsOnlySealedEntriesUnderSlots() = runBlocking {
        val op = StubOP()
        val client = makeClient(op)
        val ts = client.authorize(StubBrowser(op)).tokenSet
        val store = MemoryTokenStore()
        val tokens = TokenManager(client, store, autoRefresh = false)
        tokens.set("account-key", ts)
        val dump = MemoryDump(store).text()
        assertFalse(dump.contains("account-key"))
        assertFalse(dump.contains(ts.accessToken))
        assertFalse(dump.contains(ts.refreshToken!!))
        assertFalse(dump.contains(ts.idToken!!))
        assertEquals(listOf(CacheSeal.slot(store.cacheKeyProvider, TokenCache.NS_TOKENS, "account-key")), store.keys())
        assertEquals(ts.accessToken, tokens.get("account-key")?.accessToken)
    }

    @Test fun testAnApplicationStoreWithoutAKeyStaysUnsealedWithOneWarning() = runBlocking {
        val warnings = Collections.synchronizedList(mutableListOf<String>())
        val previous = OIDCLog.handler
        OIDCLog.handler = { level, message -> if (level == OIDCLog.Level.WARNING && message.startsWith("Token cache")) warnings.add(message) }
        try {
            val op = StubOP()
            val client = makeClient(op)
            val ts = client.authorize(StubBrowser(op)).tokenSet
            val store = PlainStore()
            val a = TokenManager(client, store, autoRefresh = false)
            TokenManager(client, store, autoRefresh = false)
            a.set("k", ts)
            assertEquals(1, warnings.size)
            assertTrue(warnings[0].contains("TokenCacheOptions.keyProvider"))
            // Unsealed, as before, but under a slot (SHA-256), with the lifetimes' timestamps.
            // The token set is base64url inside "data": readable by anybody who reads the store, as before.
            val stored = parseJson(store.values.values.single()) as JsonObject
            assertEquals(ts.accessToken, TokenSet.fromJson(parseJsonObject(Base64URL.decode(stored.string("data")!!)!!)).accessToken)
            assertEquals(setOf(CacheSeal.slot(null, TokenCache.NS_TOKENS, "k")), store.values.keys)
            assertEquals(ts.accessToken, a.get("k")?.accessToken)
        } finally {
            OIDCLog.handler = previous
        }
    }

    @Test fun testTheOptInKeyProviderSealsAnApplicationStore() = runBlocking {
        val op = StubOP()
        val client = makeClient(op)
        val ts = client.authorize(StubBrowser(op)).tokenSet
        val store = PlainStore()
        val keys = fixedKeys("app-1")
        val tokens = TokenManager(client, store, autoRefresh = false, tokenCache = TokenCacheOptions(keyProvider = keys))
        tokens.set("k", ts)
        val slot = CacheSeal.slot(keys, TokenCache.NS_TOKENS, "k")
        val env = parseJson(store.values[slot]!!) as JsonObject
        assertEquals("app-1", env.string("kid"))
        // A second manager with the same keys (another process) reads it.
        assertEquals(ts.accessToken, TokenManager(client, store, autoRefresh = false, tokenCache = TokenCacheOptions(keyProvider = keys)).get("k")?.accessToken)
        // Another index key looks in another slot, and leaves the entry alone.
        val elsewhere = CacheKeyProvider.of(mapOf("x" to ByteArray(32) { 3 }), "x", ByteArray(32) { 4 })
        assertNull(TokenManager(client, store, autoRefresh = false, tokenCache = TokenCacheOptions(keyProvider = elsewhere)).get("k"))
        assertNotNull(store.values[slot])
        // The same index key without that kid (a rotation, or the in-memory fallback reading what the Keystore key
        // sealed): no tokens for now, and the entry is KEPT for a provider that has the key.
        assertNull(TokenManager(client, store, autoRefresh = false, tokenCache = TokenCacheOptions(keyProvider = fixedKeys("app-2"))).get("k"))
        assertNotNull(store.values[slot])
        assertEquals(ts.accessToken, tokens.get("k")?.accessToken)
    }

    @Test fun testAnEntryThatDoesNotOpenIsNoSessionAndIsDeleted() = runBlocking {
        val op = StubOP()
        val client = makeClient(op)
        val ts = client.authorize(StubBrowser(op)).tokenSet
        val keys = fixedKeys("a")
        val store = PlainStore(keys)
        val tokens = TokenManager(client, store, autoRefresh = false)
        val slot = CacheSeal.slot(keys, TokenCache.NS_TOKENS, "k")
        // A plaintext entry in a sealed slot (legacy, or written by somebody without the key).
        store.values[slot] = ts.json.jsonBytes()
        assertNull(tokens.get("k"))
        assertNull(store.values[slot])
        // A changed byte.
        tokens.set("k", ts)
        val env = store.values[slot]!!.decodeToString()
        store.values[slot] = env.replace("\"ct\":\"", "\"ct\":\"A").encodeToByteArray()
        assertNull(tokens.get("k"))
        assertNull(store.values[slot])
        // A legacy entry under the raw key is removed too.
        store.values["k"] = ts.json.jsonBytes()
        assertNull(tokens.get("k"))
        assertNull(store.values["k"])
    }

    @Test fun testAProviderThatFailsDeletesNothing() = runBlocking {
        val op = StubOP()
        val client = makeClient(op)
        val ts = client.authorize(StubBrowser(op)).tokenSet
        val keys = fixedKeys("a")
        val store = PlainStore()
        val tokens = TokenManager(client, store, autoRefresh = false, tokenCache = TokenCacheOptions(keyProvider = keys))
        tokens.set("k", ts)
        val slot = CacheSeal.slot(keys, TokenCache.NS_TOKENS, "k")
        // byId throws (a KMS that is down), or the key cannot be used (a Keystore error at init).
        val throwing = object : CacheKeyProvider {
            override fun current() = keys.current()
            override fun byId(kid: String): javax.crypto.SecretKey? = throw IllegalStateException("provider down")
            override fun indexKey() = keys.indexKey()
        }
        val unusable = object : CacheKeyProvider {
            override fun current() = keys.current()
            override fun byId(kid: String): javax.crypto.SecretKey = javax.crypto.spec.SecretKeySpec(ByteArray(5), "AES")
            override fun indexKey() = keys.indexKey()
        }
        for (p in listOf(throwing, unusable)) {
            assertNull(TokenManager(client, store, autoRefresh = false, tokenCache = TokenCacheOptions(keyProvider = p)).get("k"))
            assertNotNull(store.values[slot])
        }
        assertEquals(ts.accessToken, tokens.get("k")?.accessToken)
        // A tag that fails under a key that IS held: deleted.
        val env = parseJson(store.values[slot]!!) as JsonObject
        val ct = Base64URL.decode(env.string("ct")!!)!!.also { it[it.size - 1] = (it[it.size - 1].toInt() xor 1).toByte() }
        store.values[slot] = env.with("ct", Base64URL.encode(ct)).jsonBytes()
        assertNull(tokens.get("k"))
        assertNull(store.values[slot])
    }

    @Test fun testARefusedRefreshKeepsASignInWrittenMeanwhile() = runBlocking {
        val op = StubOP()
        op.tokenDelay = 300
        val client = makeClient(op)
        val good = client.authorize(StubBrowser(op)).tokenSet
        val store = MemoryTokenStore()
        val a = TokenManager(client, store, autoRefresh = false)
        val b = TokenManager(client, store, autoRefresh = false)
        a.set("k", good.copy(refreshToken = "unknown"))
        val refreshing = async(Dispatchers.Default) { runCatching { a.refresh("k") } }
        kotlinx.coroutines.delay(100)
        b.set("k", good) // a new sign-in in another process while the refused refresh is in flight
        val result = refreshing.await()
        assertEquals("the new sign-in's tokens are used", good.accessToken, result.getOrNull()?.accessToken)
        assertEquals(good.accessToken, b.get("k")?.accessToken)
    }

    @Test fun testIdleAndAbsoluteLifetimesAreCheckedAtRead() = runBlocking {
        val op = StubOP()
        op.expiresIn = 10_000_000
        val clock = Clock()
        val client = makeClient(op) { it.copy(now = clock::now) }
        val ts = client.authorize(StubBrowser(op)).tokenSet
        val store = MemoryTokenStore()
        val tokens = TokenManager(client, store, autoRefresh = false, tokenCache = TokenCacheOptions(idleTimeoutSec = 3600, absoluteLifetimeSec = 7200))
        tokens.set("k", ts)
        clock.advance(3000)
        assertNotNull(tokens.get("k")) // touched: lastUsedAt moves
        clock.advance(3000)
        assertNotNull("6000 s since sign-in, 3000 since the last read", tokens.get("k"))
        clock.advance(1300)
        assertNull("past the absolute lifetime", tokens.get("k"))
        assertTrue("removed, not only hidden", store.keys().isEmpty())

        tokens.set("k", ts)
        clock.advance(3600)
        assertNull("idle for the whole idle timeout", tokens.get("k"))
        assertTrue(store.keys().isEmpty())
    }

    @Test fun testZeroTurnsALifetimeOffAndTheDefaultsAreADayAndThirtyDays() = runBlocking {
        assertEquals(86_400L, TokenCacheOptions().idleTimeoutSec)
        assertEquals(2_592_000L, TokenCacheOptions().absoluteLifetimeSec)
        val op = StubOP()
        op.expiresIn = 10_000_000
        val clock = Clock()
        val client = makeClient(op) { it.copy(now = clock::now) }
        val ts = client.authorize(StubBrowser(op)).tokenSet
        val tokens = TokenManager(client, MemoryTokenStore(), autoRefresh = false, tokenCache = TokenCacheOptions(0, 0))
        tokens.set("k", ts)
        clock.advance(400L * 86_400)
        assertNotNull(tokens.get("k"))
        val defaults = TokenManager(client, MemoryTokenStore(), autoRefresh = false)
        defaults.set("k", ts)
        clock.advance(86_399)
        assertNotNull(defaults.get("k"))
        clock.advance(86_400)
        assertNull(defaults.get("k"))
    }

    @Test fun testLastUsedAtIsWrittenAtMostOnceAMinute() = runBlocking {
        val op = StubOP()
        op.expiresIn = 10_000_000
        val clock = Clock()
        val client = makeClient(op) { it.copy(now = clock::now) }
        val ts = client.authorize(StubBrowser(op)).tokenSet
        val writes = AtomicLong()
        val store = object : TokenStore {
            val inner = MemoryTokenStore()
            override suspend fun get(key: String) = inner.get(key)
            override suspend fun set(key: String, value: ByteArray) = inner.set(key, value)
            override suspend fun delete(key: String) = inner.delete(key)
            override val cacheKeyProvider get() = inner.cacheKeyProvider
            override suspend fun compareAndSet(key: String, expected: ByteArray?, next: ByteArray?): Boolean {
                writes.incrementAndGet()
                return inner.compareAndSet(key, expected, next)
            }
        }
        val tokens = TokenManager(client, store, autoRefresh = false)
        tokens.set("k", ts)
        repeat(10) { tokens.get("k"); clock.advance(5) }
        assertEquals(0, writes.get())
        clock.advance(60)
        tokens.get("k")
        tokens.get("k")
        assertEquals(1, writes.get())
    }

    @Test fun testTheDefaultCompareAndSetOfAnApplicationStore() = runBlocking {
        val store = PlainStore()
        assertTrue(store.compareAndSet("a", null, "1".encodeToByteArray()))
        assertFalse(store.compareAndSet("a", null, "2".encodeToByteArray()))
        assertFalse(store.compareAndSet("a", "x".encodeToByteArray(), "2".encodeToByteArray()))
        assertTrue(store.compareAndSet("a", "1".encodeToByteArray(), "2".encodeToByteArray()))
        assertTrue(store.compareAndSet("a", "2".encodeToByteArray(), null))
        assertNull(store.get("a"))
        val memory = MemoryTokenStore()
        assertTrue(memory.compareAndSet("a", null, "1".encodeToByteArray()))
        assertFalse(memory.compareAndSet("a", "2".encodeToByteArray(), null))
        assertTrue(memory.compareAndSet("a", "1".encodeToByteArray(), null))
    }

    @Test fun testSignOutInOneManagerIsSeenByAnotherOverTheSameStore() = runBlocking {
        val op = StubOP()
        val client = makeClient(op)
        val ts = client.authorize(StubBrowser(op)).tokenSet
        val store = MemoryTokenStore()
        val a = TokenManager(client, store, autoRefresh = false)
        val b = TokenManager(client, store, autoRefresh = false)
        a.set("k", ts)
        assertEquals(ts.accessToken, b.get("k")?.accessToken)
        a.delete("k")
        assertNull(b.get("k"))
        assertThrowsCode("no_tokens") { b.refresh("k") }
    }

    @Test fun testARefreshNeverResurrectsAnEntryDeletedWhileItRan() = runBlocking {
        val op = StubOP()
        op.tokenDelay = 300
        val client = makeClient(op)
        val ts = client.authorize(StubBrowser(op)).tokenSet
        val store = MemoryTokenStore()
        val a = TokenManager(client, store, autoRefresh = false)
        val b = TokenManager(client, store, autoRefresh = false)
        a.set("k", ts)
        val refreshing = async(Dispatchers.Default) { runCatching { a.refresh("k") } }
        kotlinx.coroutines.delay(100)
        b.delete("k") // another process signs out while the request is in flight
        val result = refreshing.await()
        assertEquals("no_tokens", (result.exceptionOrNull() as? OIDCError)?.code)
        assertNull(a.get("k"))
        assertNull(b.get("k"))
        assertTrue("the tokens issued meanwhile are revoked", op.revoked.isNotEmpty())
    }

    @Test fun testParallelRefreshesInTwoManagersOverOneStore() = runBlocking {
        val op = StubOP()
        val client = makeClient(op)
        val ts = client.authorize(StubBrowser(op)).tokenSet
        val store = MemoryTokenStore()
        val managers = listOf(TokenManager(client, store, autoRefresh = false), TokenManager(client, store, autoRefresh = false))
        managers[0].set("k", ts)
        repeat(8) { round ->
            val gate = CompletableDeferred<Unit>()
            val calls = (0 until 8).map { i ->
                async(Dispatchers.Default) {
                    gate.await()
                    runCatching { managers[i % 2].getTokenSet("k", forceRefresh = true) }
                }
            }
            gate.complete(Unit)
            val results = calls.awaitAll()
            val failures = results.mapNotNull { it.exceptionOrNull() }
            assertTrue("round $round: $failures", failures.isEmpty())
            // Both managers see one entry, and its refresh token is the live one: the next refresh works.
            val now0 = managers[0].get("k")
            assertNotNull(now0)
            assertEquals(now0?.accessToken, managers[1].get("k")?.accessToken)
        }
        assertNotNull(managers[1].refresh("k"))
    }
}

class TokenCacheRevocationTests {
    private class Setup(val op: StubOP, val store: MemoryTokenStore, val accounts: AccountManager, val other: TokenManager,
                        val alice: String, val bob: String)

    /** Two accounts (user-1 with sid-1, user-2 with sid-2), and a second token manager over the same store. */
    private suspend fun setUp(): Setup {
        val op = StubOP()
        val store = MemoryTokenStore()
        val client = makeClient(op)
        val accounts = AccountManager(client, AccountManagerOptions(store = store)).restore()
        val alice = accounts.signIn(StubBrowser(op)).account.key
        op.sub = "user-2"
        op.sid = "sid-2"
        op.email = "bob@example.test"
        val bob = accounts.addAccount(StubBrowser(op)).account.key
        return Setup(op, store, accounts, TokenManager(client, store, autoRefresh = false), alice, bob)
    }

    private fun event(type: String, subId: JsonObject, payload: JsonObject = emptyJsonObject): SecurityEvent {
        val set = jsonObjectOf("iss" to ISSUER, "jti" to randomToken(), "events" to jsonObjectOf(type to payload), "sub_id" to subId)
        return SecurityEvent(type, payload, set, "")
    }

    @Test fun testEveryRevokingEventRemovesExactlyTheAccountItNames() = runBlocking {
        for (type in AccountManager.revokingEvents) {
            val s = setUp()
            val removed = s.accounts.revokeFor(event(type, Subject.issSub(ISSUER, "user-2")))
            assertEquals(type, listOf(s.bob), removed)
            assertNull(type, s.other.get(s.bob))
            assertNull(type, s.accounts.tokens.get(s.bob))
            assertNotNull(type, s.other.get(s.alice))
            val status = s.accounts.get(s.bob)?.status
            if (type == CAEP.CREDENTIAL_CHANGE || type == CAEP.TOKEN_CLAIMS_CHANGE) {
                assertEquals(type, Account.Status.TOKENS_MISSING, status)
            } else {
                assertEquals(type, Account.Status.ENDED, status)
            }
            assertEquals(type, Account.Status.SIGNED_IN, s.accounts.get(s.alice)?.status)
            s.accounts.close()
        }
    }

    @Test fun testASessionRevokedNamingASessionRemovesOnlyThatSession() = runBlocking {
        val s = setUp()
        val wrongSession = Subject.complex(mapOf("user" to Subject.issSub(ISSUER, "user-1"), "session" to Subject.opaque("sid-9")))
        assertEquals(emptyList<String>(), s.accounts.revokeFor(event(CAEP.SESSION_REVOKED, wrongSession)))
        assertNotNull(s.other.get(s.alice))
        val rightSession = Subject.complex(mapOf("user" to Subject.issSub(ISSUER, "user-1"), "session" to Subject.opaque("sid-1")))
        assertEquals(listOf(s.alice), s.accounts.revokeFor(event(CAEP.SESSION_REVOKED, rightSession)))
        assertNull(s.other.get(s.alice))
        assertNotNull(s.other.get(s.bob))
    }

    @Test fun testAnEventAboutNobodyHereChangesNothing() = runBlocking {
        val s = setUp()
        assertEquals(emptyList<String>(), s.accounts.revokeFor(event(RISC.ACCOUNT_PURGED, Subject.issSub(ISSUER, "user-3"))))
        assertEquals(emptyList<String>(), s.accounts.revokeFor(event(RISC.ACCOUNT_PURGED, Subject.issSub("https://other.test", "user-1"))))
        assertNotNull(s.other.get(s.alice))
        assertNotNull(s.other.get(s.bob))
    }

    @Test fun testAnAttachedReceiverRemovesTokensAndAnUnattachedOneDoesNot() = runBlocking {
        val s = setUp()
        val active = s.accounts.getTokenSet()
        fun receiver() = SSFReceiver(SSFReceiverConfiguration(transmitterIssuer = ISSUER, authorization = SSFAuthorization.oidc(s.accounts.client) { active },
            pollInterval = 3600.0, transport = s.op, onEventReceived = null))
        // Not attached: the default path, nothing removed.
        val plain = receiver()
        s.op.queueSET(CAEP.SESSION_REVOKED, subId = Subject.issSub(ISSUER, "user-1"))
        plain.start(catchUp = true)
        plain.stop()
        assertNotNull(s.other.get(s.alice))
        // Attached.
        val attached = s.accounts.attach(receiver())
        s.op.queueSET(RISC.CREDENTIAL_COMPROMISE, subId = Subject.issSub(ISSUER, "user-1"))
        attached.start(catchUp = true)
        attached.stop()
        assertNull(s.other.get(s.alice))
        assertNotNull(s.other.get(s.bob))
        // The default stays as it was; only an attached receiver asks for the RISC events, and its stream says so.
        assertEquals(CAEP.all, SSFReceiverConfiguration(transmitterIssuer = ISSUER).eventsRequested)
        assertEquals(CAEP.all, plain.eventsRequested)
        assertTrue(attached.eventsRequested.containsAll(CAEP.all + RISC.IDENTIFIER_CHANGED + RISC.ACCOUNT_PURGED))
        val created = attached.stream?.string("stream_id")
        val asked = s.op.stream(created ?: "")?.get("events_requested").stringArrayValue ?: emptyList()
        assertTrue(asked.toString(), RISC.IDENTIFIER_CHANGED in asked)
    }

    @Test fun testAttachAfterStartIsRefusedAndAKnownStreamGetsTheEvents() = runBlocking {
        val s = setUp()
        val active = s.accounts.getTokenSet()
        fun receiver(id: String? = null) = SSFReceiver(SSFReceiverConfiguration(transmitterIssuer = ISSUER,
            authorization = SSFAuthorization.oidc(s.accounts.client) { active }, streamID = id, pollInterval = 3600.0,
            transport = s.op, onEventReceived = null))
        val first = receiver()
        first.start()
        val id = first.stream?.string("stream_id")!!
        try {
            s.accounts.attach(first)
            fail("attach after start() must throw")
        } catch (e: IllegalStateException) {
            // Expected: nothing would have been requested.
        }
        first.stop()
        assertFalse(RISC.ACCOUNT_PURGED in (s.op.stream(id)?.get("events_requested").stringArrayValue ?: emptyList()))
        // A configured streamID: start() adds what attach asks for to the existing stream, and keeps what it had.
        val known = s.accounts.attach(receiver(id))
        known.start()
        known.stop()
        val asked = s.op.stream(id)?.get("events_requested").stringArrayValue ?: emptyList()
        assertTrue(asked.toString(), asked.containsAll(CAEP.all + RISC.ACCOUNT_PURGED + RISC.IDENTIFIER_CHANGED))
    }

    @Test fun testAnAccountListThatDoesNotOpenIsNeverWrittenOver() = runBlocking {
        val op = StubOP()
        val store = PlainStore()
        val keys = fixedKeys("a")
        val first = AccountManager(makeClient(op), AccountManagerOptions(store = store, tokenCache = TokenCacheOptions(keyProvider = keys))).restore()
        first.signIn(StubBrowser(op))
        first.close()
        val slot = CacheSeal.slot(keys, TokenCache.NS_ACCOUNTS, "accounts")
        val before = store.values[slot]!!.copyOf()
        // Same index key, no key for the list's kid (a Keystore failure, a rotation that dropped it).
        val second = AccountManager(makeClient(op), AccountManagerOptions(store = store, tokenCache = TokenCacheOptions(keyProvider = fixedKeys("b")))).restore()
        assertTrue(second.list().isEmpty())
        op.sub = "user-2"
        second.addAccount(StubBrowser(op))
        assertTrue("the list that did not open survives", store.values[slot]!!.contentEquals(before))
        second.close()
        // With its key back, the first account is still listed.
        val third = AccountManager(makeClient(op), AccountManagerOptions(store = store, tokenCache = TokenCacheOptions(keyProvider = keys))).restore()
        assertEquals(listOf(accountKey(ISSUER, "user-1")), third.list().map { it.key })
    }

    /** Keys that can be made unavailable, like a Keystore that fails for a while. */
    private class FlakyKeys(private val inner: CacheKeyProvider) : CacheKeyProvider {
        @Volatile var down = false
        override fun current() = inner.current()
        override fun byId(kid: String): javax.crypto.SecretKey? = if (down) throw IllegalStateException("keystore busy") else inner.byId(kid)
        override fun indexKey() = inner.indexKey()
    }

    private fun managerOver(store: TokenStore, keys: CacheKeyProvider, op: StubOP) = runBlocking {
        AccountManager(makeClient(op), AccountManagerOptions(store = store, tokenCache = TokenCacheOptions(keyProvider = keys)))
    }

    @Test fun testAnAccountEndedWhileTheListWasUnreadableStaysEnded() = runBlocking {
        val op = StubOP()
        val store = PlainStore()
        val keys = FlakyKeys(fixedKeys("a"))
        val first = managerOver(store, keys, op).restore()
        val alice = first.signIn(StubBrowser(op)).account.key
        first.close()
        keys.down = true
        val second = managerOver(store, keys, op).restore()
        assertTrue(second.list().isEmpty())
        // Revoked while the list cannot be read: the tokens go now, by the subject's account key.
        assertEquals(listOf(alice), second.revokeFor(event(CAEP.SESSION_REVOKED, Subject.issSub(ISSUER, "user-1"))))
        keys.down = false
        assertNull(TokenManager(second.client, store, autoRefresh = false, tokenCache = TokenCacheOptions(keyProvider = keys)).get(alice))
        // A subject the list is needed for is not applied, so the SET is redelivered.
        keys.down = true
        assertThrowsCode("store_error") { second.revokeFor(event(CAEP.SESSION_REVOKED, Subject.email("alice@example.test"))) }
        keys.down = false
        // The list opens (on the next write): alice is merged in, ended, and a third manager sees that.
        op.sub = "user-2"
        val bob = second.addAccount(StubBrowser(op)).account.key
        assertEquals(Account.Status.ENDED, second.get(alice)?.status)
        second.close()
        val third = managerOver(store, keys, op).restore()
        assertEquals(Account.Status.ENDED, third.get(alice)?.status)
        // An account added while the list was unreadable is written once it opens.
        assertEquals(Account.Status.SIGNED_IN, third.get(bob)?.status)
    }

    @Test fun testAFailedRemovalWhileTheListIsUnreadableLeavesTheEventUnacknowledged() = runBlocking {
        val op = StubOP()
        val keys = FlakyKeys(fixedKeys("a"))
        var failDeletes = false
        val store = object : TokenStore {
            val inner = PlainStore()
            override suspend fun get(key: String) = inner.get(key)
            override suspend fun set(key: String, value: ByteArray) = inner.set(key, value)
            override suspend fun delete(key: String) = if (failDeletes) throw IllegalStateException("disk full") else inner.delete(key)
            override val isPersistent: Boolean get() = false
        }
        val first = managerOver(store, keys, op).restore()
        first.signIn(StubBrowser(op))
        first.close()
        keys.down = true
        val second = managerOver(store, keys, op).restore()
        failDeletes = true
        assertThrowsCode("store_error") { second.revokeFor(event(CAEP.SESSION_REVOKED, Subject.issSub(ISSUER, "user-1"))) }
        failDeletes = false
        assertEquals(listOf(accountKey(ISSUER, "user-1")), second.revokeFor(event(CAEP.SESSION_REVOKED, Subject.issSub(ISSUER, "user-1"))))
    }

    @Test fun testAnAccountSignedInWhileTheListIsUnreadableIsEndedTheUsualWay() = runBlocking {
        val op = StubOP()
        val store = PlainStore()
        val both = mapOf("list" to ByteArray(32) { 1 }, "tok" to ByteArray(32) { 2 })
        val index = ByteArray(32) { 7 }
        val first = managerOver(store, CacheKeyProvider.of(both, "list", index), op).restore()
        first.signIn(StubBrowser(op))
        first.close()
        // New entries are sealed under "tok"; the key of the stored list ("list") fails, as a Keystore key can.
        val inner = CacheKeyProvider.of(both, "tok", index)
        val failing = object : CacheKeyProvider {
            override fun current() = inner.current()
            override fun byId(kid: String): javax.crypto.SecretKey? = if (kid == "list") throw IllegalStateException("keystore busy") else inner.byId(kid)
            override fun indexKey() = inner.indexKey()
        }
        val left = Collections.synchronizedList(mutableListOf<String>())
        val second = AccountManager(makeClient(op), AccountManagerOptions(store = store, tokenCache = TokenCacheOptions(keyProvider = failing),
            onLeave = { a, _ -> left.add(a.key) })).restore()
        assertTrue(second.list().isEmpty())
        op.sub = "user-2"
        val bob = second.addAccount(StubBrowser(op)).account.key
        val ended = Collections.synchronizedList(mutableListOf<String>())
        second.events.subscribe { if (it is AccountManager.Event.Ended) ended.add(it.account.key) }
        assertEquals(listOf(bob), second.revokeFor(event(RISC.ACCOUNT_DISABLED, Subject.issSub(ISSUER, "user-2"))))
        assertEquals(Account.Status.ENDED, second.get(bob)?.status)
        // Ended through end(): its hook runs and the Ended event is emitted (setting the status alone does neither).
        assertEquals(listOf(bob), ended.toList())
        assertEquals(listOf(bob), left.toList())
    }

    @Test fun testAFailedRemovalLeavesTheEventUnacknowledgedAndARedeliveryRemovesThem() = runBlocking {
        val op = StubOP()
        var failDeletes = false
        val store = object : TokenStore {
            val inner = PlainStore()
            override suspend fun get(key: String) = inner.get(key)
            override suspend fun set(key: String, value: ByteArray) = inner.set(key, value)
            override suspend fun delete(key: String) = if (failDeletes) throw IllegalStateException("disk full") else inner.delete(key)
            override val isPersistent: Boolean get() = false
        }
        val keys = fixedKeys("a")
        val accounts = managerOver(store, keys, op).restore()
        val alice = accounts.signIn(StubBrowser(op)).account.key
        failDeletes = true
        assertThrowsCode("store_error") { accounts.revokeFor(event(CAEP.SESSION_REVOKED, Subject.issSub(ISSUER, "user-1"))) }
        assertNotNull(TokenManager(accounts.client, store, autoRefresh = false, tokenCache = TokenCacheOptions(keyProvider = keys)).get(alice))
        failDeletes = false
        // Redelivered: the account is already ended, and its tokens go now.
        assertEquals(listOf(alice), accounts.revokeFor(event(CAEP.SESSION_REVOKED, Subject.issSub(ISSUER, "user-1"))))
        assertNull(TokenManager(accounts.client, store, autoRefresh = false, tokenCache = TokenCacheOptions(keyProvider = keys)).get(alice))
    }

    @Test fun testAPartlyFailedRemovalReportsEveryAccountOnce() = runBlocking {
        // Two accounts named by one subject (the same address); the removal of one of them fails, first or second.
        for (failing in listOf(0, 1)) {
            val op = StubOP()
            var failSlot: String? = null
            val store = object : TokenStore {
                val inner = PlainStore()
                override suspend fun get(key: String) = inner.get(key)
                override suspend fun set(key: String, value: ByteArray) = inner.set(key, value)
                override suspend fun delete(key: String) = if (key == failSlot) throw IllegalStateException("disk full") else inner.delete(key)
                override val isPersistent: Boolean get() = false
            }
            val keys = fixedKeys("a")
            val accounts = managerOver(store, keys, op).restore()
            val alice = accounts.signIn(StubBrowser(op)).account.key
            op.sub = "user-2"
            val bob = accounts.addAccount(StubBrowser(op)).account.key
            val both = listOf(alice, bob)
            val ended = Collections.synchronizedList(mutableListOf<String>())
            accounts.events.subscribe { if (it is AccountManager.Event.Ended) ended.add(it.account.key) }
            failSlot = CacheSeal.slot(keys, TokenCache.NS_TOKENS, both[failing])
            val revoked = event(RISC.ACCOUNT_DISABLED, Subject.email("alice@example.test"))
            assertThrowsCode("store_error") { accounts.revokeFor(revoked) }
            // Both were reported and ended; the other one's tokens are gone, the failing one's are still there.
            assertEquals(both.toSet(), ended.toSet())
            assertEquals(2, ended.size)
            for (k in both) assertEquals(Account.Status.ENDED, accounts.get(k)?.status)
            val reader = TokenManager(accounts.client, store, autoRefresh = false, tokenCache = TokenCacheOptions(keyProvider = keys))
            assertNull(reader.get(both[1 - failing]))
            assertNotNull(reader.get(both[failing]))
            // Redelivered once the store works: the remaining tokens go, and nobody is reported twice.
            failSlot = null
            assertEquals(listOf(both[failing]), accounts.revokeFor(revoked))
            assertNull(reader.get(both[failing]))
            assertEquals(2, ended.size)
            accounts.close()
        }
    }

    @Test fun testAnOnLeaveThatThrowsStillEndsTheAccount() = runBlocking {
        val op = StubOP()
        val store = PlainStore()
        val keys = fixedKeys("a")
        var failFor: String? = null
        val accounts = AccountManager(makeClient(op), AccountManagerOptions(store = store, tokenCache = TokenCacheOptions(keyProvider = keys),
            onLeave = { a, _ -> if (a.key == failFor) throw IllegalStateException("hook failed") })).restore()
        val alice = accounts.signIn(StubBrowser(op)).account.key
        op.sub = "user-2"
        val bob = accounts.addAccount(StubBrowser(op)).account.key
        val ended = Collections.synchronizedList(mutableListOf<String>())
        accounts.events.subscribe { if (it is AccountManager.Event.Ended) ended.add(it.account.key) }
        failFor = alice
        // The SET is acknowledged: the handler returns rather than throwing.
        val removed = accounts.revokeFor(event(RISC.ACCOUNT_DISABLED, Subject.email("alice@example.test")))
        assertEquals(setOf(alice, bob), removed.toSet())
        assertEquals(setOf(alice, bob), ended.toSet())
        assertEquals(2, ended.size)
        val reader = TokenManager(accounts.client, store, autoRefresh = false, tokenCache = TokenCacheOptions(keyProvider = keys))
        for (k in listOf(alice, bob)) {
            assertEquals(Account.Status.ENDED, accounts.get(k)?.status)
            assertNull(reader.get(k))
        }
        accounts.close()
    }

    @Test fun testASignOutCompletesWhenOnLeaveThrows() = runBlocking {
        val op = StubOP()
        val store = PlainStore()
        val keys = fixedKeys("a")
        val accounts = AccountManager(makeClient(op), AccountManagerOptions(store = store, tokenCache = TokenCacheOptions(keyProvider = keys),
            onLeave = { _, _ -> throw IllegalStateException("hook failed") })).restore()
        val alice = accounts.signIn(StubBrowser(op)).account.key
        accounts.signOut(alice, revoke = false, endSession = false)
        assertEquals(Account.Status.SIGNED_OUT, accounts.get(alice)?.status)
        assertNull(TokenManager(accounts.client, store, autoRefresh = false, tokenCache = TokenCacheOptions(keyProvider = keys)).get(alice))
        accounts.close()
    }

    /** A store whose delete fails for the slots named. */
    private class FailingDeletes : TokenStore {
        val inner = PlainStore()
        val failing: MutableSet<String> = Collections.synchronizedSet(HashSet())
        override suspend fun get(key: String) = inner.get(key)
        override suspend fun set(key: String, value: ByteArray) = inner.set(key, value)
        override suspend fun delete(key: String) = if (key in failing) throw IllegalStateException("disk full") else inner.delete(key)
        override val isPersistent: Boolean get() = false
    }

    private fun setEvent(type: String, subId: JsonObject, jti: String, iat: Long): SecurityEvent {
        val set = jsonObjectOf("iss" to ISSUER, "jti" to jti, "iat" to iat, "events" to jsonObjectOf(type to emptyJsonObject), "sub_id" to subId)
        return SecurityEvent(type, emptyJsonObject, set, "")
    }

    private fun tokenSlot(keys: CacheKeyProvider, key: String) = CacheSeal.slot(keys, TokenCache.NS_TOKENS, key)

    @Test fun testAFailedRevocationIsRedeliveredForFifteenMinutesThenRetriedOnEachPoll() = runBlocking {
        val op = StubOP()
        val clock = java.util.concurrent.atomic.AtomicReference(Instant.now())
        val store = FailingDeletes()
        val keys = fixedKeys("a")
        val client = makeClient(op) { it.copy(now = { clock.get() }) }
        val accounts = AccountManager(client, AccountManagerOptions(store = store, tokenCache = TokenCacheOptions(keyProvider = keys))).restore()
        val alice = accounts.signIn(StubBrowser(op)).account.key
        store.failing.add(tokenSlot(keys, alice))
        val revoked = setEvent(RISC.ACCOUNT_DISABLED, Subject.issSub(ISSUER, "user-1"), "jti-window", clock.get().epochSecond)
        assertThrowsCode("store_error") { accounts.revokeFor(revoked) }
        // On the retry list from the first failure: the receiver may give up on the SET before the window ends.
        assertEquals(listOf("jti-window"), accounts.pendingRetries())
        clock.set(clock.get().plusSeconds(14 * 60))
        assertThrowsCode("store_error") { accounts.revokeFor(revoked) }
        clock.set(clock.get().plusSeconds(60))
        // Fifteen minutes after the first failure: acknowledged, and left to the retries.
        assertEquals(emptyList<String>(), accounts.revokeFor(revoked))
        assertEquals(listOf("jti-window"), accounts.pendingRetries())
        accounts.retryPending()
        assertEquals(listOf("jti-window"), accounts.pendingRetries())
        store.failing.clear()
        accounts.retryPending()
        assertTrue(accounts.pendingRetries().isEmpty())
        assertNull(TokenManager(client, store, autoRefresh = false, tokenCache = TokenCacheOptions(keyProvider = keys)).get(alice))
    }

    @Test fun testARetryRemovesOnlyTokensWrittenByItsBound() = runBlocking {
        for (minutesBefore in listOf(10L, 0L)) {
            val op = StubOP()
            val store = FailingDeletes()
            val keys = fixedKeys("a")
            val accounts = managerOver(store, keys, op).restore()
            accounts.failureWindowMs = 0
            val alice = accounts.signIn(StubBrowser(op)).account.key
            store.failing.add(tokenSlot(keys, alice))
            // The event's iat is the bound: ten minutes before the tokens were written, or when they were.
            val iat = Instant.now().epochSecond - minutesBefore * 60
            accounts.revokeFor(setEvent(RISC.ACCOUNT_DISABLED, Subject.issSub(ISSUER, "user-1"), "jti-bound", iat))
            assertEquals(listOf("jti-bound"), accounts.pendingRetries())
            store.failing.clear()
            accounts.retryPending()
            assertTrue(accounts.pendingRetries().isEmpty())
            val held = TokenManager(accounts.client, store, autoRefresh = false, tokenCache = TokenCacheOptions(keyProvider = keys)).get(alice)
            if (minutesBefore > 0) assertNotNull("written after the bound plus 60 s: kept", held) else assertNull("covered: removed", held)
        }
    }

    @Test fun testAJtiEvictedFromTheFailureMapGetsNoFreshWindow() = runBlocking {
        val op = StubOP()
        val store = FailingDeletes()
        val keys = fixedKeys("a")
        val accounts = managerOver(store, keys, op).restore()
        accounts.failureCap = 1
        val alice = accounts.signIn(StubBrowser(op)).account.key
        store.failing.add(tokenSlot(keys, alice))
        val subject = Subject.issSub(ISSUER, "user-1")
        val first = setEvent(RISC.ACCOUNT_DISABLED, subject, "jti-1", Instant.now().epochSecond)
        val second = setEvent(RISC.ACCOUNT_DISABLED, subject, "jti-2", Instant.now().epochSecond)
        assertThrowsCode("store_error") { accounts.revokeFor(first) }
        // The second failure evicts the first from a map of one.
        assertThrowsCode("store_error") { accounts.revokeFor(second) }
        // Redelivered at once: past the bound, so acknowledged; the second is still in its window.
        assertEquals(emptyList<String>(), accounts.revokeFor(first))
        assertThrowsCode("store_error") { accounts.revokeFor(second) }
        assertEquals(setOf("jti-1", "jti-2"), accounts.pendingRetries().toSet())
    }

    @Test fun testEachPollRetriesWithinItsBudgetAndRotates() = runBlocking {
        val op = StubOP()
        val store = FailingDeletes()
        val keys = fixedKeys("a")
        val accounts = managerOver(store, keys, op).restore()
        accounts.failureWindowMs = 0
        accounts.retryBudgetEntries = 1
        val keysBySub = LinkedHashMap<String, String>()
        for (sub in listOf("user-1", "user-2", "user-3")) {
            op.sub = sub
            keysBySub[sub] = (if (keysBySub.isEmpty()) accounts.signIn(StubBrowser(op)) else accounts.addAccount(StubBrowser(op))).account.key
        }
        for (k in keysBySub.values) store.failing.add(tokenSlot(keys, k))
        for (sub in keysBySub.keys) accounts.revokeFor(setEvent(RISC.ACCOUNT_DISABLED, Subject.issSub(ISSUER, sub), "jti-$sub", Instant.now().epochSecond))
        assertEquals(listOf("jti-user-1", "jti-user-2", "jti-user-3"), accounts.pendingRetries())
        // user-1's removal keeps failing; the others' work now.
        store.failing.retainAll(setOf(tokenSlot(keys, keysBySub["user-1"]!!)))
        val logged = Collections.synchronizedList(mutableListOf<String>())
        val previous = OIDCLog.handler
        OIDCLog.handler = { _, message -> if ("retry budget" in message) logged.add(message) }
        try {
            accounts.retryPending()
            // One entry tried (user-1, which failed and went to the back), and one line for the budget.
            assertEquals(listOf("jti-user-2", "jti-user-3", "jti-user-1"), accounts.pendingRetries())
            assertEquals(1, logged.size)
            accounts.retryPending()
            assertEquals(listOf("jti-user-3", "jti-user-1"), accounts.pendingRetries())
            accounts.retryPending()
            assertEquals(listOf("jti-user-1"), accounts.pendingRetries())
            assertEquals(3, logged.size)
        } finally {
            OIDCLog.handler = previous
        }
        val reader = TokenManager(accounts.client, store, autoRefresh = false, tokenCache = TokenCacheOptions(keyProvider = keys))
        assertNull(reader.get(keysBySub["user-2"]!!))
        assertNull(reader.get(keysBySub["user-3"]!!))
        assertNotNull(reader.get(keysBySub["user-1"]!!))
    }

    @Test fun testTheRetriesRunAtTheStartOfEachPoll() = runBlocking {
        val op = StubOP()
        val store = FailingDeletes()
        val keys = fixedKeys("a")
        val accounts = managerOver(store, keys, op).restore()
        accounts.failureWindowMs = 0
        val alice = accounts.signIn(StubBrowser(op)).account.key
        val active = accounts.getTokenSet()
        store.failing.add(tokenSlot(keys, alice))
        accounts.revokeFor(setEvent(RISC.ACCOUNT_DISABLED, Subject.issSub(ISSUER, "user-1"), "jti-poll", Instant.now().epochSecond))
        assertEquals(listOf("jti-poll"), accounts.pendingRetries())
        store.failing.clear()
        val receiver = accounts.attach(SSFReceiver(SSFReceiverConfiguration(transmitterIssuer = ISSUER,
            authorization = SSFAuthorization.oidc(accounts.client) { active },
            pollInterval = 3600.0, transport = op, onEventReceived = null)))
        // catchUp polls once: the retries run first, before the poll request.
        receiver.start(catchUp = true)
        receiver.stop()
        assertTrue(accounts.pendingRetries().isEmpty())
    }

    /** A store whose writes fail for the slots named. */
    private class FailingWrites : TokenStore {
        val inner = PlainStore()
        val failing: MutableSet<String> = Collections.synchronizedSet(HashSet())
        override suspend fun get(key: String) = inner.get(key)
        override suspend fun set(key: String, value: ByteArray) = if (key in failing) throw IllegalStateException("disk full") else inner.set(key, value)
        override suspend fun delete(key: String) = inner.delete(key)
        override val isPersistent: Boolean get() = false
    }

    @Test fun testAnAccountEndedWhileTheListCannotBeWrittenIsStillReported() = runBlocking {
        val op = StubOP()
        val store = FailingWrites()
        val keys = fixedKeys("a")
        val accounts = managerOver(store, keys, op).restore()
        val alice = accounts.signIn(StubBrowser(op)).account.key
        val ended = Collections.synchronizedList(mutableListOf<String>())
        accounts.events.subscribe { if (it is AccountManager.Event.Ended) ended.add(it.account.key) }
        store.failing.add(CacheSeal.slot(keys, TokenCache.NS_ACCOUNTS, "accounts"))
        val revoked = setEvent(RISC.ACCOUNT_DISABLED, Subject.issSub(ISSUER, "user-1"), "jti-persist", Instant.now().epochSecond)
        // The list could not be written: the SET is left for redelivery, and the account was still reported.
        assertThrowsCode("store_error") { accounts.revokeFor(revoked) }
        assertEquals(listOf(alice), ended.toList())
        assertEquals(Account.Status.ENDED, accounts.get(alice)?.status)
        assertNull(TokenManager(accounts.client, store, autoRefresh = false, tokenCache = TokenCacheOptions(keyProvider = keys)).get(alice))
        // Redelivered once the store works: nothing is left to do, and nobody is reported twice.
        store.failing.clear()
        accounts.revokeFor(revoked)
        assertEquals(listOf(alice), ended.toList())
    }

    @Test fun testASignOutWhileTheListCannotBeWrittenIsStillReported() = runBlocking {
        val op = StubOP()
        val store = FailingWrites()
        val keys = fixedKeys("a")
        val accounts = managerOver(store, keys, op).restore()
        val alice = accounts.signIn(StubBrowser(op)).account.key
        val out = Collections.synchronizedList(mutableListOf<String>())
        accounts.events.subscribe { if (it is AccountManager.Event.SignedOut) out.add(it.account.key) }
        store.failing.add(CacheSeal.slot(keys, TokenCache.NS_ACCOUNTS, "accounts"))
        try {
            accounts.signOut(alice, revoke = false, endSession = false)
            fail("the failed write is thrown")
        } catch (e: IllegalStateException) {
            // The store's own error, after the event.
        }
        assertEquals(listOf(alice), out.toList())
        assertEquals(Account.Status.SIGNED_OUT, accounts.get(alice)?.status)
    }

    @Test fun testASetIssuedMoreThanTheWindowAgoIsPastTheBoundAtItsFirstFailure() = runBlocking {
        val op = StubOP()
        val store = FailingDeletes()
        val keys = fixedKeys("a")
        val accounts = managerOver(store, keys, op).restore()
        val alice = accounts.signIn(StubBrowser(op)).account.key
        store.failing.add(tokenSlot(keys, alice))
        val old = setEvent(RISC.ACCOUNT_DISABLED, Subject.issSub(ISSUER, "user-1"), "jti-old", Instant.now().epochSecond - 16 * 60)
        // First failure, but issued sixteen minutes ago: acknowledged at once, and left to the retries.
        assertEquals(emptyList<String>(), accounts.revokeFor(old))
        assertEquals(listOf("jti-old"), accounts.pendingRetries())
        // Without an iat the window starts at the first failure, as before.
        val undated = SecurityEvent(RISC.ACCOUNT_DISABLED, emptyJsonObject, jsonObjectOf("iss" to ISSUER, "jti" to "jti-undated",
            "events" to jsonObjectOf(RISC.ACCOUNT_DISABLED to emptyJsonObject), "sub_id" to Subject.issSub(ISSUER, "user-1")), "")
        assertThrowsCode("store_error") { accounts.revokeFor(undated) }
    }

    @Test fun testARetryOlderThanTheAbsoluteLifetimeIsDropped() = runBlocking {
        val op = StubOP()
        val store = FailingDeletes()
        val keys = fixedKeys("a")
        val accounts = AccountManager(makeClient(op), AccountManagerOptions(store = store,
            tokenCache = TokenCacheOptions(absoluteLifetimeSec = 3600, keyProvider = keys))).restore()
        accounts.failureWindowMs = 0
        val alice = accounts.signIn(StubBrowser(op)).account.key
        store.failing.add(tokenSlot(keys, alice))
        val now = Instant.now().epochSecond
        // Past the lifetime, but within its 60 s slack: kept.
        accounts.revokeFor(setEvent(RISC.ACCOUNT_DISABLED, Subject.issSub(ISSUER, "user-1"), "jti-slack", now - 3600 - 30))
        accounts.revokeFor(setEvent(RISC.ACCOUNT_DISABLED, Subject.issSub(ISSUER, "user-1"), "jti-stale", now - 7200))
        accounts.revokeFor(setEvent(RISC.ACCOUNT_DISABLED, Subject.issSub(ISSUER, "user-1"), "jti-fresh", now))
        assertEquals(listOf("jti-slack", "jti-stale", "jti-fresh"), accounts.pendingRetries())
        accounts.retryPending()
        // The stale one is dropped without a try; the others failed and stay.
        assertEquals(setOf("jti-slack", "jti-fresh"), accounts.pendingRetries().toSet())
    }

    @Test fun testWithNoAbsoluteLifetimeARetryIsDroppedAtThirtyDays() = runBlocking {
        val op = StubOP()
        val store = FailingDeletes()
        val keys = fixedKeys("a")
        val accounts = AccountManager(makeClient(op), AccountManagerOptions(store = store,
            tokenCache = TokenCacheOptions(absoluteLifetimeSec = 0, keyProvider = keys))).restore()
        accounts.failureWindowMs = 0
        val alice = accounts.signIn(StubBrowser(op)).account.key
        store.failing.add(tokenSlot(keys, alice))
        val now = Instant.now().epochSecond
        accounts.revokeFor(setEvent(RISC.ACCOUNT_DISABLED, Subject.issSub(ISSUER, "user-1"), "jti-31d", now - 31 * 86_400))
        accounts.revokeFor(setEvent(RISC.ACCOUNT_DISABLED, Subject.issSub(ISSUER, "user-1"), "jti-29d", now - 29 * 86_400))
        accounts.retryPending()
        assertEquals(listOf("jti-29d"), accounts.pendingRetries())
    }

    @Test fun testCredentialChangeWhileTheListCannotBeWrittenIsStillReported() = runBlocking {
        val op = StubOP()
        val store = FailingWrites()
        val keys = fixedKeys("a")
        val accounts = managerOver(store, keys, op).restore()
        val alice = accounts.signIn(StubBrowser(op)).account.key
        val updated = Collections.synchronizedList(mutableListOf<Account.Status>())
        accounts.events.subscribe { if (it is AccountManager.Event.Updated) updated.add(it.account.status) }
        store.failing.add(CacheSeal.slot(keys, TokenCache.NS_ACCOUNTS, "accounts"))
        val changed = setEvent(CAEP.CREDENTIAL_CHANGE, Subject.issSub(ISSUER, "user-1"), "jti-cred", Instant.now().epochSecond)
        // Updated is emitted, and the failed write is then thrown, leaving the SET for redelivery.
        assertThrowsCode("store_error") { accounts.revokeFor(changed) }
        assertEquals(listOf(Account.Status.TOKENS_MISSING), updated.toList())
        assertEquals(Account.Status.TOKENS_MISSING, accounts.get(alice)?.status)
    }

    @Test fun testAReplaceKeepsAnUnknownCreationTimeUnknown() = runBlocking {
        val store = PlainStore(CacheKeyProvider.random())
        val cache = TokenCache(store, TokenCache.NS_TOKENS, TokenCacheOptions(), lifetimes = true) { System.currentTimeMillis() }
        val slot = cache.slot("acct")
        // An entry whose creation time is not recorded.
        val body = jsonObjectOf("createdAt" to 0, "lastUsedAt" to System.currentTimeMillis(), "data" to Base64URL.encode("one".encodeToByteArray())).jsonBytes()
        store.set(slot, CacheSeal.seal(store.cacheKeyProvider!!, TokenCache.NS_TOKENS, slot, body).encodeToByteArray())
        val read = cache.read("acct")!!
        assertEquals(0L, read.createdAt)
        assertTrue(cache.replace(read, "two".encodeToByteArray()))
        val again = cache.read("acct")!!
        assertEquals("two", again.data.decodeToString())
        assertEquals(0L, again.createdAt)
    }

    @Test fun testActivationOfExpiredTokensWithoutARefreshTokenIsTokensMissing() = runBlocking {
        val op = StubOP()
        val store = PlainStore()
        val keys = fixedKeys("a")
        val first = managerOver(store, keys, op).restore()
        val signedIn = first.signIn(StubBrowser(op))
        val alice = signedIn.account.key
        first.close()
        TokenManager(first.client, store, autoRefresh = false, tokenCache = TokenCacheOptions(keyProvider = keys))
            .set(alice, signedIn.tokenSet.copy(expiresAt = 1, refreshToken = null))
        val errors = Collections.synchronizedList(mutableListOf<String>())
        val second = managerOver(store, keys, op)
        second.events.subscribe { if (it is AccountManager.Event.ActivationError) errors.add(it.error.code ?: "") }
        second.restore()
        // The tokens opened and are expired with nothing to refresh them: removed, as before, with no error.
        assertTrue(errors.isEmpty())
        assertEquals(Account.Status.TOKENS_MISSING, second.get(alice)?.status)
        assertNull(TokenManager(first.client, store, autoRefresh = false, tokenCache = TokenCacheOptions(keyProvider = keys)).get(alice))
    }

    @Test fun testActivationKeepsTokensThatDoNotOpenNow() = runBlocking {
        val op = StubOP()
        val store = PlainStore()
        val both = mapOf("list" to ByteArray(32) { 1 }, "tok" to ByteArray(32) { 2 })
        val index = ByteArray(32) { 7 }
        val first = managerOver(store, CacheKeyProvider.of(both, "list", index), op).restore()
        val signedIn = first.signIn(StubBrowser(op))
        val alice = signedIn.account.key
        first.close()
        // The tokens are written again under the other key; the list and the active account stay under "list".
        TokenManager(first.client, store, autoRefresh = false,
            tokenCache = TokenCacheOptions(keyProvider = CacheKeyProvider.of(both, "tok", index))).set(alice, signedIn.tokenSet)
        // A provider that holds both but fails for "tok", as a Keystore that fails for one key.
        val inner = CacheKeyProvider.of(both, "list", index)
        val failing = object : CacheKeyProvider {
            override fun current() = inner.current()
            override fun byId(kid: String): javax.crypto.SecretKey? = if (kid == "tok") throw IllegalStateException("keystore busy") else inner.byId(kid)
            override fun indexKey() = inner.indexKey()
        }
        val errors = Collections.synchronizedList(mutableListOf<String>())
        val second = managerOver(store, failing, op)
        second.events.subscribe { if (it is AccountManager.Event.ActivationError) errors.add(it.error.code ?: "") }
        second.restore()
        assertEquals(listOf("store_error"), errors.toList())
        assertEquals(Account.Status.SIGNED_IN, second.get(alice)?.status)
        assertNotNull(TokenManager(first.client, store, autoRefresh = false,
            tokenCache = TokenCacheOptions(keyProvider = CacheKeyProvider.of(both, "tok", index))).get(alice))
    }

    @Test fun testARefusedAttachLeavesNoHandlers() = runBlocking {
        val s = setUp()
        val active = s.accounts.getTokenSet()
        val r = SSFReceiver(SSFReceiverConfiguration(transmitterIssuer = ISSUER, authorization = SSFAuthorization.oidc(s.accounts.client) { active },
            pollInterval = 3600.0, transport = s.op, onEventReceived = null))
        r.start()
        try {
            s.accounts.attach(r)
            fail("attach after start() must throw")
        } catch (e: IllegalStateException) {
            // Expected.
        }
        s.op.queueSET(CAEP.SESSION_REVOKED, subId = Subject.issSub(ISSUER, "user-1"))
        r.poll()
        r.stop()
        assertNotNull("no handler of the refused attach ran", s.other.get(s.alice))
    }

    @Test fun testAKnownStreamWithoutEventsOrARefusedUpdateIsUsedAsItIs() = runBlocking {
        val s = setUp()
        val active = s.accounts.getTokenSet()
        fun receiver(id: String? = null) = SSFReceiver(SSFReceiverConfiguration(transmitterIssuer = ISSUER,
            authorization = SSFAuthorization.oidc(s.accounts.client) { active }, streamID = id, pollInterval = 3600.0,
            transport = s.op, onEventReceived = null))
        val first = receiver()
        first.start()
        val id = first.stream?.string("stream_id")!!
        first.stop()
        // The GET says nothing about events_requested: no PATCH.
        s.op.omitEventsRequested = true
        val quiet = s.accounts.attach(receiver(id))
        quiet.start()
        quiet.stop()
        assertFalse(RISC.ACCOUNT_PURGED in (s.op.stream(id)?.get("events_requested").stringArrayValue ?: emptyList()))
        // The PATCH is refused: logged, and the stream is used as it was.
        s.op.omitEventsRequested = false
        s.op.refusePatch = true
        val refused = s.accounts.attach(receiver(id))
        assertEquals(id, refused.start().string("stream_id"))
        s.op.queueSET(RISC.ACCOUNT_PURGED, subId = Subject.issSub(ISSUER, "user-1"))
        refused.poll()
        refused.stop()
        assertNull("the stream still delivers to the attached handlers", s.other.get(s.alice))
    }

    @Test fun testRevocationRacingARefreshLeavesNoTokens() = runBlocking {
        val s = setUp()
        s.op.tokenDelay = 300
        val refreshing = async(Dispatchers.Default) { runCatching { s.other.refresh(s.bob) } }
        kotlinx.coroutines.delay(100)
        s.accounts.revokeFor(event(CAEP.SESSION_REVOKED, Subject.issSub(ISSUER, "user-2")))
        refreshing.await()
        assertNull(s.other.get(s.bob))
        assertNull(s.accounts.tokens.get(s.bob))
    }

    @Test fun testTheAccountListIsSealedAndSurvivesARestore() = runBlocking {
        val s = setUp()
        val dump = MemoryDump(s.store).text()
        assertFalse(dump.contains("alice@example.test"))
        assertFalse(dump.contains(s.alice))
        val again = AccountManager(s.accounts.client, AccountManagerOptions(store = s.store)).restore()
        assertEquals(setOf(s.alice, s.bob), again.list().map { it.key }.toSet())
        assertEquals(s.bob, again.activeKey())
    }

    @Test fun testLegacyEntriesAreRemovedOnRestore() = runBlocking {
        val op = StubOP()
        val store = PlainStore(fixedKeys("a"))
        val legacyKey = accountKey(ISSUER, "user-1")
        store.values["accounts"] = jsonObjectOf("accounts" to listOf(jsonObjectOf("key" to legacyKey, "status" to "signed-in",
            "addedAt" to 1.0, "lastUsedAt" to 1.0))).jsonBytes()
        store.values["active:accounts"] = legacyKey.encodeToByteArray()
        store.values[legacyKey] = "{}".encodeToByteArray()
        val accounts = AccountManager(makeClient(op), AccountManagerOptions(store = store)).restore()
        assertTrue(accounts.list().isEmpty())
        assertNull(accounts.activeKey())
        assertFalse(store.values.containsKey("accounts"))
        assertFalse(store.values.containsKey("active:accounts"))
        assertFalse(store.values.containsKey(legacyKey))
    }
}

class TokenCacheRedactionTests {
    @Test fun testNoTokenIsPrinted() = runBlocking {
        val op = StubOP()
        val client = makeClient(op)
        val result = client.authorize(StubBrowser(op))
        val ts = result.tokenSet
        val texts = listOf(ts.toString(), result.toString(), TokenManager.Event.Refreshed("k", ts).toString(),
            AuthorizationTransaction("st", "no", "verifier-123", "r", null, null, null, null, ISSUER, CLIENT_ID, 0.0).toString(),
            TokenCache.Entry("slot", ByteArray(1), "data".encodeToByteArray(), 0, 0).toString())
        for (text in texts) {
            assertFalse(text, text.contains(ts.accessToken))
            assertFalse(text, text.contains(ts.refreshToken!!))
            assertFalse(text, text.contains(ts.idToken!!))
            assertFalse(text, text.contains("verifier-123"))
            assertTrue(text, text.contains("<redacted>"))
        }
    }

    @Test fun testTransactionsAreSealedAndSlotted() = runBlocking {
        val op = StubOP()
        val held = Collections.synchronizedMap(HashMap<String, ByteArray>())
        val keys = CacheKeyProvider.random()
        val transactions = object : TransactionStore {
            override suspend fun set(id: String, value: ByteArray) { held[id] = value }
            override suspend fun take(id: String): ByteArray? = held.remove(id)
            override suspend fun sweep(cutoff: Instant) {}
            override val cacheKeyProvider: CacheKeyProvider get() = keys
        }
        val client = makeClient(op) { it.copy(transactionStore = transactions) }
        val request = client.createAuthorizationRequest()
        val text = held.entries.joinToString { it.key + "=" + it.value.decodeToString() }
        assertFalse(text.contains(request.state))
        assertFalse(text.contains("codeVerifier"))
        assertEquals("ok", client.completeAuthorization(op.authorize(request.url)).tokenSet.let { "ok" })
        assertTrue(held.isEmpty())
    }

    @Test fun testAnApplicationTransactionStoreWithoutAKeyStillWorks() = runBlocking {
        val op = StubOP()
        val held = Collections.synchronizedMap(HashMap<String, ByteArray>())
        val transactions = object : TransactionStore {
            override suspend fun set(id: String, value: ByteArray) { held[id] = value }
            override suspend fun take(id: String): ByteArray? = held.remove(id)
            override suspend fun sweep(cutoff: Instant) {}
        }
        val client = makeClient(op) { it.copy(transactionStore = transactions) }
        val request = client.createAuthorizationRequest()
        assertFalse(held.containsKey(request.state))
        assertNotNull(client.completeAuthorization(op.authorize(request.url)).tokenSet.accessToken)
    }

    @Test fun testTheConfigurationReadsTheLifetimes() {
        val base = jsonObjectOf("MetadataURL" to "$ISSUER/.well-known/openid-configuration", "ClientID" to CLIENT_ID, "RedirectURI" to REDIRECT.toString())
        assertEquals(TokenCacheOptions(), OIDCAppConfiguration.fromObject(base).tokenCache)
        val set = OIDCAppConfiguration.fromObject(base.with("tokenCache.idleTimeoutSec", 60).with("tokenCache.absoluteLifetimeSec", 0)).tokenCache
        assertEquals(60L, set.idleTimeoutSec)
        assertEquals(0L, set.absoluteLifetimeSec)
        assertTrue(OIDCAppConfiguration.fromObject(base).dpop)
        runBlocking { assertThrowsCode("invalid_argument") { OIDCAppConfiguration.fromObject(base.with("tokenCache.idleTimeoutSec", -1)) } }
    }
}
