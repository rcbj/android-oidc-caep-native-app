// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

package net.rcbj.oidccaep

import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.time.Instant
import java.util.UUID

/**
 * Caches token sets per key and keeps them fresh.
 *
 * - [getTokenSet] always returns tokens valid for at least `refreshSkew`, refreshing on demand.
 * - With `autoRefresh` (the default), a timer refreshes each key's tokens `refreshSkew` before they expire.
 * - Concurrent refreshes of one key are merged into one token-endpoint call, and a refresh and a delete of one key
 *   never interleave, so a rotating refresh token is never presented twice and revoked tokens are never written back.
 * - [set] with `schedule = false`, and [unschedule], keep a key's tokens without refreshing them.
 * - The store holds each key's tokens under a slot (an HMAC of the key), sealed with AES-256-GCM when the store has
 *   a key provider, with the idle and absolute lifetimes of [tokenCache] checked at every read: an expired entry is
 *   removed and [get] answers null (docs/token-cache.md). A refresh is written back by compare-and-set against what
 *   it read, so a key deleted (signed out, revoked) while the refresh ran is never written back.
 */
public class TokenManager(
    public val client: OIDCClient,
    internal val store: TokenStore = MemoryTokenStore(),
    internal val refreshSkew: Double = 60.0,
    internal val autoRefresh: Boolean = true,
    internal val minRefreshDelay: Double = 1.0,
    internal val retryDelay: Double = 5.0,
    internal val tokenCache: TokenCacheOptions = TokenCacheOptions(),
) {
    public sealed class Event {
        /** New tokens obtained with the refresh token. */
        public data class Refreshed(val key: String, val tokenSet: TokenSet) : Event()
        /** A refresh failed (the tokens are dropped when the grant is invalid). */
        public data class RefreshError(val key: String, val error: OIDCError) : Event()
        /** The key's tokens could not be renewed and were removed. */
        public data class Expired(val key: String) : Event()
        /** The key's tokens were deleted with [delete]. */
        public data class Removed(val key: String) : Event()
    }

    public val events: EventHub<Event> = EventHub()

    private val dispatcher = actorDispatcher()
    private val scope = CoroutineScope(SupervisorJob() + dispatcher)
    private val timers = HashMap<String, Pair<UUID, Job>>()
    private val wanted = HashSet<String>()
    private val inflight = HashMap<String, CompletableDeferred<TokenSet>>()
    private val locks = KeyedMutex()

    private val now: Instant get() = client.options.now()

    internal val cache = TokenCache(store, TokenCache.NS_TOKENS, tokenCache, lifetimes = true) { client.options.now().toEpochMilli() }

    private suspend fun <T> serial(body: suspend () -> T): T = withContext(dispatcher) { body() }

    /** Stores tokens for a key and (unless [schedule] is false) schedules their proactive refresh. */
    public suspend fun set(key: String, tokenSet: TokenSet, schedule: Boolean = true): TokenSet = serial {
        writeNew(key, tokenSet)
        if (schedule) wanted.add(key) else unscheduleNow(key)
        scheduleTimer(key, tokenSet)
        tokenSet
    }

    /** Schedules the proactive refresh of the tokens already stored for [key]. */
    public suspend fun schedule(key: String): Unit = serial {
        wanted.add(key)
        runCatching { get(key) }.getOrNull()?.let { scheduleTimer(key, it) }
    }

    /** Stops refreshing [key]'s tokens in the background; they stay stored. */
    public suspend fun unschedule(key: String): Unit = serial { unscheduleNow(key) }

    private fun unscheduleNow(key: String) {
        wanted.remove(key)
        timers.remove(key)?.second?.cancel()
    }

    /**
     * The cached tokens (the access token possibly expired) for [key]. Null when there are none, or when the entry
     * has passed the cache's idle or absolute lifetime or no longer opens (it is then removed).
     */
    public suspend fun get(key: String): TokenSet? = read(key)?.second

    /** The entry and its tokens. A legacy entry (kept under the raw key before the slots) is removed: no session. */
    private suspend fun read(key: String): Pair<TokenCache.Entry, TokenSet>? {
        val entry = cache.read(key)
        if (entry == null) {
            runCatching { if (store.get(key) != null) store.delete(key) }
            return null
        }
        return try {
            entry to TokenSet.fromJson(parseJsonObject(entry.data))
        } catch (e: OIDCError) {
            null
        } finally {
            entry.data.fill(0)
        }
    }

    private suspend fun writeNew(key: String, tokenSet: TokenSet) {
        val bytes = tokenSet.json.jsonBytes()
        try { cache.write(key, bytes) } finally { bytes.fill(0) }
    }

    /** A usable access token for [key]. Prefer [getTokenSet] when the token may be DPoP-bound: its `tokenType` decides the header. */
    public suspend fun getAccessToken(key: String, forceRefresh: Boolean = false): String = getTokenSet(key, forceRefresh).accessToken

    /** The cached token set for [key], refreshed first if the access token is (nearly) expired. */
    public suspend fun getTokenSet(key: String, forceRefresh: Boolean = false): TokenSet = serial {
        var ts = get(key) ?: throw OIDCError(OIDCError.Kind.GENERAL, "No tokens cached for $key", code = "no_tokens")
        if (forceRefresh || ts.isExpired(refreshSkew, now)) {
            if (ts.refreshToken != null) {
                ts = refresh(key)
            } else if (ts.isExpired(now = now)) {
                drop(key, Event.Expired(key))
                throw OIDCError(OIDCError.Kind.GENERAL, "Access token expired and no refresh_token is available", code = "token_expired")
            }
        }
        ts
    }

    /** Refreshes the tokens for [key] now. Concurrent calls share one request. */
    public suspend fun refresh(key: String): TokenSet {
        val (deferred, owner) = serial {
            inflight[key]?.let { it to false } ?: CompletableDeferred<TokenSet>().also { inflight[key] = it }.let { it to true }
        }
        if (!owner) return deferred.await()
        // Cleared before the awaiters resume: a refresh asked for after this one finished is a new refresh.
        val result = runCatching { performRefresh(key) }
        serial { inflight.remove(key) }
        result.fold({ deferred.complete(it) }, { deferred.completeExceptionally(it) })
        return result.getOrThrow()
    }

    private suspend fun performRefresh(key: String): TokenSet {
        val before = get(key) ?: throw OIDCError(OIDCError.Kind.GENERAL, "No tokens cached for $key", code = "no_tokens")
        var sent: String? = null
        var sentFrom: TokenCache.Entry? = null
        try {
            return locks.withLock(lockName(key)) {
                refreshHoldingLock(key, before) { entry, token ->
                    sentFrom = entry
                    sent = token
                }
            }
        } catch (error: Throwable) {
            if (error is kotlinx.coroutines.CancellationException) throw error
            val e = OIDCError.wrap(error)
            val refused = e.kind == OIDCError.Kind.OAUTH && (e.code == "invalid_grant" || e.code == "invalid_client")
            // What the store holds now. For invalid_grant, another process sharing the store may have rotated the
            // refresh token first: the store is read once, after a moment for it to write what the provider gave it,
            // and its tokens are used.
            var again: Pair<TokenCache.Entry, TokenSet>? = null
            if (refused && sent != null) {
                if (e.code == "invalid_grant") delay(REUSE_SETTLE_MS)
                again = runCatching { read(key) }.getOrNull()
                val theirs = again?.second
                if (e.code == "invalid_grant" && theirs != null && theirs.refreshToken != sent) {
                    serial { scheduleTimer(key, theirs) }
                    return theirs
                }
            }
            events.emit(Event.RefreshError(key, e))
            if (refused) {
                // Removed only if it is still exactly the entry whose refresh token was refused: a sign-in written
                // meanwhile stays, and then the key has not expired (no Expired event, so an AccountManager does not
                // end it). Nothing there any more is expired too.
                val held = again ?: runCatching { read(key) }.getOrNull()
                // The entry as re-read when it still holds the refused token (a slow refresh may have touched its
                // lastUsedAt meanwhile), else the one the token was sent from.
                val target = if (held != null && held.second.refreshToken == sent) held.first else sentFrom
                serial {
                    val removed = held == null ||
                        (target != null && runCatching { cache.removeIfUnchanged(target) }.getOrDefault(false))
                    if (removed) {
                        unscheduleNow(key)
                        events.emit(Event.Expired(key))
                    }
                }
            }
            throw e
        }
    }

    private suspend fun refreshHoldingLock(key: String, before: TokenSet, sending: (TokenCache.Entry, String?) -> Unit): TokenSet {
        val (entry, current) = read(key) ?: throw OIDCError(OIDCError.Kind.GENERAL, "Tokens for $key were removed", code = "no_tokens")
        // Another refresh may have finished while this one waited for the lock.
        if (current.accessToken != before.accessToken && !current.isExpired(refreshSkew, now)) {
            serial { scheduleTimer(key, current) }
            return current
        }
        sending(entry, current.refreshToken)
        val next = client.refresh(current)
        // Written back only over exactly what was read: the key may have been deleted (signed out, revoked by a
        // security event, here or in another process) while the request was in flight, and is never resurrected.
        val bytes = next.json.jsonBytes()
        val replaced = try { cache.replace(entry, bytes) } finally { bytes.fill(0) }
        if (!replaced) {
            val theirs = get(key)
            if (theirs == null) {
                // Its new tokens are revoked rather than left valid at the OP.
                client.revokeQuietly(next.accessToken, next.refreshToken)
                throw OIDCError(OIDCError.Kind.GENERAL, "Tokens for $key were removed during refresh", code = "no_tokens")
            }
            // Somebody else (a sign-in, another process's refresh) wrote newer tokens: theirs stand.
            serial { scheduleTimer(key, theirs) }
            return theirs
        }
        serial {
            if (key !in wanted) unscheduleNow(key)
            scheduleTimer(key, next)
        }
        events.emit(Event.Refreshed(key, next))
        return next
    }

    /**
     * Removes the tokens for [key], optionally revoking them at the OP (RFC 7009). A refresh in flight finishes first,
     * so it cannot write its tokens back after they were removed (e.g. on a CAEP session-revoked).
     */
    public suspend fun delete(key: String, revoke: Boolean = false): TokenSet? {
        val held = locks.withLock(lockName(key)) {
            val held = get(key)
            serial { drop(key, Event.Removed(key)) }
            held
        }
        if (revoke && held != null) client.revokeQuietly(held.accessToken, held.refreshToken)
        return held
    }

    /** Cancels every refresh timer (call on shutdown). */
    public suspend fun close(): Unit = serial {
        for (t in timers.values) t.second.cancel()
        timers.clear()
        wanted.clear()
    }

    private suspend fun drop(key: String, event: Event) {
        unscheduleNow(key)
        runCatching { cache.remove(key) }
        events.emit(event)
    }

    private fun scheduleTimer(key: String, ts: TokenSet) {
        timers.remove(key)?.second?.cancel()
        val expiresAt = ts.expiresAt
        if (!autoRefresh || key !in wanted || expiresAt == null || ts.refreshToken == null) return
        val due = expiresAt - ts.effectiveSkew(refreshSkew) - now.seconds
        startTimer(key, maxOf(minRefreshDelay, due))
    }

    private fun startTimer(key: String, delaySeconds: Double) {
        val id = UUID.randomUUID()
        val job = scope.launch {
            delay((minOf(delaySeconds, 86_400.0 * 30) * 1000).toLong())
            timerFired(key, id)
        }
        timers[key] = id to job
    }

    private suspend fun timerFired(key: String, id: UUID) {
        if (timers[key]?.first != id) return
        timers.remove(key)
        try { refresh(key) } catch (e: Exception) { retry(key) }
    }

    /** After a transient background-refresh failure (already reported as RefreshError), try again later. */
    private suspend fun retry(key: String) = serial {
        val ts = runCatching { get(key) }.getOrNull()
        if (ts == null || timers[key] != null || key !in wanted) return@serial
        if (ts.isExpired(now = now)) {
            drop(key, Event.Expired(key))
            return@serial
        }
        startTimer(key, retryDelay)
    }

    /** Cancels the manager's timers for good. */
    internal fun shutdown() = scope.cancel()

    private fun lockName(key: String) = "refresh:$key"

    private companion object {
        /** How long a refused refresh waits before it reads the store again (another process's rotation). */
        const val REUSE_SETTLE_MS = 250L
    }
}
