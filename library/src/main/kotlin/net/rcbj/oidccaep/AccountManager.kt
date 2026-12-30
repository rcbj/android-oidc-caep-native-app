// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

package net.rcbj.oidccaep

import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject
import java.net.URI
import java.time.Instant

/** ID token claims an account record keeps, for display and for naming the account to the OP. No tokens. */
internal val profileClaims = setOf("iss", "sub", "sid", "name", "given_name", "family_name", "preferred_username", "email",
    "email_verified", "phone_number", "phone_number_verified", "picture", "acr", "amr", "auth_time")

/** One person signed in through this client in this app. Holds no token. */
public data class Account(
    /** Stable id derived from `iss` and `sub` ([accountKey]). */
    public val key: String,
    public val status: Status,
    public val endedReason: String? = null,
    public val addedAt: Instant,
    public val lastUsedAt: Instant,
    /** When the status last left `signed-in`. */
    public val changedAt: Instant? = null,
    /** The profile claims of its latest validated ID token. */
    public val claims: JsonObject = emptyJsonObject,
) {
    public enum class Status(public val value: String) {
        /** Its tokens are in the cache. */
        SIGNED_IN("signed-in"),
        /** Not signed out, but its cached tokens could not be used; [AccountManager.resume] asks the OP for new ones. */
        TOKENS_MISSING("tokens-missing"),
        SIGNED_OUT("signed-out"),
        /** Ended by the OP, a security event or a refused refresh; see [endedReason]. */
        ENDED("ended"),
    }

    val iss: String get() = claims.string("iss") ?: ""
    val sub: String get() = claims.string("sub") ?: ""
    /** The OP session (OpenID Connect Front-/Back-Channel Logout `sid`). */
    val sid: String? get() = claims.string("sid")
    val name: String? get() = claims.string("name")
    val email: String? get() = claims.string("email")
    val preferredUsername: String? get() = claims.string("preferred_username")

    /** What [subjectMatches] compares a security event's subject with. */
    val identity: SubjectIdentity
        get() = SubjectIdentity(iss, sub, sid, email, claims["email_verified"].boolValue == true, claims.string("phone_number"),
            claims["phone_number_verified"].boolValue == true)

    internal fun toJson(): JsonObject = jsonObjectOf("key" to key, "status" to status.value, "endedReason" to endedReason,
        "addedAt" to addedAt.toEpochMilli() / 1000.0, "lastUsedAt" to lastUsedAt.toEpochMilli() / 1000.0,
        "changedAt" to changedAt?.let { it.toEpochMilli() / 1000.0 }, "claims" to claims)

    internal companion object {
        fun fromJson(o: JsonObject): Account? {
            val key = o.string("key") ?: return null
            val status = Status.entries.firstOrNull { it.value == o.string("status") } ?: return null
            fun instant(name: String) = o[name].doubleValue?.let { Instant.ofEpochMilli((it * 1000).toLong()) }
            return Account(key, status, o.string("endedReason"), instant("addedAt") ?: return null, instant("lastUsedAt") ?: return null,
                instant("changedAt"), o["claims"].objectValue ?: emptyJsonObject)
        }
    }
}

/** Reaches one account's tokens from inside a hook (and, for `onActivate`, for as long as it stays active). */
public class AccountAccess internal constructor(private val fetch: suspend (Boolean) -> TokenSet) {
    public suspend fun getTokenSet(forceRefresh: Boolean = false): TokenSet = fetch(forceRefresh)
}

public data class AccountManagerOptions(
    /**
     * The account list and each account's tokens. Default: memory. On Android, pass [KeystoreTokenStore] to keep them
     * across launches (encrypted at rest). A persistent store without DPoP logs a warning, since a refresh token at
     * rest is best bound to a key (RFC 9700 §2.2.2).
     */
    public val store: TokenStore = MemoryTokenStore(),
    /** The key the account list is stored under (and, with `active:` before it, the active account). */
    public val storeKey: String = "accounts",
    public val refreshSkew: Double = 60.0,
    /** Past it, the account that left longest ago is forgotten; when every place is held by a signed-in account, a further sign-in is refused (`too_many_accounts`). */
    public val maxAccounts: Int = 10,
    /** How long a signed-out account stays listed (days). */
    public val rememberSignedOutDays: Double = 30.0,
    /** What names an account to the OP in `login_hint`. Default: `preferred_username`, else `email`. */
    public val loginHint: (Account) -> String? = { it.preferredUsername ?: it.email },
    /**
     * Runs when an account is about to become the active account, after its tokens are refreshed if due and before
     * `Activated` is emitted: e.g. to poll its CAEP stream and act on the signals queued while it was dormant.
     * Throwing aborts the activation.
     */
    public val onActivate: (suspend (Account, AccountAccess) -> Unit)? = null,
    /** Runs when an account stops being the active account (e.g. to stop polling its stream). */
    public val onDeactivate: (suspend (Account) -> Unit)? = null,
    /**
     * Runs before an account's tokens are deleted by sign-out or [AccountManager.end] (e.g. to delete its CAEP stream
     * while its tokens still work). A throw from it is logged and does not stop the sign-out or the ending: the
     * account's tokens are still removed and its status recorded.
     */
    public val onLeave: (suspend (Account, AccountAccess) -> Unit)? = null,
    /**
     * The token cache's lifetimes and keys (docs/token-cache.md). The lifetimes apply to each account's tokens, not to
     * the account list: an account whose tokens expired stays listed as `tokens-missing`, and [AccountManager.resume]
     * signs it in again.
     */
    public val tokenCache: TokenCacheOptions = TokenCacheOptions(),
)

/** What a completed sign-in did. */
public data class SignInResult(
    public val account: Account,
    public val tokenSet: TokenSet,
    /** `sign-in`, `choose`, `add`, `resume` or `reauth`. */
    public val intent: String,
    /** The account is new to this app (rather than signed in again). */
    public val added: Boolean,
)

/**
 * Every account signed in through one client in this app, with ONE active account, for an OP that keeps several
 * signed-in accounts per browser (e.g. iya-sts `authn.multipleAccounts`).
 *
 * - **One cache.** Each account's tokens are kept until it is signed out or its session ends, so any signed-in
 *   account can be made active with no trip to the OP.
 * - **One active account.** Only its tokens are reachable ([getTokenSet]), and only its tokens are refreshed in the
 *   background. The others are dormant. [activate] refreshes a dormant account's tokens if they are due and runs
 *   `onActivate` before it becomes active.
 *
 * Signing in: [signIn] lets the OP decide (its account picker when several are signed in there); [chooseAccount]
 * always shows the picker (`prompt=select_account`); [addAccount] is a fresh sign-in (`prompt=login`). [resume] and
 * [reauthenticate] name the account and refuse anybody else. [signOut] revokes that account's tokens and names its ID
 * token at logout, so the OP ends that account's session only.
 *
 * Use one `AccountManager` per store.
 */
public class AccountManager(public val client: OIDCClient, internal val options: AccountManagerOptions = AccountManagerOptions()) {
    public sealed class Event {
        public data class Added(val account: Account) : Event()
        public data class Updated(val account: Account) : Event()
        /** The active account changed (to null: none is active). */
        public data class Activated(val account: Account?, val previous: Account?) : Event()
        /** The active account's tokens were refreshed. */
        public data class Refreshed(val account: Account) : Event()
        public data class SignedOut(val account: Account) : Event()
        public data class Ended(val account: Account, val reason: String?) : Event()
        public data class Forgotten(val account: Account) : Event()
        public data class ActivationError(val account: Account?, val error: OIDCError) : Event()
        /** After any of the above. */
        public object Change : Event()
    }

    public val events: EventHub<Event> = EventHub()
    public val tokens: TokenManager = TokenManager(client, options.store, options.refreshSkew, tokenCache = options.tokenCache)

    /** The account list and the active account, sealed and slotted like the tokens; no lifetimes. */
    private val listCache = TokenCache(options.store, TokenCache.NS_ACCOUNTS, options.tokenCache, lifetimes = false) {
        client.options.now().toEpochMilli()
    }

    private val dispatcher = actorDispatcher()
    private val scope = CoroutineScope(SupervisorJob() + dispatcher)
    private val accounts = LinkedHashMap<String, Account>()
    private var activeKeyValue: String? = null
    private var activating: String? = null
    private var subscription: EventSubscription? = null
    private var restored = false
    private val persistLock = KeyedMutex()

    init {
        if (options.store.isPersistent && client.dpopKey == null) {
            OIDCLog.log(OIDCLog.Level.WARNING, "AccountManager: tokens are kept in persistent storage without DPoP. Anything that can read the store can use them anywhere; turn on DPoP or use MemoryTokenStore.")
        }
    }

    private val now: Instant get() = client.options.now()

    private suspend fun <T> serial(body: suspend () -> T): T = withContext(dispatcher) { body() }

    /**
     * Loads the account list and reactivates the account that was active (refreshing its tokens if due and running
     * `onActivate`). A failed reactivation leaves no active account and is emitted as ActivationError.
     */
    public suspend fun restore(): AccountManager = serial {
        if (subscription == null) {
            subscription = tokens.events.subscribe { event -> scope.launch { handleTokenEvent(event) } }
        }
        if (!restored) {
            restored = true
            removeLegacyEntries()
            val stored = readList()
            // A list that is there but does not open now (a Keystore failure, a provider without its kid) is kept:
            // nothing is written over it until it opens (persist()).
            if (stored == null && listCache.holds(options.storeKey)) listUnreadable = true
            stored?.get("accounts").arrayValue?.let { list ->
                accounts.clear()
                for (item in list) item.objectValue?.let(Account::fromJson)?.let { accounts[it.key] = it }
            }
            val forgetBefore = now.plusSeconds(-options.rememberSignedOutDays * 86_400)
            accounts.entries.removeAll { it.value.status == Account.Status.SIGNED_OUT && (it.value.changedAt ?: Instant.EPOCH).isBefore(forgetBefore) }
            persist()
        }
        val remembered = listCache.read(activeStoreKey)?.let { entry -> entry.data.decodeToString().also { entry.data.fill(0) } }
        if (remembered != null && accounts.containsKey(remembered)) {
            try { activateInternal(remembered) } catch (e: Exception) {
                events.emit(Event.ActivationError(accounts[remembered], OIDCError.wrap(e)))
            }
        }
        this
    }

    /** Every account in this app, in the order added. */
    public suspend fun list(): List<Account> = serial { listNow() }
    private fun listNow() = accounts.values.sortedBy { it.addedAt }
    public suspend fun get(key: String): Account? = serial { accounts[key] }
    /** The active account (whatever its status). */
    public suspend fun active(): Account? = serial { activeKeyValue?.let { accounts[it] } }
    public suspend fun activeKey(): String? = serial { activeKeyValue }

    /** The identity [subjectMatches] compares a security event's subject with. */
    public suspend fun identity(key: String): SubjectIdentity? = serial { accounts[key]?.identity }

    /** The accounts a security event's subject (`sub_id`) is about. */
    public suspend fun accountsForSubject(subId: JsonObject): List<Account> = serial { listNow().filter { subjectMatches(subId, it.identity) } }

    // MARK: The active account's tokens: the only ones reachable

    /** The active account's tokens, refreshed first when (nearly) expired. A dormant account's tokens cannot be reached. */
    public suspend fun getTokenSet(forceRefresh: Boolean = false): TokenSet = tokensFor(serial { activeKeyValue }, forceRefresh)

    /** Refreshes the active account's tokens now. */
    public suspend fun refresh(): TokenSet = getTokenSet(forceRefresh = true)

    private suspend fun tokensFor(key: String?, forceRefresh: Boolean): TokenSet {
        serial {
            if (key == null || (key != activeKeyValue && key != activating)) {
                throw OIDCError(OIDCError.Kind.GENERAL, "Only the active account's tokens can be used; activate the account first", code = "not_active")
            }
            if (accounts[key]?.status != Account.Status.SIGNED_IN) throw OIDCError(OIDCError.Kind.GENERAL, "The active account is not signed in", code = "no_tokens")
        }
        return tokens.getTokenSet(key!!, forceRefresh)
    }

    private fun access(key: String) = AccountAccess { force -> tokensFor(key, force) }

    // MARK: Signing in (building the requests)

    /** A sign-in that leaves the choice to the OP: with several accounts signed in there, it shows its account picker. */
    public suspend fun signIn(opts: AuthorizationRequestOptions = AuthorizationRequestOptions()): AuthorizationRequest =
        client.createAuthorizationRequest(opts.copy(context = context(opts.context, jsonObjectOf("intent" to "sign-in"))))

    /** A sign-in that always shows the OP's account picker (`prompt=select_account`). */
    public suspend fun chooseAccount(opts: AuthorizationRequestOptions = AuthorizationRequestOptions()): AuthorizationRequest =
        client.createAuthorizationRequest(opts.copy(prompt = "select_account", context = context(opts.context, jsonObjectOf("intent" to "choose"))))

    /** A fresh sign-in (`prompt=login`), never the OP's picker: whoever signs in is added as an account. */
    public suspend fun addAccount(opts: AuthorizationRequestOptions = AuthorizationRequestOptions()): AuthorizationRequest =
        client.createAuthorizationRequest(opts.copy(prompt = "login", context = context(opts.context, jsonObjectOf("intent" to "add"))))

    /**
     * Asks the OP for this account's tokens again without showing a screen (`prompt=none`, naming the account with
     * `login_hint` and, where cached, `id_token_hint`). Fails with an error for which [needsInteraction] is true when
     * the account's session at the OP has ended; reauthenticate then.
     */
    public suspend fun resume(key: String, opts: AuthorizationRequestOptions = AuthorizationRequestOptions()): AuthorizationRequest =
        accountRequest(key, "resume", opts.copy(prompt = opts.prompt ?: "none"))

    /** Signs this account's person in again at the OP (`prompt=login` by default), e.g. for step-up. A sign-in as anybody else is refused (`account_mismatch`). */
    public suspend fun reauthenticate(key: String, opts: AuthorizationRequestOptions = AuthorizationRequestOptions()): AuthorizationRequest =
        accountRequest(key, "reauth", opts.copy(prompt = opts.prompt ?: "login"))

    private suspend fun accountRequest(key: String, intent: String, opts: AuthorizationRequestOptions): AuthorizationRequest {
        val a = serial { mustGet(key) }
        val cached = runCatching { tokens.get(key) }.getOrNull()
        val o = opts.copy(
            loginHint = opts.loginHint ?: options.loginHint(a),
            idTokenHint = opts.idTokenHint ?: cached?.idToken,
            expectedSub = a.sub,
            context = context(opts.context, jsonObjectOf("intent" to intent, "key" to key)),
        )
        return client.createAuthorizationRequest(o)
    }

    /**
     * Completes any of the requests above from the redirect. The account signed in is added to the cache (or, when
     * already listed, signed in again) and becomes the active account.
     *
     * An error the OP returned is thrown with [OIDCError.context] (`{ intent, key? }`) and, for `resume`/`reauth`,
     * [OIDCError.account].
     */
    public suspend fun handleCallback(callbackURL: URI): SignInResult {
        val result = try {
            client.completeAuthorization(callbackURL)
        } catch (e: OIDCError) {
            e.context["key"].stringValue?.let { key -> e.account = serial { accounts[key] } }
            throw e
        }
        return serial {
            val tokenSet = result.tokenSet
            val claims = tokenSet.claims ?: emptyJsonObject
            val key = accountKey(claims.string("iss") ?: "", claims.string("sub") ?: "")
            val existing = accounts[key]
            val added = existing == null
            if (added) makeRoom(tokenSet)
            val account = (existing ?: Account(key, Account.Status.SIGNED_IN, addedAt = now, lastUsedAt = now)).copy(
                claims = JsonObject(claims.filterKeys { it in profileClaims }), status = Account.Status.SIGNED_IN, lastUsedAt = now,
                endedReason = null, changedAt = null)
            accounts[key] = account
            // A sign-in after a security event: the person signed in again, so the event's outcome no longer applies.
            pendingOutcomes.remove(key)
            tokens.set(key, tokenSet, schedule = false)
            persist()
            events.emit(if (added) Event.Added(account) else Event.Updated(account))
            activateInternal(key)
            SignInResult(accounts[key] ?: account, tokenSet, result.context["intent"].stringValue ?: "sign-in", added)
        }
    }

    // MARK: Activating

    /**
     * Makes a listed account the active account; the previous one becomes dormant. Nothing is sent to the OP unless
     * the account's tokens are due for a refresh. When the refresh or `onActivate` fails, the previously active
     * account is reactivated and the error thrown.
     */
    public suspend fun activate(key: String): Account? = serial {
        mustGet(key)
        val previous = activeKeyValue
        try {
            activateInternal(key)
        } catch (e: Exception) {
            if (previous != null && previous != key && activeKeyValue != previous) runCatching { activateInternal(previous) }
            throw e
        }
        activeKeyValue?.let { accounts[it] }
    }

    private suspend fun activateInternal(key: String) {
        val previous = activeKeyValue
        if (previous != null && previous != key) deactivate()
        mustGet(key)
        if (accounts[key]?.status == Account.Status.SIGNED_IN) {
            var ts = tokens.get(key)
            // Decided from this first read only: tokens that are there but do not open now (the Keystore failed, a
            // key the provider lacks) are kept with the account's status, and the activation fails (store_error).
            // restore() and a sign-out's hand-over emit it as ActivationError; activate() throws it after
            // reactivating the previous account. Tokens that opened and are expired with no refresh token go on to
            // tokens-missing below, as before.
            if (ts == null && runCatching { tokens.cache.holds(key) }.getOrDefault(false)) {
                throw OIDCError(OIDCError.Kind.GENERAL, "The account's tokens cannot be read now; try again", code = "store_error")
            }
            if (ts != null && ts.isExpired(options.refreshSkew, now)) {
                ts = if (ts.refreshToken != null) tokens.refresh(key) else null
            }
            val account = accounts[key]
            val onActivate = options.onActivate
            if (ts == null) {
                runCatching { tokens.delete(key) }
                setStatus(key, Account.Status.TOKENS_MISSING)
                persist()
            } else if (onActivate != null && account != null) {
                activating = key
                try { onActivate(account, access(key)) } finally { activating = null }
                // A signal acted on during onActivate may have ended the account: its status says so.
            }
        }
        activeKeyValue = key
        listCache.write(activeStoreKey, key.encodeToByteArray())
        if (accounts[key]?.status == Account.Status.SIGNED_IN) {
            accounts[key] = accounts[key]!!.copy(lastUsedAt = now)
            persist()
            tokens.schedule(key)
        }
        if (previous != key) events.emit(Event.Activated(accounts[key], previous?.let { accounts[it] }))
        events.emit(Event.Change)
    }

    private suspend fun deactivate() {
        val key = activeKeyValue ?: return
        tokens.unschedule(key)
        activeKeyValue = null
        runCatching { listCache.remove(activeStoreKey) }
        val a = accounts[key]
        val hook = options.onDeactivate
        if (a != null && hook != null) hook(a)
    }

    // MARK: Signing out, ending, forgetting

    /**
     * Signs one account out of this app: `onLeave` runs, its tokens are revoked (with [revoke]) and removed from the
     * cache, and it stays listed as `signed-out`. When it was the active account, the most recently added signed-in
     * account becomes active. Returns an RP-Initiated Logout request naming that account's ID token, so the OP ends
     * that account's session only (or null: no end_session_endpoint, or `endSession = false`).
     */
    public suspend fun signOut(key: String? = null, revoke: Boolean = true, endSession: Boolean = true, postLogoutRedirectURI: URI? = null): EndSessionRequest? {
        val (account, idToken, k) = serial {
            val k = key ?: activeKeyValue ?: throw OIDCError(OIDCError.Kind.GENERAL, "No account to sign out", code = "no_account")
            val left = leave(k, Account.Status.SIGNED_OUT, revoke, null)
            afterLeaving(k)
            events.emit(Event.SignedOut(left.account))
            events.emit(Event.Change)
            left.persistFailure?.let { throw it }
            Triple(left.account, left.idToken, k)
        }
        if (!endSession) return null
        return client.createEndSessionRequest(idToken, postLogoutRedirectURI, if (idToken == null) options.loginHint(account) else null, jsonObjectOf("key" to k))
    }

    /** Signs every account out of this app. Returns one logout request that names nobody, so an OP holding several accounts asks the person which to end. */
    public suspend fun signOutAll(revoke: Boolean = true, endSession: Boolean = true, postLogoutRedirectURI: URI? = null): EndSessionRequest? {
        serial {
            val previous = activeKeyValue?.let { accounts[it] }
            var failure: Exception? = null
            for (a in listNow()) {
                if (a.status == Account.Status.SIGNED_IN || a.status == Account.Status.TOKENS_MISSING) {
                    val left = leave(a.key, Account.Status.SIGNED_OUT, revoke, null)
                    events.emit(Event.SignedOut(left.account))
                    if (failure == null) failure = left.persistFailure
                }
            }
            if (activeKeyValue != null) deactivate()
            if (previous != null) events.emit(Event.Activated(null, accounts[previous.key]))
            events.emit(Event.Change)
            failure?.let { throw it }
        }
        if (!endSession) return null
        return client.createEndSessionRequest(postLogoutRedirectURI = postLogoutRedirectURI, context = jsonObjectOf("all" to true))
    }

    /**
     * Ends an account's session in this app because the OP or a security event says it has ended: `onLeave` runs, its
     * tokens are removed from the cache (not revoked: the OP already knows), and it stays listed as `ended` with the
     * reason. Does nothing for an account that is not signed in.
     */
    public suspend fun end(key: String, reason: String? = null): Account? = serial {
        val a = accounts[key]
        if (a == null || (a.status != Account.Status.SIGNED_IN && a.status != Account.Status.TOKENS_MISSING)) return@serial a
        val left = leave(key, Account.Status.ENDED, false, reason)
        // During its onActivate the account is not active yet; activation sees the status when the hook returns.
        if (activating != key) afterLeaving(key)
        events.emit(Event.Ended(left.account, reason))
        events.emit(Event.Change)
        left.persistFailure?.let { throw it }
        accounts[key]
    }

    /** Removes an account that is not signed in from the list. A signed-in account must be signed out first. */
    public suspend fun forget(key: String): Unit = serial {
        val a = mustGet(key)
        if (a.status == Account.Status.SIGNED_IN) throw OIDCError(OIDCError.Kind.GENERAL, "Sign the account out before forgetting it", code = "account_signed_in")
        accounts.remove(key)
        persist()
        runCatching { tokens.delete(key) }
        if (activeKeyValue == key) {
            activeKeyValue = null
            runCatching { listCache.remove(activeStoreKey) }
            events.emit(Event.Activated(null, a))
        }
        events.emit(Event.Forgotten(a))
        events.emit(Event.Change)
    }

    /** Cancels refresh timers (call on shutdown). */
    public suspend fun close() {
        tokens.close()
        serial {
            subscription?.cancel()
            subscription = null
        }
    }

    // MARK: Internals

    private val activeStoreKey: String get() = "active:${options.storeKey}"

    /** The request's context: the manager's `intent` (and `key`), added to an object the caller passed, or kept beside any other value as `app`. */
    private fun context(given: JsonElement?, ours: JsonObject): JsonElement = when {
        given == null -> ours
        given is JsonObject -> given + ours
        else -> ours + mapOf("app" to given)
    }

    private fun mustGet(key: String): Account = accounts[key] ?: throw OIDCError(OIDCError.Kind.GENERAL, "No account $key", code = "no_account")

    /** Runs onLeave, drops the tokens and records the new status. */
    /** What [leave] did: the account as it left, its ID token, and a failure to write the list (thrown after the events). */
    private class Left(val account: Account, val idToken: String?, val persistFailure: Exception?)

    private suspend fun leave(key: String, status: Account.Status, revoke: Boolean, reason: String?): Left {
        val a = mustGet(key)
        val cached = runCatching { tokens.get(key) }.getOrNull()
        val onLeave = options.onLeave
        if (cached != null && onLeave != null) {
            // The application's hook cannot keep an account signed in: a sign-out, or an account a security event
            // ended, completes whatever it throws.
            try {
                onLeave(a, AccountAccess { force -> tokens.getTokenSet(key, force) })
            } catch (e: kotlinx.coroutines.CancellationException) {
                throw e
            } catch (e: Exception) {
                OIDCLog.log(OIDCLog.Level.WARNING, "AccountManager: onLeave threw; the account leaves all the same: ${e.javaClass.simpleName}")
            }
        }
        runCatching { tokens.delete(key, revoke) }
        setStatus(key, status)
        if (reason != null) accounts[key]?.let { accounts[key] = it.copy(endedReason = reason) }
        // The status has changed in memory whatever the store does: the caller emits its event first and throws this
        // after, so an account is never ended without the Ended (or SignedOut) event that says so.
        val failure = try {
            persist()
            null
        } catch (e: kotlinx.coroutines.CancellationException) {
            throw e
        } catch (e: Exception) {
            e
        }
        return Left((accounts[key] ?: a).copy(status = status), cached?.idToken, failure)
    }

    /** When the account that left was the active one, the most recently added signed-in account takes over. */
    private suspend fun afterLeaving(key: String) {
        if (activeKeyValue != key) return
        deactivate()
        val next = accounts.values.filter { it.status == Account.Status.SIGNED_IN }.maxByOrNull { it.addedAt }
        if (next != null) {
            try { activateInternal(next.key) } catch (e: Exception) { events.emit(Event.ActivationError(accounts[next.key], OIDCError.wrap(e))) }
        } else {
            events.emit(Event.Activated(null, accounts[key]))
        }
    }

    private fun setStatus(key: String, status: Account.Status) {
        val a = accounts[key] ?: return
        accounts[key] = a.copy(status = status, changedAt = now, endedReason = if (status != Account.Status.ENDED) null else a.endedReason)
    }

    /** Before adding an account at the limit: forget the account that left longest ago, or refuse. */
    private suspend fun makeRoom(tokenSet: TokenSet) {
        if (accounts.size < options.maxAccounts) return
        val oldest = accounts.values.filter { it.status != Account.Status.SIGNED_IN }.minByOrNull { it.changedAt ?: it.lastUsedAt }
        if (oldest == null) {
            scope.launch { client.revokeQuietly(tokenSet.accessToken, tokenSet.refreshToken) }
            throw OIDCError(OIDCError.Kind.GENERAL, "${options.maxAccounts} accounts are signed in already; sign one out first", code = "too_many_accounts")
        }
        accounts.remove(oldest.key)
        runCatching { tokens.delete(oldest.key) }
        events.emit(Event.Forgotten(oldest))
    }

    private suspend fun handleTokenEvent(event: TokenManager.Event) {
        when (event) {
            is TokenManager.Event.Refreshed -> serial {
                val claims = event.tokenSet.claims ?: return@serial
                val a = accounts[event.key] ?: return@serial
                accounts[event.key] = a.copy(claims = a.claims + claims.filterKeys { it in profileClaims })
                runCatching { persist() }
                if (event.key == activeKeyValue) events.emit(Event.Refreshed(accounts[event.key]!!))
                events.emit(Event.Change)
            }
            is TokenManager.Event.Expired -> runCatching { end(event.key, "Its tokens could not be renewed.") }
            else -> {}
        }
    }

    /** The stored list could not be opened at restore: it is not written over until it opens. */
    @Volatile private var listUnreadable = false

    /**
     * Security events' outcomes for accounts (by key) while the list did not open: reason and status. Held in memory
     * only, never persisted: if the process ends before the list opens, the outcome is lost, but the account's tokens
     * were already removed, so the next activation lists it as `tokens-missing` and it signs in again.
     */
    private val pendingOutcomes = HashMap<String, Pair<String?, Account.Status>>()

    /**
     * Writes the account list. The snapshot is taken under the lock, so the last write is the latest list. While the
     * stored list does not open, nothing is written: the accounts it holds would be lost. Once it opens, the accounts
     * it lists that this manager does not know are added first.
     */
    private suspend fun persist() {
        persistLock.withLock("accounts") {
            if (listUnreadable) {
                if (listCache.holds(options.storeKey)) {
                    val stored = readList() ?: return@withLock
                    serial {
                        stored["accounts"].arrayValue?.forEach { item ->
                            item.objectValue?.let(Account::fromJson)?.let { if (!accounts.containsKey(it.key)) accounts[it.key] = it }
                        }
                        // What security events decided while the list could not be read.
                        for ((key, outcome) in pendingOutcomes) {
                            val a = accounts[key] ?: continue
                            if (a.status != Account.Status.SIGNED_IN && a.status != Account.Status.TOKENS_MISSING) continue
                            setStatus(key, outcome.second)
                            outcome.first?.let { reason -> accounts[key] = accounts[key]!!.copy(endedReason = reason) }
                        }
                        pendingOutcomes.clear()
                    }
                }
                listUnreadable = false
            }
            val snapshot = serial { listNow() }
            val bytes = jsonObjectOf("accounts" to JsonArray(snapshot.map { it.toJson() })).jsonBytes()
            try { listCache.write(options.storeKey, bytes) } finally { bytes.fill(0) }
        }
    }

    private suspend fun readList(): JsonObject? {
        val entry = listCache.read(options.storeKey) ?: return null
        return try { parseJson(entry.data) as? JsonObject } catch (e: Exception) { null } finally { entry.data.fill(0) }
    }

    /**
     * Entries written before the token cache (under the raw account keys, `accounts` and `active:accounts`) are
     * removed: those accounts sign in once more (docs/token-cache.md, "Upgrading").
     */
    private suspend fun removeLegacyEntries() {
        runCatching {
            val legacy = options.store.getJSON(options.storeKey) ?: return@runCatching
            legacy["accounts"].arrayValue?.forEach { item -> item.objectValue?.string("key")?.let { options.store.delete(it) } }
            options.store.delete(options.storeKey)
            options.store.delete(activeStoreKey)
        }
    }

    // MARK: Shared Signals

    /**
     * Removes the cached tokens of the accounts a security event is about, through the store, when [receiver]
     * delivers one of [revokingEvents], and adds the RISC ones to what the receiver's stream asks for. Call it for
     * each receiver before you start it; without it, nothing changes. Your own
     * handlers on the receiver still run.
     *
     * - CAEP `session-revoked` (by `sid` when the subject names a session, else every account of the subject) and
     *   the RISC `sessions-revoked`, `account-disabled`, `account-purged`, `credential-compromise` and
     *   `identifier-changed`: the account is ended ([end]); it stays listed as `ended`.
     * - CAEP `credential-change` and `token-claims-change`: the tokens are removed and the account is listed as
     *   `tokens-missing`, so the next use signs in again ([resume]) and gets tokens with the new claims.
     */
    public fun attach(receiver: SSFReceiver): SSFReceiver {
        // The RISC events it acts on are asked for only here, so a receiver nobody attached asks for what it always
        // did (a changed default would make every existing receiver re-point its stream). Call attach before start():
        // requestEvents refuses afterwards, before any handler is registered.
        receiver.requestEvents(revokingEvents.filter { it.startsWith(RISC_EVENT_BASE) })
        for (type in revokingEvents) receiver.onEvent(type) { event -> revokeFor(event) }
        receiver.addPollHook { retryPending() }
        return receiver
    }

    /**
     * A revocation that failed here (store_error) is bounded per `jti`. The SET is left unacknowledged, for
     * redelivery, for [failureWindowMs] (15 minutes) from its first failure; after that it is acknowledged and the
     * revocation waits in [retries], which each poll works through ([retryPending]). It is put there at the FIRST
     * failure already, because the receiver gives up on a SET after `maxDeliveryAttempts` (five by default, well
     * inside the window) and acknowledges it without asking again. Every delivery after the first failure, and every
     * retry, is bounded by min(iat, first failure): it removes only the accounts whose tokens were written at or
     * before that bound plus [SIGN_IN_SLACK_MS], so a sign-in after the event is never undone by it; tokens whose
     * time cannot be read count as covered. All of it is in memory only, like [pendingOutcomes]: a restart forgets
     * it, and the transmitter's redelivery, or the tokens' own lifetimes, are what remain.
     */
    private class Retry(val event: SecurityEvent, val boundMs: Long, val seq: Long)

    /** First failure (ms) per jti, oldest first, at most [failureCap]. */
    private val firstFailure = LinkedHashMap<String, Long>()
    /** Jtis evicted from [firstFailure]: past the bound for good, never a fresh window. At most [failureCap]. */
    private val pastBound = LinkedHashSet<String>()
    /**
     * Revocations waiting to be retried, by jti, at most [retryCap]. Kept in the order to try them: one that fails
     * goes to the back, which is the rotating cursor ([retryPending]). Its age is [Retry.seq].
     */
    private val retries = LinkedHashMap<String, Retry>()
    private var retrySeq = 0L

    internal var failureWindowMs: Long = 15 * 60_000L
    internal var failureCap: Int = 10_000
    internal var retryCap: Int = 10_000
    internal var retryBudgetEntries: Int = 100
    internal var retryBudgetMs: Long = 2_000
    internal suspend fun pendingRetries(): List<String> = serial { retries.keys.toList() }

    /** What [attach] acts on for one event. Returns the keys of the accounts whose tokens were removed. */
    internal suspend fun revokeFor(event: SecurityEvent): List<String> {
        val subject = event.subject ?: return emptyList()
        val jti = event.jti
        val earlier = serial { firstFailure[jti] ?: if (jti in pastBound) 0L else null }
        val bound = earlier?.let { boundFor(event, it) }
        try {
            val removed = applyRevocation(event, subject, bound)
            serial {
                firstFailure.remove(jti)
                retries.remove(jti)
            }
            return removed
        } catch (e: OIDCError) {
            if (e.code != "store_error") throw e
            val nowMs = now.toEpochMilli()
            val (first, past) = serial { noteFailure(jti, nowMs, (event.iat * 1000).toLong()) }
            serial { addRetry(jti, Retry(event, boundFor(event, first), retrySeq++)) }
            if (!past) throw e
            OIDCLog.log(OIDCLog.Level.WARNING, "AccountManager: a security event could not be applied within its window; it is acknowledged and retried on each poll (jti $jti)")
            return emptyList()
        }
    }

    /** min(iat, first failure); a first failure not known (an evicted jti) or no iat leaves the other. */
    private fun boundFor(event: SecurityEvent, firstMs: Long): Long {
        val iatMs = (event.iat * 1000).toLong()
        return when {
            iatMs <= 0 -> if (firstMs > 0) firstMs else now.toEpochMilli()
            firstMs <= 0 -> iatMs
            else -> minOf(iatMs, firstMs)
        }
    }

    /**
     * Records a failure; returns its first failure (0 when evicted earlier) and whether it is past the window. A SET
     * issued more than the window ago is past it whatever was recorded, so a jti forgotten by both [firstFailure]
     * and [pastBound] still gets no fresh window; one without an `iat` relies on the record alone.
     */
    private fun noteFailure(jti: String, nowMs: Long, iatMs: Long): Pair<Long, Boolean> {
        val oldIat = iatMs > 0 && nowMs - iatMs > failureWindowMs
        if (jti in pastBound) return 0L to true
        val first = firstFailure[jti]
        if (first != null) return first to (oldIat || nowMs - first >= failureWindowMs)
        firstFailure[jti] = nowMs
        while (firstFailure.size > failureCap) {
            val oldest = firstFailure.keys.first()
            firstFailure.remove(oldest)
            pastBound.add(oldest)
            while (pastBound.size > failureCap) pastBound.remove(pastBound.first())
        }
        return nowMs to (oldIat || failureWindowMs <= 0)
    }

    private fun addRetry(jti: String, retry: Retry) {
        val had = retries[jti]
        // The bound is fixed by the first failure: a later one never widens it.
        retries[jti] = if (had != null && had.boundMs <= retry.boundMs) had else retry
        while (retries.size > retryCap) {
            val oldest = retries.entries.minByOrNull { it.value.seq }!!.key
            retries.remove(oldest)
            OIDCLog.log(OIDCLog.Level.WARNING, "AccountManager: the retry list is full; the oldest revocation was dropped (jti $oldest)")
        }
    }

    /**
     * One poll's share of [retries]: at most [retryBudgetEntries] entries or [retryBudgetMs], starting where the last
     * poll stopped, so an entry that keeps failing cannot starve the rest. Logs once when the budget runs out.
     */
    internal suspend fun retryPending() {
        val batch = serial { retries.entries.map { it.key to it.value } }
        val began = System.nanoTime()
        var done = 0
        while (done < batch.size) {
            if (done >= retryBudgetEntries || (System.nanoTime() - began) / 1_000_000 >= retryBudgetMs) {
                OIDCLog.log(OIDCLog.Level.WARNING, "AccountManager: the retry budget for this poll is used; ${batch.size - done} revocations wait for the next")
                break
            }
            val (jti, retry) = batch[done]
            done += 1
            // Older than the tokens' absolute lifetime plus the slack: every token its bound covers has expired
            // since. With the lifetime off, RETRY_MAX_AGE_MS (30 days) is how long a retry is retained, not a time
            // by which its tokens have expired.
            val lifetime = tokens.cache.absoluteLifetimeMs.let { if (it > 0) it else RETRY_MAX_AGE_MS }
            if (now.toEpochMilli() - retry.boundMs > lifetime + SIGN_IN_SLACK_MS) {
                serial {
                    retries.remove(jti)
                    firstFailure.remove(jti)
                }
                continue
            }
            val subject = retry.event.subject ?: continue
            try {
                applyRevocation(retry.event, subject, retry.boundMs)
                serial {
                    retries.remove(jti)
                    firstFailure.remove(jti)
                }
            } catch (e: kotlinx.coroutines.CancellationException) {
                throw e
            } catch (e: Exception) {
                OIDCLog.log(OIDCLog.Level.WARNING, "AccountManager: retrying a revocation failed; it stays on the list (jti $jti): ${e.javaClass.simpleName}")
                // To the back: the next poll starts with the entries not tried yet.
                serial { retries.remove(jti)?.let { retries[jti] = it } }
            }
        }
    }

    /** Whether a bounded revocation covers [key]: its tokens were written at or before the bound (plus slack). */
    private suspend fun coveredBy(key: String, boundMs: Long?): Boolean {
        if (boundMs == null) return true
        val created = runCatching { tokens.cache.read(key)?.let { e -> e.createdAt.also { e.data.fill(0) } } }.getOrNull()
        return created == null || created <= 0 || created <= boundMs + SIGN_IN_SLACK_MS
    }

    private suspend fun applyRevocation(event: SecurityEvent, subject: JsonObject, bound: Long?): List<String> {
        if (listUnreadable) return revokeWhileUnreadable(event, subject, bound)
        // An account already ended whose tokens are still there (a removal that failed on an earlier delivery) is
        // affected too: this delivery removes them.
        val affected = accountsForSubject(subject).filter {
            (it.status == Account.Status.SIGNED_IN || it.status == Account.Status.TOKENS_MISSING || tokensHeld(it.key)) &&
                coveredBy(it.key, bound)
        }
        val reason = event.reasonUser?.get("en") ?: "Security event: ${event.name}"
        // Every account is reported as it is ended (Ended, onLeave, its status persisted), before its tokens are
        // removed, and stays in the list as ended. So a removal that fails cannot hide an account a redelivery
        // would no longer find: the ones already reported are not reported again, and the one whose tokens are
        // still there is affected again (above). The pass goes on past an account that fails (a store that
        // refuses, an entry that does not open, which is removed by its slot all the same) and throws once at the
        // end. A throw from onLeave is not a failure here: leave() logs it and the account ends all the same.
        var failure: Exception? = null
        for (a in affected) {
            try {
                if (event.type == CAEP.CREDENTIAL_CHANGE || event.type == CAEP.TOKEN_CLAIMS_CHANGE) dropTokens(a.key) else end(a.key, reason)
            } catch (e: kotlinx.coroutines.CancellationException) {
                throw e
            } catch (e: Exception) {
                OIDCLog.log(OIDCLog.Level.WARNING, "AccountManager: ending an account for a security event failed; the event is left for redelivery: ${e.javaClass.simpleName}")
                if (failure == null) failure = e
            }
            runCatching { tokens.delete(a.key) }
        }
        // The tokens must be gone: a removal that failed leaves the SET unacknowledged, for redelivery.
        if (failure != null || affected.any { tokensHeld(it.key) }) {
            throw OIDCError(OIDCError.Kind.GENERAL, "An account's tokens could not be removed; the event is left for redelivery", code = "store_error", cause = failure)
        }
        return affected.map { it.key }
    }

    /** Whether the store still holds something for [key]'s tokens; a store that cannot say counts as holding them. */
    private suspend fun tokensHeld(key: String): Boolean = runCatching { tokens.cache.holds(key) }.getOrDefault(true)

    /**
     * The account list did not open, so the accounts an event names are not known here. An `iss_sub` subject (alone,
     * or as a complex subject's `user`) still names its account key: its tokens are removed now, and its status is
     * applied when the list opens ([persist]). Any other subject cannot be matched without the list: the handler
     * throws, so the SET is not acknowledged and the transmitter sends it again.
     */
    private suspend fun revokeWhileUnreadable(event: SecurityEvent, subject: JsonObject, bound: Long?): List<String> {
        val issSub = if (subject.string("format") == "complex") subject["user"].objectValue else subject
        val iss = issSub?.string("iss")
        val sub = issSub?.string("sub")
        if (issSub?.string("format") != "iss_sub" || iss.isNullOrEmpty() || sub.isNullOrEmpty()) {
            throw OIDCError(OIDCError.Kind.GENERAL, "The account list cannot be read yet; the event is left for redelivery", code = "store_error")
        }
        val key = accountKey(iss, sub)
        if (!coveredBy(key, bound)) return emptyList()
        val tokensOnly = event.type == CAEP.CREDENTIAL_CHANGE || event.type == CAEP.TOKEN_CLAIMS_CHANGE
        val reason = event.reasonUser?.get("en") ?: "Security event: ${event.name}"
        val known = serial { accounts[key] != null }
        if (known) {
            // An account this manager holds (signed in while the list could not be read) is ended, or loses its
            // tokens, the usual way: hooks, events and the status all follow.
            if (tokensOnly) dropTokens(key) else end(key, reason)
        }
        // The tokens must be gone: a removal that failed leaves the SET unacknowledged, for redelivery.
        runCatching { tokens.delete(key) }
        if (tokensHeld(key)) throw OIDCError(OIDCError.Kind.GENERAL, "The account's tokens could not be removed; the event is left for redelivery", code = "store_error")
        if (!known) {
            serial {
                // A stronger outcome is never replaced by a weaker one: ended stays ended.
                if (!tokensOnly || pendingOutcomes[key] == null) {
                    pendingOutcomes[key] = if (tokensOnly) null to Account.Status.TOKENS_MISSING else reason to Account.Status.ENDED
                }
            }
        }
        return listOf(key)
    }

    /** The account's tokens are removed (not revoked); it is listed as `tokens-missing`. */
    private suspend fun dropTokens(key: String) = serial {
        runCatching { tokens.delete(key) }
        if (accounts[key]?.status == Account.Status.SIGNED_IN) {
            setStatus(key, Account.Status.TOKENS_MISSING)
            // As in leave(): the event first, then a failure to write the list.
            val failure = try {
                persist()
                null
            } catch (e: kotlinx.coroutines.CancellationException) {
                throw e
            } catch (e: Exception) {
                e
            }
            events.emit(Event.Updated(accounts[key]!!))
            events.emit(Event.Change)
            failure?.let { throw it }
        }
    }

    public companion object {
        /** The events [attach] removes tokens on. */
        private const val RISC_EVENT_BASE = "https://schemas.openid.net/secevent/risc/event-type/"

        /** A bounded revocation also covers tokens written this long after its bound (clock skew). */
        private const val SIGN_IN_SLACK_MS = 60_000L

        /** How long a retry is kept when the tokens have no absolute lifetime: the default lifetime, 30 days. */
        private const val RETRY_MAX_AGE_MS = 30L * 86_400_000L

        public val revokingEvents: List<String> = listOf(CAEP.SESSION_REVOKED, CAEP.CREDENTIAL_CHANGE, CAEP.TOKEN_CLAIMS_CHANGE,
            RISC.SESSIONS_REVOKED, RISC.ACCOUNT_DISABLED, RISC.ACCOUNT_PURGED, RISC.CREDENTIAL_COMPROMISE, RISC.IDENTIFIER_CHANGED)
    }
}

/** The account key for an `iss` and `sub`: stable, opaque, and safe in a storage key or a URL. */
public fun accountKey(iss: String, sub: String): String = "acct-" + Base64URL.encode(sha256("$iss\n$sub")).take(22)
