---
title: The token cache
---

# The token cache

`TokenManager` and `AccountManager` keep each account's tokens, the account list and the active account in a `TokenStore`, and `OIDCClient` keeps each sign-in in progress in a `TransactionStore`. This page describes how those entries are protected. Everything that is on by default needs nothing outside the app: no account, no service, no extra configuration key.

## What is on by default

| Feature | Default | What it does |
|---|---|---|
| Sealed entries | On for `MemoryTokenStore`, `KeystoreTokenStore` and `MemoryTransactionStore` | Each entry is an AES-256-GCM envelope `{"v":1,"kid","nonce","ct"}` (`AES/GCM/NoPadding`, 128-bit tag, a fresh 12-byte nonce per write). The additional authenticated data is `"iya-token-cache/v1"`, the store's namespace, the slot and the `kid`, each as a 4-byte big-endian length and UTF-8 bytes, so an envelope copied to another slot or store does not open. |
| The key | An AES-256 key and an HMAC-SHA-256 key in the **Android Keystore** | `AndroidKeystoreCacheKeyProvider`: generated the first time, in StrongBox when the device has `FEATURE_STRONGBOX_KEYSTORE` (otherwise the TEE), never exported. The Keystore picks each nonce itself, because it refuses an IV from the caller. The envelope records that nonce. `MemoryTokenStore` uses the alias `net.rcbj.oidccaep.token-cache`, and `KeystoreTokenStore` uses `<keyAlias>.cache`. |
| Keystore fallback | Silent | If the Keystore can't be used (no Keystore, as in JVM and Robolectric tests; a key that can't be generated; a key that stops working), the cache switches without an error to `CacheKeyProvider.random()`: a random key that exists only in this process's memory. The fallback has its own index key, so it reads and writes other slots: an account whose tokens the Keystore key sealed finds no tokens under the new slot and becomes `tokens-missing`, and signs in again. The entries the Keystore key sealed stay under their old slots, unread. The Keystore keys are made or loaded on first use, and every cache operation runs on `Dispatchers.IO`, so neither that first call nor any later Keystore call runs on the main thread. |
| Hashed slots | On | The store is never keyed by an account key or a `state`. The slot is base64url(HMAC-SHA-256(index key, namespace ‖ id)), framed like the AAD, or plain SHA-256 when there is no key provider. The namespaces are `oidc-tokens`, `oidc-accounts` and `oidc-transactions`. |
| Lifetimes | Idle 24 hours, absolute 30 days | Each token entry carries `createdAt` and `lastUsedAt` (ms) inside the sealed plaintext. Both are checked on every read. An expired entry is deleted and reported as absent (`get` returns null, and the account becomes `tokens-missing`). `lastUsedAt` is written back at most once a minute, by compare-and-set. No timer is involved. The account list has no lifetime. Transactions keep their own `transactionTTL`. |
| Compare-and-set | On in the built-in stores | `TokenStore.compareAndSet(key, expected, next)`. A refresh writes its tokens back only over the entry it read, so an account that was signed out or revoked while the refresh ran is never written back. The tokens issued meanwhile are revoked. |
| Single-flight refresh | On | Concurrent refreshes of one key in one `TokenManager` share one request, as before. If the provider answers `invalid_grant` to the refresh token that was just sent, the store is read once more (after 250 ms). If another `TokenManager` or process has already rotated the token, its tokens are used. Otherwise the entry is removed by compare-and-set against the entry whose token was refused, so a sign-in written meanwhile stays. |
| Redaction | On | `toString()` of `TokenSet`, `AuthorizationTransaction`, `CacheKeyProvider.CacheKey` and every key provider prints `<redacted>` in place of tokens, the nonce, the PKCE verifier and keys. |
| Wiping | Where Kotlin allows | Plaintext and key byte arrays are filled with zeros after use (`ByteArray.fill(0)`). A `TokenSet` holds its tokens as `String`s, which the JVM cannot wipe. |
| DPoP | Unchanged | `DPoP` in `oidc_configuration.json` is still `true` by default, and `OIDCClientOptions.dpop` is still `null`. With DPoP on, a public client's refresh tokens are DPoP-bound (RFC 9449 §5). |

## What is opt-in

| Option | Default | What it does |
|---|---|---|
| `TokenCacheOptions.keyProvider` (in `AccountManagerOptions.tokenCache`, or `TokenManager(…, tokenCache = …)`) | null: the store's own `TokenStore.cacheKeyProvider` | Keys for your own store. `CacheKeyProvider.of(keys, currentKid, indexKey)` uses keys from your configuration (every key is 32 bytes). For a KMS, implement `CacheKeyProvider` yourself. To rotate, add a key and make it current: new entries are written with `current()`, and existing ones are read with the key their `kid` names, so keep the old key until its entries have expired. Keep `indexKey` unchanged, or every slot moves. |
| `TokenStore.cacheKeyProvider` / `TransactionStore.cacheKeyProvider` | null for your own stores | The same thing, declared on the store. When neither is set, your store's entries are kept unsealed, as before (under slots, with the lifetimes' timestamps), and **one warning** is logged per store instance naming the setting. |
| `AccountManager.attach(receiver)` | Not attached | When it is attached, the account a security event names loses its cached tokens, through the store, so every manager over that store sees the removal. CAEP `session-revoked` matches by `sid` when the subject names a session, and otherwise every account of the subject. RISC `sessions-revoked`, `account-disabled`, `account-purged`, `credential-compromise` and `identifier-changed` end the account (`ended`). CAEP `credential-change` and `token-claims-change` remove the tokens and leave the account as `tokens-missing`, so `resume` gets new ones. Your own handlers still run. When it is not attached, nothing changes. The default `SSFReceiverConfiguration.eventsRequested` is unchanged (`CAEP.all`). `attach` adds the RISC events it acts on to what that receiver's stream asks for (`SSFReceiver.eventsRequested`, `requestEvents`), so call it before `start()`. |
| `tokenCache.idleTimeoutSec`, `tokenCache.absoluteLifetimeSec` in `oidc_configuration.json` | 86400, 2592000 | Read into `OIDCAppConfiguration.tokenCache`, which you pass as `AccountManagerOptions(tokenCache = configuration.tokenCache)`. `0` turns that one lifetime off. |
| Process hardening | Not done | The library never changes the process. Android already keeps other apps out of your process. On a rooted or debuggable build, leave `android:debuggable` off in release builds and keep `android:allowBackup="false"` (or exclude the token file) for the token store. |

## Compare-and-set in your own store

The interface's default `compareAndSet` reads, compares and writes under one lock in this process. That makes it atomic against other `compareAndSet` calls in this process, but not against a plain `set` or another process. A store that several processes share should override it with the store's own conditional write. `MemoryTokenStore` implements it atomically under its lock. `KeystoreTokenStore` takes one lock per file in this process for `set`, `delete` and `compareAndSet` alike, so a sign-in written while a refresh runs is never overwritten.

## An entry that does not open

The cache tells two cases apart:

- **It may open later.** The provider holds no key for the envelope's `kid` (a rotation that dropped the key, or the in-memory fallback reading an entry the Keystore key sealed), or the provider or the Keystore failed. The read reports no tokens and the entry is **kept**.
- **It never opens.** It is not an envelope, or its tag fails under a key the provider holds (a changed byte, another slot or store). The entry is **deleted**.

## A revocation that cannot be applied

When a security event's tokens cannot be removed here (the store refuses, the account list does not open), `attach`'s handler throws and the SET is left unacknowledged, so the transmitter sends it again. This lasts at most 15 minutes from the event's first failure, tracked by `jti` for up to 10,000 SETs. A SET that drops out of that record, or that was issued (`iat`) more than 15 minutes ago, counts as past its 15 minutes and is not given a new window.

After that, the SET is acknowledged and the revocation goes on a retry list of up to 10,000 entries. When the list is full, the oldest entry is dropped and logged. The revocation is put on the list at the first failure already, because the receiver stops asking for a SET after `maxDeliveryAttempts`.

Each poll first retries at most 100 entries or 2 seconds' worth. It starts with the entries the last poll did not try, and logs once when that budget runs out.

A redelivery or a retry removes only tokens written at or before min(`iat`, first failure) plus 60 seconds. So a sign-in after the event stays signed in. Tokens whose time cannot be read count as covered. An entry older than the absolute lifetime plus 60 seconds is dropped, because every token it covers has expired by then. When the absolute lifetime is off (0), tokens have no such expiry. An entry is then kept for 30 days plus 60 seconds: a retention bound on the retry list, not a statement about the tokens. The retry list is held in memory only.

## Upgrading

The slot of every entry changes, so **every account signs in once more** after the upgrade. Entries written by earlier versions are not read again. They are deleted, not orphaned: `AccountManager.restore()` deletes the raw `accounts` and `active:accounts` keys and each listed account's raw key, and `TokenManager` deletes a raw entry the first time a key misses. After a reinstall, or a backup restored onto another device, the Keystore keys are gone, because they are never backed up. The cache then uses new keys and new slots, so those accounts sign in again; the old entries stay under the old slots, unread. The public API is unchanged: every new parameter has a default and comes last.
