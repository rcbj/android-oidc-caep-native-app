// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

package net.rcbj.oidccaep

import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.serialization.json.JsonObject
import java.net.URI
import java.time.Instant
import java.util.UUID

/**
 * DPoP proof algorithms this library can create, in preference order: every algorithm iya-sts accepts for a DPoP proof
 * ([signingAlgorithms]). `EdDSA` is Ed25519: iya-sts refuses an Ed448 DPoP key (rcbj/iya-sts#2708), so [DPoPKey]
 * refuses one too.
 */
public val dpopAlgorithms: List<String> = signingAlgorithms

/** The iya-sts issue that keeps Ed448 out of DPoP. */
internal const val DPOP_ED448_ISSUE: String = "rcbj/iya-sts#2708"

/**
 * Where a DPoP key pair is kept between launches.
 *
 * - [MemoryKeyStore]: a software key in memory (a new key every launch), any of [dpopAlgorithms].
 * - [AndroidKeystoreKeyStore]: a P-256, P-384 or P-521 key generated in the Android Keystore (StrongBox or the TEE).
 *   Its private key can never be read out, by this app or anything else, so a stolen access or refresh token is
 *   useless elsewhere: the counterpart of the Secure Enclave on Apple platforms.
 * - [SoftwareKeyStore]: a software key kept in a [TokenStore], any of [dpopAlgorithms]. With a [KeystoreTokenStore]
 *   ([postQuantumDPoPKeyStore]) the private key is encrypted at rest under an Android Keystore AES key. This is how a
 *   post-quantum DPoP key survives a relaunch: the Android Keystore cannot hold ML-DSA, SLH-DSA or composite keys.
 */
public interface DPoPKeyStore {
    /** The key kept for [alg], if any. */
    public suspend fun load(alg: String): JWSSigner?
    /** Creates a key for [alg], keeps it (replacing any other), and returns it. */
    public suspend fun create(alg: String): JWSSigner
    /** Forgets the key. */
    public suspend fun delete()
    /** The algorithms this store can create keys for, in preference order. */
    public val supportedAlgorithms: List<String>
    /** Whether the private key can be read out of the store (a software key) or not (hardware-backed). */
    public val isExtractable: Boolean
}

/** A software key in memory: a new one after every launch. Any of [dpopAlgorithms]. */
public class MemoryKeyStore : DPoPKeyStore {
    private val mutex = Mutex()
    private var signer: JWSSigner? = null
    override suspend fun load(alg: String): JWSSigner? = mutex.withLock { signer?.takeIf { it.alg == alg } }
    override suspend fun create(alg: String): JWSSigner = mutex.withLock {
        if (alg !in dpopAlgorithms) throw OIDCError.usage("Unsupported DPoP algorithm $alg")
        SoftwareSigner.generate(alg).also { signer = it }
    }
    override suspend fun delete(): Unit = mutex.withLock { signer = null }
    override val supportedAlgorithms: List<String> get() = dpopAlgorithms
    override val isExtractable: Boolean get() = true
}

/**
 * A software DPoP key kept, as a private JWK, in a [TokenStore] under [name], so it survives a relaunch. Any of
 * [dpopAlgorithms], post-quantum included.
 *
 * The key is only as safe as [store]: with a [KeystoreTokenStore] it is encrypted at rest (AES-256-GCM) under a key
 * the Android Keystore holds and never releases, so a copy of the app's files is useless elsewhere. Unlike an
 * [AndroidKeystoreKeyStore] key, though, the private key is decrypted into the app's memory to sign, so code running
 * as the app can read it out. That is the price of a post-quantum DPoP key on Android today: the Keystore cannot hold
 * ML-DSA, SLH-DSA or composite keys. [postQuantumDPoPKeyStore] makes the usual arrangement.
 */
public class SoftwareKeyStore(
    private val store: TokenStore,
    /** The item name the key is kept under. */
    public val name: String = "oidc-caep-dpop-key",
) : DPoPKeyStore {
    private val mutex = Mutex()

    override suspend fun load(alg: String): JWSSigner? = mutex.withLock {
        val jwk = store.getJSON(name) ?: return@withLock null
        val signer = try { SoftwareSigner.fromJWK(jwk) } catch (e: OIDCError) {
            OIDCLog.log(OIDCLog.Level.WARNING, "SoftwareKeyStore: the key kept as $name is unusable (${e.message}); it is ignored")
            return@withLock null
        }
        signer.takeIf { it.alg == alg }
    }

    override suspend fun create(alg: String): JWSSigner = mutex.withLock {
        if (alg !in dpopAlgorithms) throw OIDCError.usage("Unsupported DPoP algorithm $alg")
        val signer = SoftwareSigner.generate(alg)
        store.set(name, signer.privateJWK.with("alg", alg).jsonBytes())
        signer
    }

    override suspend fun delete(): Unit = mutex.withLock { store.delete(name) }
    override val supportedAlgorithms: List<String> get() = dpopAlgorithms
    override val isExtractable: Boolean get() = true
}

/**
 * A DPoP key pair (RFC 9449) and the proofs made with it.
 *
 * Keep the same key for the lifetime of the tokens it binds: a refresh token bound to a key is useless with any other.
 */
public class DPoPKey(public val signer: JWSSigner) {
    init {
        // iya-sts ties EdDSA to Ed25519 for the DPoP key and refuses an Ed448 one; sign DPoP with Ed25519.
        if (signer.publicJWK.string("crv") == "Ed448") {
            throw OIDCError(OIDCError.Kind.GENERAL, "An Ed448 key cannot sign DPoP proofs: iya-sts refuses them until $DPOP_ED448_ISSUE is fixed; use Ed25519",
                code = "dpop_not_supported")
        }
        if (signer.alg !in dpopAlgorithms) throw OIDCError(OIDCError.Kind.GENERAL, "Unsupported DPoP algorithm ${signer.alg}", code = "dpop_not_supported")
    }

    public val alg: String get() = signer.alg
    public val publicJWK: JsonObject get() = signer.publicJWK
    /** RFC 7638 SHA-256 thumbprint of the public key (the `jkt`). */
    public val thumbprint: String = jwkThumbprint(signer.publicJWK)

    /** A DPoP proof JWT (RFC 9449 §4.2) for one request. */
    public fun proof(method: String, url: URI, nonce: String? = null, accessToken: String? = null, now: Instant = Instant.now()): String {
        val claims = jsonObjectOf(
            "htm" to method.uppercase(),
            "htu" to htuOf(url),
            "jti" to UUID.randomUUID().toString().lowercase(),
            "iat" to nowSeconds(now),
            "nonce" to nonce,
            "ath" to accessToken?.let { Base64URL.encode(sha256(it)) },
        )
        return signJWS(jsonObjectOf("typ" to "dpop+jwt", "jwk" to publicJWK), claims, signer)
    }

    public companion object {
        /** Loads the key held in [store] for [alg], or creates one there. */
        public suspend fun loadOrCreate(store: DPoPKeyStore, alg: String = "ES256"): DPoPKey =
            DPoPKey(store.load(alg) ?: store.create(alg))
    }
}

/** The `htu` of a request: its URL without query and fragment (RFC 9449 §4.2). */
public fun htuOf(url: URI): String {
    val scheme = url.scheme?.lowercase() ?: return url.toString()
    val host = url.host?.lowercase() ?: return url.toString()
    val port = url.port.takeUnless { (scheme == "https" && it == 443) || (scheme == "http" && it == 80) } ?: -1
    val path = url.rawPath?.ifEmpty { "/" } ?: "/"
    val hostPart = if (host.contains(':') && !host.startsWith("[")) "[$host]" else host
    return "$scheme://$hostPart${if (port != -1) ":$port" else ""}$path"
}

/** Remembers the most recent `DPoP-Nonce` each server origin handed out (RFC 9449 §8, §9). */
internal class DPoPNonceCache {
    private val nonces = HashMap<String, String>()

    fun get(url: URI): String? = originOf(url)?.let { o -> synchronized(nonces) { nonces[o] } }

    /** Records the nonce a response carries, if any, and returns it. */
    fun update(url: URI, response: HttpResponse): String? {
        val nonce = response.header("dpop-nonce")?.takeIf { it.isNotEmpty() } ?: return null
        val o = originOf(url) ?: return null
        synchronized(nonces) { nonces[o] = nonce }
        return nonce
    }
}

/** Whether a resource server's 401 asks for a (new) DPoP nonce (RFC 9449 §9). */
internal fun wantsDPoPNonce(response: HttpResponse): Boolean {
    if (response.status != 401) return false
    val www = response.header("www-authenticate") ?: ""
    return Regex("\\bdpop\\b", RegexOption.IGNORE_CASE).containsMatchIn(www) && www.contains("error=\"use_dpop_nonce\"") &&
        response.header("dpop-nonce") != null
}
