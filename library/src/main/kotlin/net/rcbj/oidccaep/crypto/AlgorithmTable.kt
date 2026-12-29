// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

package net.rcbj.oidccaep.crypto

/**
 * Who runs an algorithm. [STANDARD] is Nimbus JOSE+JWT ([NimbusJoseProvider]); [IYA] is this library's own code on
 * Bouncy Castle's lightweight API ([IyaJoseProvider]), kept for what no released Nimbus does yet.
 */
internal enum class Provider { STANDARD, IYA }

/** What a row names: a JWS `alg`, a JWE `alg` (key management) or a JWE `enc` (content encryption). */
internal enum class Use { JWS, JWE_ALG, JWE_ENC }

/**
 * One algorithm and its provider. An [Provider.IYA] row says in [expectedIn] which library release is expected to
 * add it, and in [why] what keeps it here; moving it to [Provider.STANDARD] is the one-line change of its row, once the
 * interop vectors pass on that release.
 */
internal class AlgorithmRow(
    val name: String,
    val use: Use,
    val provider: Provider,
    val expectedIn: String? = null,
    val why: String? = null,
)

/**
 * THE ONE PLACE A PROVIDER IS CHOSEN. Every JWS `alg` this library verifies or signs, every JWE `alg` and `enc` it
 * decrypts, has exactly one row; `AlgorithmTableTest` holds that, and that every [Provider.STANDARD] row is one the
 * pinned Nimbus release supports, and lists the [Provider.IYA] rows as the migration checklist.
 *
 * The policy above both providers (the allow-lists, RSA of 2048 bits or more, key selection by `kid` from the JWKS,
 * `none`, `crit`, `zip`, `b64` and RSA1_5 refused, CBC only with `allowCbc`, the one uniform JWE error) is not in
 * this table and does not change with it.
 */
internal object AlgorithmTable {
    /** The Nimbus JOSE+JWT release the [Provider.STANDARD] rows are proved on (gradle/libs.versions.toml). */
    const val NIMBUS: String = "Nimbus JOSE+JWT 10.11.1"

    private const val NIMBUS_11 = "Nimbus JOSE+JWT 11.0 (unreleased)"
    private const val NOT_ANNOUNCED = "not announced in any Nimbus JOSE+JWT release"
    private const val TINK = "Nimbus verifies EdDSA only through Google Tink, which this library does not add; " +
        "a Nimbus release with a JCA EdDSA path (Android API 33+), or Tink"
    private const val NO_K1 = "Nimbus signs ES256K only through a JCA provider with secp256k1; JDK 16+ and Android have none, " +
        "and Bouncy Castle is never registered as a provider here"

    private fun std(name: String, use: Use) = AlgorithmRow(name, use, Provider.STANDARD)
    private fun iya(name: String, use: Use, expectedIn: String, why: String) = AlgorithmRow(name, use, Provider.IYA, expectedIn, why)

    val rows: List<AlgorithmRow> = buildList {
        // JWS: RSA and ECDSA on the NIST curves run on Nimbus.
        for (a in listOf("RS256", "RS384", "RS512", "PS256", "PS384", "PS512", "ES256", "ES384", "ES512")) add(std(a, Use.JWS))
        add(iya("ES256K", Use.JWS, "a Nimbus release with a non-JCA secp256k1 path ($NOT_ANNOUNCED)", NO_K1))
        add(iya("EdDSA", Use.JWS, "$NIMBUS_11 for Ed448; Ed25519 as for Ed25519", "$TINK; Ed448 signing is in $NIMBUS_11"))
        add(iya("Ed25519", Use.JWS, "a Nimbus release without Tink for EdDSA ($NOT_ANNOUNCED)", TINK))
        for (a in listOf("ML-DSA-44", "ML-DSA-65", "ML-DSA-87")) {
            add(iya(a, Use.JWS, NIMBUS_11, "ML-DSA and AKP keys (RFC 9964) are in $NIMBUS_11 only"))
        }
        for (a in listOf("SLH-DSA-SHA2-128s", "SLH-DSA-SHAKE-128s")) add(iya(a, Use.JWS, NOT_ANNOUNCED, "no SLH-DSA in Nimbus"))
        for (a in listOf("ML-DSA-44-ES256", "ML-DSA-65-ES256", "ML-DSA-65-ES384", "ML-DSA-87-ES384",
            "ML-DSA-44-Ed25519", "ML-DSA-65-Ed25519", "ML-DSA-87-Ed448")) {
            add(iya(a, Use.JWS, NOT_ANNOUNCED, "draft-ietf-jose-pq-composite-sigs: the wire format is pinned here"))
        }
        // JWE key management: RSA-OAEP-256 and ECDH-ES on the NIST curves run on Nimbus.
        for (a in listOf("RSA-OAEP-256", "ECDH-ES", "ECDH-ES+A128KW", "ECDH-ES+A192KW", "ECDH-ES+A256KW")) add(std(a, Use.JWE_ALG))
        for (a in listOf("ML-KEM-512", "ML-KEM-768", "ML-KEM-1024", "ML-KEM-512+A128KW", "ML-KEM-768+A192KW", "ML-KEM-1024+A256KW")) {
            add(iya(a, Use.JWE_ALG, NOT_ANNOUNCED, "draft-ietf-jose-pqc-kem: the KMAC256 KDF and `ek` header are pinned here"))
        }
        for (n in 0..16) {
            add(iya("HPKE-$n", Use.JWE_ALG, NOT_ANNOUNCED, "draft-ietf-jose-hpke-encrypt (integrated: no `enc`, which Nimbus cannot parse)"))
        }
        for (n in (0..16).filter { it != 4 && it != 6 }) {
            add(iya("HPKE-$n-KE", Use.JWE_ALG, NOT_ANNOUNCED, "draft-ietf-jose-hpke-encrypt key encryption, and the hybrid KEMs"))
        }
        // JWE content encryption: all of it on Nimbus.
        for (e in listOf("A128GCM", "A192GCM", "A256GCM", "A128CBC-HS256", "A192CBC-HS384", "A256CBC-HS512")) add(std(e, Use.JWE_ENC))
    }

    private val byKey: Map<Pair<Use, String>, AlgorithmRow> = rows.associateBy { it.use to it.name }

    /** The row of [name] for [use], or null when this library does not do it at all. */
    fun row(use: Use, name: String): AlgorithmRow? = byKey[use to name]

    fun jws(alg: String): Provider? = row(Use.JWS, alg)?.provider

    fun jweAlg(alg: String): Provider? = row(Use.JWE_ALG, alg)?.provider

    fun jweEnc(enc: String): Provider? = row(Use.JWE_ENC, enc)?.provider

    /** The adapter of [provider]. */
    fun jose(provider: Provider): JoseProvider = when (provider) {
        Provider.STANDARD -> NimbusJoseProvider
        Provider.IYA -> IyaJoseProvider
    }
}
