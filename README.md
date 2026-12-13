# android-oidc-caep-native-app

An OpenID Connect client library for **native Android apps**, written in Kotlin, and a demo app built on it. It is the Android counterpart of [swift-oidc-caep-native-app](https://github.com/rcbj/swift-oidc-caep-native-app) (macOS): the same use case, protections and API shape. The client runs in the app as a **public client** (Authorization Code + PKCE in the system browser, PAR, DPoP) and receives **CAEP** security events through the Shared Signals Framework.

**Documentation:** <https://rcbj.github.io/android-oidc-caep-native-app/>

| Path | |
|---|---|
| [`library`](library) | The library, package `net.rcbj.oidccaep`. Android library module, minSdk 28. |
| [`demo`](demo) | The demo app (`net.rcbj.caepdemo`, Jetpack Compose), which uses the library as any app would. |
| [`scripts`](scripts) | `register-iya-sts-client.mjs` (registers the demo on iya-sts), `setup-emulator.sh` (gets the emulator ready) and `live_iya_sts.py` (the live test's driver). |
| [`Documentation`](Documentation) | The integration guide and the API reference. |
| [`docs`](docs) | The GitHub Pages site. |

## What it does

- **Sign-in in the system browser** (RFC 8252): a Custom Tab, with the redirect to a private-use scheme (`com.example.app:/callback`) received by the library's own activity. A loopback redirect (`LoopbackWebAuthenticator`) is also supported.
- **Authorization Code + PKCE S256**, state and nonce (random, single use, constant-time compared), RFC 9207 issuer identification, **PAR** (RFC 9126), **DPoP** (RFC 9449) with the key generated in the **Android Keystore** (StrongBox when the device has one, else the TEE; never extractable), RFC 8707 resource indicators, full ID token validation (OIDC Core 3.1.3.7, 12.2; RFC 8725).
- **Every signature iya-sts makes** on an ID token, a signed UserInfo response or a SET, with asymmetric algorithms only (a public client has no secret). See [Signature algorithms](#signature-algorithms).
- **DPoP proofs with every algorithm iya-sts accepts**, post-quantum included (ML-DSA, SLH-DSA, composite ML-DSA), and **encrypted ID Tokens and UserInfo** (JWE: RSA-OAEP-256, ECDH-ES, ML-KEM, HPKE with X-Wing). See [Signed by the library](#signed-by-the-library) and [Encryption algorithms](#encryption-algorithms).
- **Several accounts, one active**: `AccountManager` keeps each account's tokens (encrypted at rest by `KeystoreTokenStore`, AES-256-GCM under a Keystore key), refreshes the active account's before they expire, and can resume, re-authenticate, sign out (RP-Initiated Logout) and forget accounts.
- **CAEP receiver** (`SSFReceiver`): SSF 1.0 stream management and RFC 8936 poll delivery authorised by the signed-in person's DPoP-bound token, SET validation (RFC 8417), one handler per CAEP event, replay protection, acknowledgement only after the handlers succeed.
- **Private CAs without turning TLS off**: `TrustedCertificates` names the trust anchors; `InsecureSkipTLSVerification` exists for local test providers only.

## Signature algorithms

### Verified

`asymmetricJWSAlgorithms` (also exposed as `supportedIDTokenAlgorithms`) is the one allow-list for every signature the library verifies: ID Tokens, signed UserInfo responses and Security Event Tokens (`SSFReceiver`). All three go through the same verifier (`JWS.kt`, `PQSignatures.kt`), which takes the algorithm from this list and the key, never from the token alone (RFC 8725 §3.1). Asymmetric algorithms only: this is a public client and has no secret.

| Algorithm | Kind | Verified on | Notes |
|---|---|---|---|
| `RS256` | RSA PKCS#1 v1.5, SHA-256 | ID Tokens, signed UserInfo, SETs | RSA key of 2048 bits or more |
| `RS384` | RSA PKCS#1 v1.5, SHA-384 | ID Tokens, signed UserInfo, SETs | RSA key of 2048 bits or more |
| `RS512` | RSA PKCS#1 v1.5, SHA-512 | ID Tokens, signed UserInfo, SETs | RSA key of 2048 bits or more |
| `PS256` | RSA-PSS, SHA-256 | ID Tokens, signed UserInfo, SETs | RSA key of 2048 bits or more; salt = hash length |
| `PS384` | RSA-PSS, SHA-384 | ID Tokens, signed UserInfo, SETs | RSA key of 2048 bits or more; salt = hash length |
| `PS512` | RSA-PSS, SHA-512 | ID Tokens, signed UserInfo, SETs | RSA key of 2048 bits or more; salt = hash length |
| `ES256` | ECDSA P-256, SHA-256 | ID Tokens, signed UserInfo, SETs | `EC` key, `crv` `P-256`; signature `r \|\| s` |
| `ES384` | ECDSA P-384, SHA-384 | ID Tokens, signed UserInfo, SETs | `EC` key, `crv` `P-384`; signature `r \|\| s` |
| `ES512` | ECDSA P-521, SHA-512 | ID Tokens, signed UserInfo, SETs | `EC` key, `crv` `P-521`; signature `r \|\| s` |
| `ES256K` | ECDSA secp256k1, SHA-256 (RFC 8812) | ID Tokens, signed UserInfo, SETs | `EC` key, `crv` `secp256k1`; signature `r \|\| s` |
| `EdDSA` | EdDSA (RFC 8037), Ed25519 and Ed448 | ID Tokens, signed UserInfo, SETs | `OKP` key; the key's `crv` decides, `Ed25519` or `Ed448` |
| `Ed25519` | EdDSA Ed25519 (RFC 9864) | ID Tokens, signed UserInfo, SETs | `OKP` key with `crv` `Ed25519` only |
| `ML-DSA-44` | ML-DSA (FIPS 204), pure, empty context | ID Tokens, signed UserInfo, SETs | `AKP` key (RFC 9964) whose `alg` is `ML-DSA-44`; registered in RFC 9964 |
| `ML-DSA-65` | ML-DSA (FIPS 204), pure, empty context | ID Tokens, signed UserInfo, SETs | `AKP` key whose `alg` is `ML-DSA-65`; registered in RFC 9964 |
| `ML-DSA-87` | ML-DSA (FIPS 204), pure, empty context | ID Tokens, signed UserInfo, SETs | `AKP` key whose `alg` is `ML-DSA-87`; registered in RFC 9964 |
| `SLH-DSA-SHA2-128s` | SLH-DSA (FIPS 205), pure, empty context | ID Tokens, signed UserInfo, SETs | `AKP` key whose `alg` is `SLH-DSA-SHA2-128s`; JOSE post-quantum draft name |
| `SLH-DSA-SHAKE-128s` | SLH-DSA (FIPS 205), pure, empty context | ID Tokens, signed UserInfo, SETs | `AKP` key whose `alg` is `SLH-DSA-SHAKE-128s`; JOSE post-quantum draft name |
| `ML-DSA-44-ES256` | Composite ML-DSA-44 + ECDSA P-256 | ID Tokens, signed UserInfo, SETs | `AKP` key; draft-ietf-jose-pq-composite-sigs -03 and -07 name |
| `ML-DSA-65-ES256` | Composite ML-DSA-65 + ECDSA P-256 | ID Tokens, signed UserInfo, SETs | `AKP` key; -03 and -07 name |
| `ML-DSA-65-ES384` | Composite ML-DSA-65 + ECDSA P-384 | ID Tokens, signed UserInfo, SETs | `AKP` key; -07 name |
| `ML-DSA-87-ES384` | Composite ML-DSA-87 + ECDSA P-384 | ID Tokens, signed UserInfo, SETs | `AKP` key; -03 and -07 name |
| `ML-DSA-44-Ed25519` | Composite ML-DSA-44 + Ed25519 | ID Tokens, signed UserInfo, SETs | `AKP` key; -03 and -07 name |
| `ML-DSA-65-Ed25519` | Composite ML-DSA-65 + Ed25519 | ID Tokens, signed UserInfo, SETs | `AKP` key; -03 name (dropped in -07) |
| `ML-DSA-87-Ed448` | Composite ML-DSA-87 + Ed448 | ID Tokens, signed UserInfo, SETs | `AKP` key; -03 name (dropped in -07) |

- **Which algorithm is accepted where:** an ID Token must carry exactly `idTokenSignedResponseAlg` (default `RS256`), which must be in the table and in the provider's `id_token_signing_alg_values_supported`. `makeClient` with no `IDTokenSignedResponseAlg` in `oidc_configuration.json` picks `RS256` when the provider offers it, else the first offered algorithm in the table. A signed UserInfo response may use any algorithm in the table unless `userinfoSignedResponseAlg` pins one. A SET may use any algorithm in the table.
- **Composites** (draft-ietf-jose-pq-composite-sigs): both halves must verify, over `M' = Prefix || Label || 0x00 || PH(M)`. The ECDSA composites read both drafts' encodings: -07's `0x04 || x || y` key and DER signature, and -03's `x || y` key and `r || s` signature. `ML-DSA-65-Ed25519` and `ML-DSA-87-Ed448` are -03 names. Only `ML-DSA-44`, `ML-DSA-65` and `ML-DSA-87` are registered JOSE names (RFC 9964); the SLH-DSA and composite names are draft names.
- **Keys:** chosen by the header's `kid`; with no `kid`, every published key that fits is tried. A key must fit the algorithm: its `kty`, an `EC` or `OKP` key's `crv`, an `AKP` key's `alg`; a key's own `alg`, `use` (`sig`) and `key_ops` (`verify`), when present, must agree. RSA keys under 2048 bits are refused. The JWKS is cached for 600 seconds and fetched again, at most once every 30 seconds, when no key fits.
- **Refused:** `none`, `HS256`/`HS384`/`HS512` and every other name not in the table, and a header with `crit` or `b64`.
- **`at_hash`:** the hash comes from an explicit table (`tokenHashAlgorithm`), the one iya-sts uses, never from the digits in the name: SHA-256 for `RS256` `PS256` `ES256` `ES256K` `ML-DSA-44` `SLH-DSA-SHA2-128s` `SLH-DSA-SHAKE-128s` `ML-DSA-44-ES256` `ML-DSA-65-ES256`; SHA-384 for `RS384` `PS384` `ES384` `ML-DSA-65` `ML-DSA-65-ES384` `ML-DSA-87-ES384`; SHA-512 for `RS512` `PS512` `ES512` `EdDSA` (both curves) `Ed25519` `ML-DSA-87` `ML-DSA-44-Ed25519` `ML-DSA-65-Ed25519`; SHAKE256 with 114 octets of output for `ML-DSA-87-Ed448`. `c_hash` is not checked: the library uses the authorization code flow, where the ID Token comes from the token endpoint.
- **Runtime:** RSA (PKCS #1 v1.5 and PSS) and ECDSA on P-256/384/521 use the platform's JCA (Conscrypt; the `r || s` signature is converted to DER). `ES256K`, EdDSA on Ed25519 and Ed448, ML-DSA, SLH-DSA and the composites use BouncyCastle `org.bouncycastle:bcprov-jdk18on` 1.87 (the MIT-style Bouncy Castle Licence) through its lightweight API, never registered as a JCA provider, so it does not touch the platform's providers or Android's own repackaged copy (`com.android.org.bouncycastle`). Android's providers have no ML-DSA, SLH-DSA, Ed448 or secp256k1, and Ed25519 only from API 33. The same library signs (`Signers.kt`: everything but RSA and P-256/384/521 ECDSA, which use the JCA) and decrypts (`JWE.kt`: ML-KEM, X25519, X448, ECDH, KMAC256, SHA-3/SHAKE, AES Key Wrap, ChaCha20-Poly1305 and RFC 9180 HPKE; AES-GCM, AES-CBC, HMAC and RSA-OAEP use the JCA). Minimum Android API level 28 (minSdk 28).
- **Interop:** `SignatureVectorTests` runs every JWS vector in `library/src/test/resources/sig-interop-vectors` (made by iya-sts's own signer) through `SSFReceiver.validateSet`: every valid one verifies and every corrupted one is refused (signature, payload, wrong key, and each composite half on its own). `testEveryAllowListedAlgorithmVerifiesAnIDTokenAndASET` signs an ID Token and a SET with every listed algorithm, and `testEveryAllowListedAlgorithmHasAPassingVector` fails if an algorithm in `asymmetricJWSAlgorithms` has no passing vector.

### Signed by the library

This is a public client (`token_endpoint_auth_method` `none`), so it has no client secret and makes no `private_key_jwt` assertion, and it signs no request object: with PAR the authorization parameters are pushed as a plain form (RFC 9126). The only thing it signs is the DPoP proof, through `signJWS` (`JWS.kt`).

| What is signed | Algorithms offered | Default | Key types / sizes | How it is chosen (config option) |
|---|---|---|---|---|
| DPoP proofs (RFC 9449) on the PAR and token endpoints, UserInfo, the SSF endpoints and `fetchResource` (`DPoPKey.proof`, `DPoP.kt`) | `dpopAlgorithms` (= `signingAlgorithms`, `Signers.kt`): `ES256`, `ES384`, `ES512`, `EdDSA` (Ed25519), `PS256`, `PS384`, `PS512`, `RS256`, `RS384`, `RS512`, `ES256K`, `ML-DSA-44`, `ML-DSA-65`, `ML-DSA-87`, `SLH-DSA-SHA2-128s`, `SLH-DSA-SHAKE-128s`, `ML-DSA-44-ES256`, `ML-DSA-65-ES256`, `ML-DSA-65-ES384`, `ML-DSA-87-ES384`, `ML-DSA-44-Ed25519`, `ML-DSA-65-Ed25519`, `ML-DSA-87-Ed448`. Signature formats as the Verified table: ECDSA `r \|\| s`; ML-DSA and SLH-DSA pure, empty context, hedged; the composites in the -07 encoding (`0x04 \|\| x \|\| y` in `pub`, DER ECDSA half; `ML-DSA-65-Ed25519` and `ML-DSA-87-Ed448` are -03 names) | `ES256` (the first algorithm the key store creates that the provider lists in `dpop_signing_alg_values_supported`) | `AndroidKeystoreKeyStore` / `preferredDPoPKeyStore(context)`: EC P-256 (`ES256`), P-384 (`ES384`) or P-521 (`ES512`), generated in the Android Keystore with `PURPOSE_SIGN` and the matching digest; a P-256 key in StrongBox when the device has it, else (and always for P-384/P-521, which StrongBox does not hold) the TEE; never extractable. **The Android Keystore cannot hold ML-DSA, SLH-DSA, composite, EdDSA, secp256k1 or RSA-PSS DPoP keys**: for those, `SoftwareKeyStore(tokenStore)` / `postQuantumDPoPKeyStore(context)` keeps a software key (`SoftwareSigner`) as a private JWK in a `KeystoreTokenStore`, encrypted at rest (AES-256-GCM) under an AES key the Keystore holds. The trade-off: the private key is decrypted into the app's memory to sign, so code running as the app could read it out, which it cannot do with a Keystore key; a copy of the app's files is useless without the Keystore key. `MemoryKeyStore` (the default when `makeClient` is given no store): a software key for any offered algorithm, new every launch. RSA keys are 3072 bits when generated, at least 2048 when loaded. Keys from outside: `SoftwareSigner.fromJWK` (RSA, EC, OKP, AKP `priv`: the ML-DSA seed, SLH-DSA's 64-octet key, a composite's ML-DSA seed followed by its RFC 5915 `ECPrivateKey` (-07) or bare scalar (-03) or RFC 8032 key) and `SoftwareSigner.fromPKCS8` (RSA, EC, Ed25519, Ed448, ML-DSA, SLH-DSA), wrapped in a `DPoPKey` | `DPoP` in `oidc_configuration.json` (default `true`), `makeClient(dpopKeyStore)`, or `OIDCClientOptions.dpop = DPoPOptions(keyStore, alg, key)`. The algorithm comes from the key: an EC key's curve (identified by its OID or `crv`, never its size: secp256k1 is `ES256K`, brainpool and other curves are refused), an OKP key's curve, an AKP key's `alg`; only an RSA key takes its algorithm from the `alg` argument (default `RS256`). `DPoPOptions.alg` must fit `key` and the store, and must be in the provider's `dpop_signing_alg_values_supported` when the provider publishes one; otherwise `dpop_not_supported` (or `invalid_argument` for a key/alg mismatch). **Ed448 is refused for DPoP** (`dpop_not_supported`): iya-sts refuses an Ed448 DPoP key until [rcbj/iya-sts#2708](https://github.com/rcbj/iya-sts/issues/2708) is fixed, so `EdDSA` DPoP keys are Ed25519. X25519/X448 keys and RSA keys under 2048 bits are refused at load. Header `typ` `dpop+jwt`, `alg`, `jwk` (public members only; an AKP key with its `alg`); claims `htm`, `htu`, `jti`, `iat`, `nonce` when the server gave one, `ath` on resource requests |

Every proof `DPoPSigningTests` makes, one per offered algorithm (and an `ath` proof), was run through iya-sts's own DPoP verifier (`sig-interop-vectors/outbound/tools/sts-verify.mjs`, image `iya-sts:outbound-5a5d6aa`): all accepted in development mode; in product mode all but `ES256K`, which iya-sts accepts there only where the realm lists it (`keys.acceptedSigningAlgorithms`). `testEveryOfferedSigningAlgorithmIsVerifiable` fails if an offered algorithm has no passing sign-and-verify test.

## Encryption algorithms

TLS is the platform's (OkHttp over Conscrypt). The library decrypts encrypted ID Tokens and UserInfo responses (JWE, OpenID Connect Core section 10.2), and encrypts its own token cache at rest. It encrypts nothing it sends.

**Decrypted by the library** (`JWE.kt`, `decryptJWE`; set up with `OIDCClientOptions.encryption = JWEDecryptionOptions(keys, …)`):

| What | Key management (`alg`) | Content encryption (`enc`) | Refused | Config |
|---|---|---|---|---|
| ID Tokens (sign-in and refresh, `OIDCClient.completeAuthorization`, `refresh`, `validateIDToken`) and UserInfo responses (`userinfo`, `application/jwt`) | `RSA-OAEP-256` (RSA ≥ 2048 bits, OAEP SHA-256 / MGF1-SHA-256); `ECDH-ES`, `ECDH-ES+A128KW`, `ECDH-ES+A192KW`, `ECDH-ES+A256KW` (P-256, P-384, P-521; Concat KDF with SHA-256, `apu`/`apv` honoured; AES Key Wrap); `ML-KEM-512`, `ML-KEM-768`, `ML-KEM-1024` (direct) and `ML-KEM-512+A128KW`, `ML-KEM-768+A192KW`, `ML-KEM-1024+A256KW` (draft-ietf-jose-pqc-kem-05 as iya-sts reads it: the `ek` header, KMAC256 over `uint32be(len(AlgorithmID)) \|\| AlgorithmID \|\| uint32be(L*8)`, AlgorithmID the `enc` for direct and the `alg` for key wrap, the 64-octet `d \|\| z` seed as `priv`); HPKE Integrated `HPKE-0` to `HPKE-16` and Key Encryption `HPKE-0-KE` to `HPKE-16-KE` except `HPKE-4-KE` and `HPKE-6-KE` (draft-ietf-jose-hpke-encrypt-22): DHKEM P-256/P-384/P-521/X25519/X448 with HKDF (RFC 9180, BouncyCastle's `HPKE`; `HPKE-0` to `HPKE-7`), **X-Wing** (`HPKE-10`, `HPKE-11`), MLKEM768-P256 (`HPKE-8`, `HPKE-9`), MLKEM1024-P384 (`HPKE-12`, `HPKE-13`) and ML-KEM-512/768/1024 (`HPKE-14`, `HPKE-15`, `HPKE-16`) with the one-stage SHAKE256 key schedule of draft-ietf-hpke-hpke and draft-ietf-hpke-pq; AES-128-GCM, AES-256-GCM and ChaCha20-Poly1305 | `A128GCM`, `A192GCM`, `A256GCM`; `A128CBC-HS256`, `A192CBC-HS384`, `A256CBC-HS512` only with `allowCbc = true` (iya-sts's `crypto.allowCbcJwe`); none for Integrated HPKE | `RSA1_5`, `RSA-OAEP` (SHA-1), `dir`, `A*KW`, `A*GCMKW`, `PBES2-*`, every alg or enc not listed, and any alg or enc other than the registered one; `zip` and `crit`; an encrypted response when no encryption is registered, and an unencrypted one when it is; content that is not a signed JWT (sign-then-encrypt is required, and the inner JWT is verified exactly as an unencrypted one); AES-CBC without the opt-in. Every cryptographic failure (wrong key, bad tag, bad key unwrap, malformed `ek`/`epk`) is one error, `decryption operation failed` (`invalid_id_token` / `invalid_userinfo`); a failed key unwrap goes on with a random CEK, so it fails at the tag | `JWEDecryptionOptions(keys, idTokenEncryptedResponseAlg, idTokenEncryptedResponseEnc, userinfoEncryptedResponseAlg, userinfoEncryptedResponseEnc, allowCbc)`. Without an `enc`, any AES-GCM `enc` is accepted (CBC too with the opt-in). The registered alg must be one the provider lists in `id_token_encryption_alg_values_supported` / `userinfo_encryption_alg_values_supported` (and the enc in the `_enc_` list) when it publishes them, and a key must fit it |

Decryption keys are `JWEDecryptionKey`s: `JWEDecryptionKey.generate(alg)` makes one (RSA 3072 bits; EC P-256 by default for ECDH-ES; an AKP key bound to its ML-KEM or HPKE alg; an EC or OKP key bound to a classical HPKE alg), `fromJWK(privateJWK)` loads one, and `loadOrCreate(KeystoreTokenStore(context), alg)` keeps one encrypted under an Android Keystore key. Register `JWEDecryptionOptions.registrationMetadata()` (the `jwks` with each key's public half, `use` `enc` and a `kid`, plus the `*_encrypted_response_alg`/`_enc` members; `OIDCClient.register` sends them), one key per alg: iya-sts uses the first registered key that fits the alg, not the `kid`. On iya-sts the ML-KEM and HPKE algs are offered and accepted at registration only while the realm's `keys.offerKemEncryption` is on (default off). The Android Keystore holds none of these keys in hardware (its ECDH and RSA-OAEP support does not cover ML-KEM, HPKE or the MGF1-SHA-256 OAEP iya-sts uses), so they are software keys like a post-quantum DPoP key.

**HPKE suites not supported:** none of iya-sts's: every suite it can encrypt with (`HPKE-0` to `HPKE-16`, every `-KE` form it has) decrypts. PSK and Auth modes (`psk_id`, which iya-sts never sends) are not supported.

`JWETests` decrypts every vector in `library/src/test/resources/outbound-vectors/jwe` (made by iya-sts's own encryption code: 66 valid, each with a `--wrong-key` twin that must fail with the one error), checks the ML-KEM KDF against the vectors' recorded intermediates, verifies the nested ML-DSA-65 ID Token in X-Wing, round-trips keys this library generates for every alg (and every enc), and `testEveryAcceptedAlgAndEncHasAPassingVector` fails if an accepted alg or enc has no passing vector.

**Encrypted at rest by the library:**

| What | Key management | Content encryption | Refused | Config |
|---|---|---|---|---|
| Each cached value (tokens, `AccountManager`'s account list, and the private JWKs a `SoftwareKeyStore` or `JWEDecryptionKey.loadOrCreate` keeps) in `KeystoreTokenStore` (`AndroidKeystore.kt`) | A 256-bit AES key generated in the Android Keystore (`<package>.oidc-tokens-key` by default, `PURPOSE_ENCRYPT \| PURPOSE_DECRYPT`, `BLOCK_MODE_GCM`, no padding), never extractable | `AES/GCM/NoPadding`: a 12-byte IV the Keystore chooses, a 128-bit tag, the item's name as associated data; stored as base64url(IV \|\| ciphertext \|\| tag) in the app's private `SharedPreferences` | A value that fails to decrypt is ignored (logged), not returned | `KeystoreTokenStore(context, fileName, keyAlias)`. The default `MemoryTokenStore` keeps values in memory unencrypted |

**Other cryptography:** PKCE `S256` (RFC 7636; an OP that lists `code_challenge_methods_supported` without `S256` is refused); `state`, `nonce` and the PKCE verifier are 32 bytes from `SecureRandom` (`randomToken`), and `state` is compared in constant time (`timingSafeEqual`); DPoP `ath` (SHA-256 of the access token) and `dpop_jkt` (RFC 7638 SHA-256 thumbprint of the DPoP key, `jwkThumbprint`; for an AKP key over `alg`, `kty`, `pub`); `at_hash` as in the table above.


## Use

```kotlin
// build.gradle.kts of the app
android { defaultConfig { manifestPlaceholders["oidcRedirectScheme"] = "com.example.myapp" } }
dependencies { implementation("com.iyasec:oidc-caep-android:0.1.0") }   // Maven Central
```

Put the settings in `src/main/assets/oidc_configuration.json` (the keys of the Swift library's `OIDCConfiguration.plist`):

```json
{
  "MetadataURL": "https://idp.example.com/.well-known/openid-configuration",
  "ClientID": "my-native-app",
  "Scopes": ["openid", "profile", "email", "offline_access"],
  "RedirectURI": "com.example.myapp:/oauth2/callback"
}
```

```kotlin
val config = OIDCAppConfiguration.load(context)
val client = config.makeClient(dpopKeyStore = preferredDPoPKeyStore(context))
val accounts = AccountManager(client, AccountManagerOptions(store = KeystoreTokenStore(context))).restore()
accounts.signIn(config.makeAuthenticator(activity))     // a Custom Tab
val tokens = accounts.getTokenSet()                      // refreshed when due
```

See [Building a native Android app](Documentation/android-app-guide.md) for the walkthrough and the [API reference](Documentation/reference.md) for every option. The [Dokka reference](https://rcbj.github.io/android-oidc-caep-native-app/api/) documents every public declaration, and [Android and macOS](docs/android.md) lists every difference from the Swift library.

## Build and test

JDK 17 and the Android SDK (platform `android-37.1`, build-tools 36). See [Development setup](#development-setup) for a Linux laptop.

```sh
./gradlew :library:testDebugUnitTest      # the unit suite, on the JVM
./gradlew :demo:assembleDebug             # the demo APK
docker build --target test .              # the unit suite in a container
```

The unit suite runs against `StubOP`, an in-memory OpenID Provider and SSF transmitter; it is a port of the Swift library's XCTest suite, test for test.

### Live test against iya-sts

```sh
python3 scripts/live_iya_sts.py                        # builds iya-sts from main
IYA_STS_IMAGE=iya-sts:local python3 scripts/live_iya_sts.py   # or starts an image already built
```

It needs Docker, the host's `python3`, the Gradle toolchain above and `oathtool`. It starts a fresh iya-sts in memory mode on 18507, registers a client and a **new test user** of whom a second factor is required, and runs `LiveIyaSTSTests` through the library: the first sign-in enrols an authenticator app at the sign-in screen (codes from `oathtool --totp -b <secret>`), a second sign-in answers the one-time code step (a wrong code first, which must be refused), and the library's CAEP receiver then handles credential-change (the account stays signed in) and session-revoked (the account ends). Trust is the iya-sts root only; TLS verification is never turned off. `.github/workflows/nightly.yml` runs the unit suite and the live run every day at 06:41 UTC.

## Run the demo

The demo signs in to iya-sts on `https://localhost:8081`, which the emulator reaches through `adb reverse`.

```sh
ADMIN_API_CLIENT_SECRET=… node scripts/register-iya-sts-client.mjs   # once: the client and a test user
scripts/setup-emulator.sh                                             # after each emulator start
./gradlew :demo:installDebug
adb shell am start -n net.rcbj.caepdemo/.MainActivity
```

`setup-emulator.sh` starts the emulator without a window if needed (`-no-window -no-audio -gpu swiftshader`), forwards the port, writes iya-sts's root CA into the demo's assets (the app trusts that root only), and tells Chrome on the emulator to accept certificates under that CA's keys only. To point the demo at another provider without rebuilding, push a configuration to `/sdcard/Android/data/net.rcbj.caepdemo/files/oidc_configuration.json`.

## Development setup

On Linux (tested on Pop!_OS 22.04 with KVM): the Android command-line tools in `~/Android/Sdk`, then

```sh
sdkmanager "platform-tools" "emulator" "platforms;android-37.1" "build-tools;36.0.0" \
           "system-images;android-37.0;google_apis;x86_64"
avdmanager create avd -n pixel_api37 -k "system-images;android-37.0;google_apis;x86_64" -d pixel_8
```

and `ANDROID_HOME=$HOME/Android/Sdk` with `platform-tools`, `emulator` and `cmdline-tools/latest/bin` on `PATH`. The `google_apis` image (not `google_apis_playstore`) is debuggable, which `setup-emulator.sh` relies on.

## Releases

Each release is `com.iyasec:oidc-caep-android` on [Maven Central](https://central.sonatype.com/artifact/com.iyasec/oidc-caep-android), a version tag on `main`, and a [GitHub Release](https://github.com/rcbj/android-oidc-caep-native-app/releases). `.github/workflows/publish.yml` publishes when a pull request merged into `main` changes the library; see [CLAUDE.md](CLAUDE.md#releases).

## License

MIT © 2026 Iya CyberSecurity Solutions, LLC. See [LICENSE](LICENSE).
