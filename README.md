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
- **Runtime:** RSA (PKCS #1 v1.5 and PSS) and ECDSA on P-256/384/521 use the platform's JCA (Conscrypt; the `r || s` signature is converted to DER). `ES256K`, EdDSA on Ed25519 and Ed448, ML-DSA, SLH-DSA and the composites use BouncyCastle `org.bouncycastle:bcprov-jdk18on` 1.87 (the MIT-style Bouncy Castle Licence) through its lightweight API, never registered as a JCA provider, so it does not touch the platform's providers or Android's own repackaged copy (`com.android.org.bouncycastle`). Android's providers have no ML-DSA, SLH-DSA, Ed448 or secp256k1, and Ed25519 only from API 33. Minimum Android API level 28 (minSdk 28).
- **Interop:** `SignatureVectorTests` runs every JWS vector in `library/src/test/resources/sig-interop-vectors` (made by iya-sts's own signer) through `SSFReceiver.validateSet`: every valid one verifies and every corrupted one is refused (signature, payload, wrong key, and each composite half on its own). `testEveryAllowListedAlgorithmVerifiesAnIDTokenAndASET` signs an ID Token and a SET with every listed algorithm, and `testEveryAllowListedAlgorithmHasAPassingVector` fails if an algorithm in `asymmetricJWSAlgorithms` has no passing vector.

### Signed by the library

This is a public client (`token_endpoint_auth_method` `none`), so it has no client secret and makes no `private_key_jwt` assertion, and it signs no request object: with PAR the authorization parameters are pushed as a plain form (RFC 9126). The only thing it signs is the DPoP proof, through `signJWS` (`JWS.kt`).

| What is signed | Algorithms offered | Default | Key types / sizes | How it is chosen (config option) |
|---|---|---|---|---|
| DPoP proofs (RFC 9449) on the PAR and token endpoints, UserInfo, the SSF endpoints and `fetchResource` (`DPoPKey.proof`, `DPoP.kt`) | `ES256`, `ES384`, `ES512` (`dpopAlgorithms`); ECDSA, signature `r \|\| s` | `ES256` (the first algorithm the key store creates that the provider lists in `dpop_signing_alg_values_supported`) | `AndroidKeystoreKeyStore` / `preferredDPoPKeyStore(context)`: **EC P-256 only (`ES256`)**, generated in the Android Keystore with `PURPOSE_SIGN` and `DIGEST_SHA256`, in StrongBox when the device has it (`FEATURE_STRONGBOX_KEYSTORE`), else the TEE; never extractable, and asking it for `ES384` or `ES512` fails (`usage`). `MemoryKeyStore` (the default when `makeClient` is given no store): a software key on P-256, P-384 or P-521 (`SoftwareECSigner`, the platform's JCA), new every launch. RSA, EdDSA and post-quantum keys are not offered | `DPoP` in `oidc_configuration.json` (default `true`), `makeClient(dpopKeyStore)`, or `OIDCClientOptions.dpop = DPoPOptions(keyStore, alg, key)`: `alg` overrides the choice, `key` uses a `DPoPKey` as is. When the provider lists none, the store's first algorithm (`ES256`) is used; none in common fails with `dpop_not_supported`. Header `typ` `dpop+jwt`, `alg`, `jwk`; claims `htm`, `htu`, `jti`, `iat`, `nonce` when the server gave one, `ath` on resource requests |

## Encryption algorithms

The library performs no protocol encryption or decryption: an ID Token, signed UserInfo response or Security Event Token must be a three-part JWS, so a JWE is refused, and Dynamic Client Registration adds no `*_encrypted_response_*` metadata (an encrypted ID Token or UserInfo response would be refused). TLS is the platform's (OkHttp over Conscrypt).

It encrypts only its own token cache at rest:

| What | Key management | Content encryption | Refused | Config |
|---|---|---|---|---|
| Each cached value (tokens, and `AccountManager`'s account list) in `KeystoreTokenStore` (`AndroidKeystore.kt`) | A 256-bit AES key generated in the Android Keystore (`<package>.oidc-tokens-key`, `PURPOSE_ENCRYPT \| PURPOSE_DECRYPT`, `BLOCK_MODE_GCM`, no padding), never extractable | `AES/GCM/NoPadding`: a 12-byte IV the Keystore chooses, a 128-bit tag, the item's name as associated data; stored as base64url(IV \|\| ciphertext \|\| tag) in the app's private `SharedPreferences` (`<package>.oidc-tokens`) | A value that fails to decrypt is ignored (logged), not returned | `KeystoreTokenStore(context, fileName, keyAlias)`. The default `MemoryTokenStore` keeps values in memory unencrypted |

**Other cryptography:** PKCE `S256` (RFC 7636; an OP that lists `code_challenge_methods_supported` without `S256` is refused); `state`, `nonce` and the PKCE verifier are 32 bytes from `SecureRandom` (`randomToken`), and `state` is compared in constant time (`timingSafeEqual`); DPoP `ath` (SHA-256 of the access token) and `dpop_jkt` (RFC 7638 SHA-256 thumbprint of the DPoP key, `jwkThumbprint`); `at_hash` as in the table above.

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
