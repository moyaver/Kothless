# Kothless

**Device-bound ECDSA P-256 hardware key signing and challenge-response authentication for Kotlin Multiplatform.**

Kothless gives Android, iOS, and JVM backend targets a single, zero-bloat Kotlin API for generating **non-extractable NIST P-256 (`secp256r1`) keys** inside hardware security modules (**Android Keystore StrongBox/TEE** and **Apple Secure Enclave**), signing challenges or canonical HTTP requests, and verifying those signatures identically on your server.

## Why Kothless instead of Passkeys?

Synced Passkeys (`CredentialManager` / `AuthenticationServices`) are great for user sign-in with OS autofill sheets. They are **not** designed for silent, per-device hardware binding:

- **Device-bound, never synced:** Private keys stay locked inside the physical device's StrongBox/TEE or Secure Enclave (`kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly`). They never leave via iCloud Keychain or Google Password Manager.
- **Fail-closed hardware policy:** `HardwarePolicy.REQUIRE_HARDWARE` (the default) verifies actual hardware backing on Android via `KeyInfo` and uses `kSecAttrTokenIDSecureEnclave` on iOS. If only software storage exists, key generation deletes any software artifact and throws `KothlessException.HardwareUnavailable`.
- **Canonical request & challenge signing:** Sign arbitrary server challenges (`ChallengeAuthenticator`) or HTTP requests (`RequestSigner`) without triggering system passkey UI sheets.
- **Zero-dependency wire normalization:** Pure-Kotlin codecs convert losslessly between Apple X9.63 (65 bytes) and X.509 SPKI DER (91 bytes), PEM, RFC 7517 JWK, ASN.1 DER signatures, and 64-byte IEEE P1363 (`r || s`).

## Wire Formats

| Artifact | Android Keystore | Apple Secure Enclave | Normalized by Kothless (`PublicKeyMaterial` / `SignatureBytes`) |
| --- | --- | --- | --- |
| Public Key | X.509 SPKI DER (91 B) | Uncompressed X9.63 (65 B) | `spkiDer()`, `x963Raw()`, `spkiBase64Url()`, `x963Base64Url()`, `toPem()`, `toJwkJson()` |
| Signature | ASN.1 DER `SHA256withECDSA` | ASN.1 DER `kSecKeyAlgorithmECDSASignatureMessageX962SHA256` | `der()`, `p1363()` (64 B `r \|\| s`), `derBase64Url()`, `p1363Base64Url()` |

## Targets

- **Android** (`minSdk 26`, `compileSdk 36`): `AndroidKeyStoreDeviceKeyStore`, `AndroidSignatureVerifier`
- **iOS** (`iosArm64`, `iosSimulatorArm64`): `SecureEnclaveDeviceKeyStore`, `IosSignatureVerifier`
- **JVM** (`JDK 17+`): `JvmSignatureVerifier` (for Ktor/Spring/server verification) and `InMemorySoftwareDeviceKeyStore` (for unit tests)

## Usage

### 1. Generate a hardware-bound key and sign (Android / iOS)

```kotlin
// Android: AndroidKeyStoreDeviceKeyStore(context.packageManager)
// iOS:     SecureEnclaveDeviceKeyStore()
val keyStore: DeviceKeyStore = /* platform instance */

val keyId = KeyId("device-binding-v1")
val generated = keyStore.generateKey(
    keyId = keyId,
    config = KeyConfig(
        hardwarePolicy = HardwarePolicy.REQUIRE_HARDWARE,
        userPresence = UserPresence.NONE,
        // Optional on Android for Key Attestation:
        attestationChallenge = serverChallengeBytes,
    ),
)

// Send generated.publicKey.spkiBase64Url() (or .toJwkJson() / .toPem()) to your backend.
val signature = keyStore.sign(keyId, challengeBytes)
```

### 2. Sign canonical HTTP requests (`RequestSigner`)

```kotlin
val signer = RequestSigner(keyStore)
val signed = signer.sign(
    keyId = keyId,
    request = RequestToSign(
        method = "POST",
        pathAndQuery = "/v1/transfers",
        timestampEpochSeconds = epochSeconds,
        nonce = requestNonce,
        bodySha256Hex = bodyHashHex,
    ),
)
```

The canonical signed payload is:

```text
POST\n/v1/transfers\n<timestampEpochSeconds>\n<nonce>\n<bodySha256Hex>
```

### 3. Android `BiometricPrompt` integration

When using `UserPresence.BIOMETRY_CURRENT_SET`, Android Keystore requires an authenticated `BiometricPrompt.CryptoObject`:

```kotlin
val androidStore = AndroidKeyStoreDeviceKeyStore(context.packageManager)
val sig = androidStore.createBiometricSignature(keyId)
// Pass BiometricPrompt.CryptoObject(sig) to BiometricPrompt.authenticate(...)
// Inside onAuthenticationSucceeded(result):
val signatureBytes = androidStore.completeSignature(
    requireNotNull(result.cryptoObject?.signature),
    payload,
)
```

### 4. Verify on your JVM backend

```kotlin
val verifier: SignatureVerifier = JvmSignatureVerifier()
val publicKey = PublicKeyMaterial.fromSpkiBase64Url(storedSpkiBase64Url)
val signature = SignatureBytes.fromDerBase64Url(headerSignatureBase64Url)

val valid = verifier.verify(publicKey, canonicalPayloadBytes, signature)
```

## Security & Threat Model Notes

- **Android StrongBox vs. TEE:** Under `HardwarePolicy.REQUIRE_HARDWARE`, Kothless attempts StrongBox first on Android 9+ (`API 28+`) and falls back to TEE if `StrongBoxUnavailableException` is thrown. If `KeyInfo` indicates software backing, Kothless deletes the key immediately and fails closed (`HardwareUnavailable`).
- **iOS Secure Enclave vs. Simulator:** Physical iOS devices store keys in the Secure Enclave (`kSecAttrTokenIDSecureEnclave`) with `kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly`. The iOS Simulator has no Secure Enclave; `REQUIRE_HARDWARE` fails closed on Simulator unless `HardwarePolicy.ALLOW_SOFTWARE_FALLBACK` is explicitly passed for test builds.
- **Server-side verification is required:** Client-side hardware signing proves possession of a device-bound key; your server must enforce nonce uniqueness, timestamp skew windows, and (when used) Android Key Attestation certificate chain validation against Google's root CA.

## Building & Testing

```bash
# Run JVM tests and Android unit tests + compilation
./gradlew :library:jvmTest :library:compileAndroidMain :library:testAndroidHostTest

# On macOS: compile iosArm64 and run iosSimulatorArm64 tests
./gradlew :library:compileKotlinIosArm64 :library:iosSimulatorArm64Test
```

## License

Apache License 2.0. See [LICENSE](LICENSE).
