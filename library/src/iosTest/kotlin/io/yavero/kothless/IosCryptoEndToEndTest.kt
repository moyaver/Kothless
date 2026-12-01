package io.yavero.kothless

import io.yavero.kothless.dpop.DpopProofGenerator
import io.yavero.kothless.dpop.DpopProofRequest
import io.yavero.kothless.dpop.DpopProofVerifier
import io.yavero.kothless.dpop.DpopVerificationPolicy
import io.yavero.kothless.dpop.DpopVerificationResult
import kotlinx.coroutines.test.runTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertNull
import kotlin.test.assertTrue

class IosCryptoEndToEndTest {
    private val keyStore = SecureEnclaveDeviceKeyStore(persistInKeychain = false)
    private val verifier = IosSignatureVerifier()

    @Test
    fun secureEnclavePolicyFailsClosedOnSimulator() = runTest {
        try {
            val generated = keyStore.generateKey(
                KeyId("hw-test"),
                KeyConfig(hardwarePolicy = HardwarePolicy.REQUIRE_HARDWARE),
            )
            assertEquals(KeyBacking.SECURE_ENCLAVE, generated.backing)
            keyStore.deleteKey(KeyId("hw-test"))
        } catch (_: KothlessException.HardwareUnavailable) {
            // Expected on iOS Simulator without physical Secure Enclave
        }
    }

    @Test
    fun generatesSignsAndVerifiesRfc9449DpopWithSecurityFramework() = runTest {
        val keyId = KeyId("ios-ephemeral-1")
        val generated = keyStore.generateKey(
            keyId,
            KeyConfig(hardwarePolicy = HardwarePolicy.ALLOW_SOFTWARE_FALLBACK),
        )
        assertTrue(keyStore.exists(keyId))
        assertEquals(65, generated.publicKey.x963Raw().size)
        assertEquals(91, generated.publicKey.spkiDer().size)

        val payload = "apple-security-framework-check".encodeToByteArray()
        val sig = keyStore.sign(keyId, payload)

        assertTrue(verifier.verify(generated.publicKey, payload, sig))
        assertTrue(
            verifier.verify(
                PublicKeyMaterial.fromSpkiBase64Url(generated.publicKey.spkiBase64Url()),
                payload,
                SignatureBytes.fromP1363Base64Url(sig.p1363Base64Url()),
            ),
        )
        assertFalse(verifier.verify(generated.publicKey, "tampered".encodeToByteArray(), sig))

        // Full RFC 9449 DPoP proof generation + verification using Apple Security.framework
        val dpopGenerator = DpopProofGenerator(keyStore)
        val dpopVerifier = DpopProofVerifier(verifier)
        val proof = dpopGenerator.generate(
            keyId,
            DpopProofRequest(
                httpMethod = "POST",
                httpTargetUri = "https://api.yavero.io/v1/auth/token",
                accessToken = "ios-access-token",
                nonce = "ios-nonce-1",
            ),
        )
        val verified = dpopVerifier.verify(
            proof.jwt,
            DpopVerificationPolicy(
                expectedHttpMethod = "POST",
                expectedHttpTargetUri = "https://api.yavero.io/v1/auth/token",
                expectedAccessToken = "ios-access-token",
                expectedNonce = "ios-nonce-1",
                expectedJkt = generated.publicKey.jwkThumbprint(),
            ),
        )
        assertIs<DpopVerificationResult.Valid>(verified)

        assertTrue(keyStore.deleteKey(keyId))
        assertNull(keyStore.getPublicKey(keyId))
        assertFailsWith<KothlessException.KeyNotFound> {
            keyStore.sign(keyId, payload)
        }
    }
}
