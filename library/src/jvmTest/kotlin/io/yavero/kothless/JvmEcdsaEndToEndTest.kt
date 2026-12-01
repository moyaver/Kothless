package io.yavero.kothless

import kotlinx.coroutines.test.runTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

class JvmEcdsaEndToEndTest {
    private val keyStore = InMemorySoftwareDeviceKeyStore()
    private val verifier = JvmSignatureVerifier()
    private val softwareConfig = KeyConfig(hardwarePolicy = HardwarePolicy.ALLOW_SOFTWARE_FALLBACK)

    @Test
    fun enforcesHardwarePolicyFailClosed() = runTest {
        assertFailsWith<KothlessException.HardwareUnavailable> {
            keyStore.generateKey(KeyId("strict-key"), KeyConfig(hardwarePolicy = HardwarePolicy.REQUIRE_HARDWARE))
        }
        assertFailsWith<KothlessException.HardwareUnavailable> {
            keyStore.generateKey(KeyId("strongbox-key"), KeyConfig(hardwarePolicy = HardwarePolicy.REQUIRE_STRONGBOX))
        }
    }

    @Test
    fun generatesSignsAndVerifiesAcrossDerAndP1363() = runTest {
        val keyId = KeyId("device-key-1")
        val generated = keyStore.generateKey(keyId, softwareConfig)
        assertEquals(KeyBacking.SOFTWARE, generated.backing)
        assertTrue(keyStore.exists(keyId))
        assertEquals(generated.publicKey, keyStore.getPublicKey(keyId))

        val payload = "challenge-from-server".encodeToByteArray()
        val sig = keyStore.sign(keyId, payload)

        assertTrue(verifier.verify(generated.publicKey, payload, sig))
        assertTrue(
            verifier.verify(
                PublicKeyMaterial.fromX963Base64Url(generated.publicKey.x963Base64Url()),
                payload,
                SignatureBytes.fromP1363Base64Url(sig.p1363Base64Url()),
            ),
        )
        assertFalse(verifier.verify(generated.publicKey, "tampered".encodeToByteArray(), sig))
    }

    @Test
    fun signsCanonicalHttpRequestAndVerifies() = runTest {
        val keyId = KeyId("http-signer")
        val generated = keyStore.generateKey(keyId, softwareConfig)
        val signer = RequestSigner(keyStore)

        val req = RequestToSign(
            method = "POST",
            pathAndQuery = "/v1/orders",
            timestampEpochSeconds = 1_796_152_999L,
            nonce = "n-88412",
        )
        val signed = signer.sign(keyId, req)
        assertTrue(verifier.verify(generated.publicKey, req.canonicalBytes(), signed.signature))
    }

    @Test
    fun managesKeyLifecycleAndDuplicates() = runTest {
        val keyId = KeyId("lifecycle-key")
        val first = keyStore.generateKey(keyId, softwareConfig)

        assertFailsWith<KothlessException.KeyAlreadyExists> {
            keyStore.generateKey(keyId, softwareConfig)
        }

        val replaced = keyStore.generateKey(
            keyId,
            KeyConfig(
                hardwarePolicy = HardwarePolicy.ALLOW_SOFTWARE_FALLBACK,
                replaceExisting = true,
            ),
        )
        assertNotNull(keyStore.getPublicKey(keyId))
        assertFalse(first.publicKey == replaced.publicKey)

        assertTrue(keyStore.deleteKey(keyId))
        assertFalse(keyStore.deleteKey(keyId))
        assertNull(keyStore.getPublicKey(keyId))
        assertFailsWith<KothlessException.KeyNotFound> {
            keyStore.sign(keyId, byteArrayOf(1, 2, 3))
        }
    }
}
