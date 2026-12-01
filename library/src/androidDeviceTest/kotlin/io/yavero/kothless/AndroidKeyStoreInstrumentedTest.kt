package io.yavero.kothless

import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import io.yavero.kothless.dpop.DpopProofGenerator
import io.yavero.kothless.dpop.DpopProofRequest
import io.yavero.kothless.dpop.DpopProofVerifier
import io.yavero.kothless.dpop.DpopVerificationPolicy
import io.yavero.kothless.dpop.DpopVerificationResult
import kotlinx.coroutines.test.runTest
import org.junit.Test
import org.junit.runner.RunWith
import java.io.ByteArrayInputStream
import java.security.cert.CertificateFactory
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

@RunWith(AndroidJUnit4::class)
class AndroidKeyStoreInstrumentedTest {
    private fun keyStore(): AndroidKeyStoreDeviceKeyStore {
        val context = InstrumentationRegistry.getInstrumentation().targetContext
        return AndroidKeyStoreDeviceKeyStore(context.packageManager)
    }

    @Test
    fun generatesSignsAndVerifiesRealAndroidKeyStoreKey() = runTest {
        val store = keyStore()
        val verifier = AndroidSignatureVerifier()
        val keyId = KeyId("android-inst-1")
        val fallbackConfig = KeyConfig(hardwarePolicy = HardwarePolicy.ALLOW_SOFTWARE_FALLBACK)

        store.deleteKey(keyId)
        try {
            val first = store.generateKey(keyId, fallbackConfig)
            assertTrue(store.exists(keyId))
            assertEquals(first.publicKey, store.getPublicKey(keyId))

            val payload = "real-android-keystore-payload".encodeToByteArray()
            val sig = store.sign(keyId, payload)
            assertTrue(verifier.verify(first.publicKey, payload, sig))
            assertFalse(verifier.verify(first.publicKey, "tampered".encodeToByteArray(), sig))

            assertFailsWith<KothlessException.KeyAlreadyExists> {
                store.generateKey(keyId, fallbackConfig)
            }

            val replaced = store.generateKey(
                keyId,
                KeyConfig(
                    hardwarePolicy = HardwarePolicy.ALLOW_SOFTWARE_FALLBACK,
                    replaceExisting = true,
                ),
            )
            assertNotNull(store.getPublicKey(keyId))
            assertFalse(first.publicKey == replaced.publicKey)

            assertTrue(store.deleteKey(keyId))
            assertFalse(store.deleteKey(keyId))
            assertNull(store.getPublicKey(keyId))
            assertFailsWith<KothlessException.KeyNotFound> {
                store.sign(keyId, payload)
            }
        } finally {
            store.deleteKey(keyId)
        }
    }

    @Test
    fun enforcesFailClosedHardwarePolicy() = runTest {
        val store = keyStore()
        val keyId = KeyId("android-hw-policy")
        store.deleteKey(keyId)
        try {
            val generated = store.generateKey(
                keyId,
                KeyConfig(hardwarePolicy = HardwarePolicy.REQUIRE_HARDWARE),
            )
            assertTrue(
                generated.backing == KeyBacking.TEE || generated.backing == KeyBacking.STRONGBOX,
                "Expected hardware backing when REQUIRE_HARDWARE succeeds, got ${generated.backing}",
            )
        } catch (_: KothlessException.HardwareUnavailable) {
            // If the emulator/device only has software keystore, fail-closed MUST delete any alias left behind.
            assertFalse(store.exists(keyId))
        } finally {
            store.deleteKey(keyId)
        }
    }

    @Test
    fun generatesX509AttestationChainWhenChallengeProvided() = runTest {
        val store = keyStore()
        val keyId = KeyId("android-attest-1")
        val challenge = "attest-challenge-123".encodeToByteArray()
        store.deleteKey(keyId)
        try {
            val generated = store.generateKey(
                keyId,
                KeyConfig(
                    hardwarePolicy = HardwarePolicy.ALLOW_SOFTWARE_FALLBACK,
                    attestationChallenge = challenge,
                ),
            )
            val chain = generated.attestationChainDer()
            assertTrue(chain.isNotEmpty(), "Expected non-empty X.509 attestation certificate chain")
            val cf = CertificateFactory.getInstance("X.509")
            val leaf = cf.generateCertificate(ByteArrayInputStream(chain.first()))
            assertNotNull(leaf)
        } finally {
            store.deleteKey(keyId)
        }
    }

    @Test
    fun generatesAndVerifiesRfc9449DpopWithRealAndroidKeyStore() = runTest {
        val store = keyStore()
        val verifier = DpopProofVerifier(AndroidSignatureVerifier())
        val keyId = KeyId("android-dpop-1")
        store.deleteKey(keyId)
        try {
            val generated = store.generateKey(
                keyId,
                KeyConfig(hardwarePolicy = HardwarePolicy.ALLOW_SOFTWARE_FALLBACK),
            )
            val generator = DpopProofGenerator(store)
            val token = "android-access-token"
            val proof = generator.generate(
                keyId,
                DpopProofRequest(
                    httpMethod = "POST",
                    httpTargetUri = "https://api.yavero.io/v1/transfers?confirm=true",
                    accessToken = token,
                    nonce = "android-nonce-1",
                ),
            )
            val result = verifier.verify(
                proof.jwt,
                DpopVerificationPolicy(
                    expectedHttpMethod = "POST",
                    expectedHttpTargetUri = "https://api.yavero.io/v1/transfers",
                    expectedAccessToken = token,
                    expectedNonce = "android-nonce-1",
                    expectedJkt = generated.publicKey.jwkThumbprint(),
                ),
            )
            val valid = assertIs<DpopVerificationResult.Valid>(result)
            assertEquals(generated.publicKey.jwkThumbprint(), valid.jkt)
        } finally {
            store.deleteKey(keyId)
        }
    }
}
