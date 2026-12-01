package io.yavero.kothless

import kotlinx.coroutines.test.runTest
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertTrue

class RequestSignerAndAuthTest {
    @Test
    fun rejectsInvalidKeyIds() {
        assertFailsWith<KothlessException.InvalidKeyId> { KeyId("") }
        assertFailsWith<KothlessException.InvalidKeyId> { KeyId("user/123") }
        assertFailsWith<KothlessException.InvalidKeyId> { KeyId("bad space") }
        assertFailsWith<KothlessException.InvalidKeyId> { KeyId("a".repeat(129)) }

        val valid = KeyId("user_42:device-01.primary")
        assertEquals("user_42:device-01.primary", valid.value)
    }

    @Test
    fun canonicalRequestRejectsNewlinesAndNormalizesCase() {
        val req = RequestToSign(
            method = "post",
            pathAndQuery = "/v1/transfers?dryRun=true",
            timestampEpochSeconds = 1_796_152_800L,
            nonce = "nonce-123",
        )
        assertEquals(
            "POST\n/v1/transfers?dryRun=true\n1796152800\nnonce-123\n${RequestToSign.EMPTY_SHA256_HEX}",
            req.canonicalString(),
        )

        assertFailsWith<KothlessException.EncodingException> {
            RequestToSign(
                method = "GET",
                pathAndQuery = "/v1/ok\nPOST /v1/evil",
                timestampEpochSeconds = 100L,
                nonce = "abc",
            )
        }
    }

    @Test
    fun challengeAuthenticatorWiresRegisterAndAuthenticate() = runTest {
        val fakeKey = PublicKeyMaterial.fromX963(
            byteArrayOf(
                0x04,
                0x6B, 0x17, 0xD1.toByte(), 0xF2.toByte(), 0xE1.toByte(), 0x2C, 0x42, 0x47,
                0xF8.toByte(), 0xBC.toByte(), 0xE6.toByte(), 0xE5.toByte(), 0x63, 0xA4.toByte(), 0x40, 0xF2.toByte(),
                0x77, 0x03, 0x7D, 0x81.toByte(), 0x2D, 0xEB.toByte(), 0x33, 0xA0.toByte(),
                0xF4.toByte(), 0xA1.toByte(), 0x39, 0x45, 0xD8.toByte(), 0x98.toByte(), 0xC2.toByte(), 0x96.toByte(),
                0x4F, 0xE3.toByte(), 0x42, 0xE2.toByte(), 0xFE.toByte(), 0x1A, 0x7F, 0x9B.toByte(),
                0x8E.toByte(), 0xE7.toByte(), 0xEB.toByte(), 0x4A, 0x7C, 0x0F, 0x9E.toByte(), 0x16,
                0x2B, 0xCE.toByte(), 0x33, 0x57, 0x6B, 0x31, 0x5E, 0xCE.toByte(),
                0xCB.toByte(), 0xB6.toByte(), 0x40, 0x68, 0x37, 0xBF.toByte(), 0x51, 0xF5.toByte(),
            ),
        )
        val fakeSig = SignatureBytes.fromP1363(ByteArray(64) { (it + 1).toByte() })
        var lastSignedPayload: ByteArray? = null

        val fakeStore = object : DeviceKeyStore {
            override suspend fun generateKey(keyId: KeyId, config: KeyConfig) =
                GeneratedKey(keyId, fakeKey, KeyBacking.SOFTWARE)

            override suspend fun getPublicKey(keyId: KeyId) = fakeKey
            override suspend fun exists(keyId: KeyId) = true
            override suspend fun sign(keyId: KeyId, payload: ByteArray): SignatureBytes {
                lastSignedPayload = payload
                return fakeSig
            }

            override suspend fun deleteKey(keyId: KeyId) = true
        }

        val challenge = "server-nonce-99".encodeToByteArray()
        var registeredKey: PublicKeyMaterial? = null
        val transport = object : ChallengeTransport {
            override suspend fun registerPublicKey(
                keyId: KeyId,
                publicKey: PublicKeyMaterial,
                attestationChainDer: List<ByteArray>,
            ) {
                registeredKey = publicKey
            }

            override suspend fun requestChallenge(keyId: KeyId) = challenge

            override suspend fun submitSignedChallenge(
                keyId: KeyId,
                challenge: ByteArray,
                signature: SignatureBytes,
            ) = signature == fakeSig
        }

        val auth = ChallengeAuthenticator(fakeStore, transport)
        val id = KeyId("acct-1")
        auth.register(id, KeyConfig(hardwarePolicy = HardwarePolicy.ALLOW_SOFTWARE_FALLBACK))
        assertEquals(fakeKey, registeredKey)
        assertTrue(auth.authenticate(id))
        assertContentEquals(challenge, lastSignedPayload)
    }
}
