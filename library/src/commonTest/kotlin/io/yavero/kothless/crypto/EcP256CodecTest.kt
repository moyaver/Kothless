package io.yavero.kothless.crypto

import io.yavero.kothless.KothlessException
import io.yavero.kothless.PublicKeyMaterial
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertTrue

class EcP256CodecTest {
    // Known valid NIST P-256 point (generator G) in uncompressed X9.63 (65 bytes)
    private val sampleX963 = byteArrayOf(
        0x04,
        0x6B, 0x17, 0xD1.toByte(), 0xF2.toByte(), 0xE1.toByte(), 0x2C, 0x42, 0x47,
        0xF8.toByte(), 0xBC.toByte(), 0xE6.toByte(), 0xE5.toByte(), 0x63, 0xA4.toByte(), 0x40, 0xF2.toByte(),
        0x77, 0x03, 0x7D, 0x81.toByte(), 0x2D, 0xEB.toByte(), 0x33, 0xA0.toByte(),
        0xF4.toByte(), 0xA1.toByte(), 0x39, 0x45, 0xD8.toByte(), 0x98.toByte(), 0xC2.toByte(), 0x96.toByte(),
        0x4F, 0xE3.toByte(), 0x42, 0xE2.toByte(), 0xFE.toByte(), 0x1A, 0x7F, 0x9B.toByte(),
        0x8E.toByte(), 0xE7.toByte(), 0xEB.toByte(), 0x4A, 0x7C, 0x0F, 0x9E.toByte(), 0x16,
        0x2B, 0xCE.toByte(), 0x33, 0x57, 0x6B, 0x31, 0x5E, 0xCE.toByte(),
        0xCB.toByte(), 0xB6.toByte(), 0x40, 0x68, 0x37, 0xBF.toByte(), 0x51, 0xF5.toByte(),
    )

    @Test
    fun roundTripX963ToSpkiDerAndBack() {
        val spki = EcP256Codec.x963ToSpkiDer(sampleX963)
        assertEquals(EcP256Codec.SPKI_DER_LENGTH, spki.size)
        val roundTripped = EcP256Codec.spkiDerToX963(spki)
        assertContentEquals(sampleX963, roundTripped)
    }

    @Test
    fun publicKeyMaterialNormalizesPemRfc7638JwkAndThumbprint() {
        val fromX963 = PublicKeyMaterial.fromX963(sampleX963)
        val fromSpki = PublicKeyMaterial.fromSpkiBase64Url(fromX963.spkiBase64Url())

        assertEquals(fromX963, fromSpki)
        assertEquals(fromX963.x963Base64Url(), fromSpki.x963Base64Url())
        assertEquals(fromX963.jwkThumbprint(), fromSpki.jwkThumbprint())

        val pem = fromX963.toPem()
        assertTrue(pem.startsWith("-----BEGIN PUBLIC KEY-----\n"))
        assertTrue(pem.endsWith("\n-----END PUBLIC KEY-----"))

        // RFC 7638 requires strict lexicographical order: crv, kty, x, y with zero whitespace
        val jwk = fromX963.toJwkJson()
        val expectedX = "axfR8uEsQkf4vOblY6RA8ncDfYEt6zOg9KE5RdiYwpY"
        val expectedY = "T-NC4v4af5uO5-tKfA-eFivOM1drMV7Oy7ZAaDe_UfU"
        assertEquals(
            """{"crv":"P-256","kty":"EC","x":"$expectedX","y":"$expectedY"}""",
            jwk,
        )

        val fromJwk = PublicKeyMaterial.fromJwkCoordinates(expectedX, expectedY)
        assertEquals(fromX963, fromJwk)
    }

    @Test
    fun rejectsMalformedPublicKeys() {
        assertFailsWith<KothlessException.EncodingException> {
            EcP256Codec.x963ToSpkiDer(ByteArray(64))
        }
        val badPrefix = sampleX963.copyOf().apply { this[0] = 0x02 }
        assertFailsWith<KothlessException.EncodingException> {
            EcP256Codec.x963ToSpkiDer(badPrefix)
        }
        val badSpki = EcP256Codec.x963ToSpkiDer(sampleX963).apply { this[10] = 0x00 }
        assertFailsWith<KothlessException.EncodingException> {
            EcP256Codec.spkiDerToX963(badSpki)
        }
        assertFailsWith<KothlessException.EncodingException> {
            PublicKeyMaterial.fromJwkCoordinates("AAAA", "BBBB")
        }
    }
}
