package io.yavero.kothless.crypto

import io.yavero.kothless.KothlessException
import io.yavero.kothless.SignatureBytes
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith

class EcdsaSignatureCodecTest {
    @Test
    fun roundTripP1363WithHighBitsAndLeadingZeros() {
        val p1363 = ByteArray(64) { 0 }
        // r: starts with 0x80 (requires 0x00 sign pad in DER)
        p1363[0] = 0x80.toByte()
        p1363[31] = 0x2A
        // s: has two leading zero bytes, third byte < 0x80 (must strip leading zeros in DER)
        p1363[34] = 0x1F
        p1363[63] = 0x77

        val der = EcdsaSignatureCodec.p1363ToDer(p1363)
        // r encodes as 33 bytes + 2 header = 35; s encodes as 30 bytes + 2 header = 32; seq len = 67
        assertEquals(69, der.size)

        val roundTripped = EcdsaSignatureCodec.derToP1363(der)
        assertContentEquals(p1363, roundTripped)

        val wrapped = SignatureBytes.fromDer(der)
        assertEquals(wrapped, SignatureBytes.fromP1363Base64Url(wrapped.p1363Base64Url()))
    }

    @Test
    fun rejectsMalformedDerSignatures() {
        assertFailsWith<KothlessException.EncodingException> {
            EcdsaSignatureCodec.derToP1363(byteArrayOf(0x31, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01))
        }
        // Negative integer in DER
        assertFailsWith<KothlessException.EncodingException> {
            EcdsaSignatureCodec.derToP1363(byteArrayOf(0x30, 0x06, 0x02, 0x01, 0x80.toByte(), 0x02, 0x01, 0x01))
        }
        // Non-canonical leading zero
        assertFailsWith<KothlessException.EncodingException> {
            EcdsaSignatureCodec.derToP1363(byteArrayOf(0x30, 0x07, 0x02, 0x02, 0x00, 0x01, 0x02, 0x01, 0x01))
        }
        // All-zero P1363 coordinate
        assertFailsWith<KothlessException.EncodingException> {
            EcdsaSignatureCodec.p1363ToDer(ByteArray(64))
        }
    }
}
