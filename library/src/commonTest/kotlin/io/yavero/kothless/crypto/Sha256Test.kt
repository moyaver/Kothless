package io.yavero.kothless.crypto

import io.yavero.kothless.KothlessException
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNotEquals
import kotlin.test.assertTrue

class Sha256Test {
    @Test
    fun matchesNistFips180Vectors() {
        assertEquals(
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
            Sha256.hex(ByteArray(0)),
        )
        assertEquals(
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
            Sha256.hex("abc".encodeToByteArray()),
        )
        // Multi-block NIST vector (112 bytes)
        assertEquals(
            "cf5b16a778af8380036ce59e7b0492370b249b11e8f07a51afac45037afee9d1",
            Sha256.hex(
                "abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmnoijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu"
                    .encodeToByteArray(),
            ),
        )
    }

    @Test
    fun constantTimeEqualsAndCsprngWork() {
        assertTrue(Sha256.constantTimeEquals("abc", "abc"))
        assertFalse(Sha256.constantTimeEquals("abc", "abd"))
        assertFalse(Sha256.constantTimeEquals("abc", "abcd"))

        val a = generateRandomBase64Url(16)
        val b = generateRandomBase64Url(16)
        assertNotEquals(a, b)
        assertEquals(22, a.length)

        assertFailsWith<KothlessException.EncodingException> {
            secureRandomBytes(-1)
        }
    }
}
