package io.yavero.kothless.crypto

import io.yavero.kothless.KothlessException

/**
 * Pure-Kotlin FIPS 180-4 SHA-256 implementation and constant-time comparison helpers.
 */
public object Sha256 {
    private val K = intArrayOf(
        0x428a2f98, 0x71374491, 0xb5c0fbcf.toInt(), 0xe9b5dba5.toInt(),
        0x3956c25b, 0x59f111f1, 0x923f82a4.toInt(), 0xab1c5ed5.toInt(),
        0xd807aa98.toInt(), 0x12835b01, 0x243185be, 0x550c7dc3,
        0x72be5d74, 0x80deb1fe.toInt(), 0x9bdc06a7.toInt(), 0xc19bf174.toInt(),
        0xe49b69c1.toInt(), 0xefbe4786.toInt(), 0x0fc19dc6, 0x240ca1cc,
        0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
        0x983e5152.toInt(), 0xa831c66d.toInt(), 0xb00327c8.toInt(), 0xbf597fc7.toInt(),
        0xc6e00bf3.toInt(), 0xd5a79147.toInt(), 0x06ca6351, 0x14292967,
        0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13,
        0x650a7354, 0x766a0abb, 0x81c2c92e.toInt(), 0x92722c85.toInt(),
        0xa2bfe8a1.toInt(), 0xa81a664b.toInt(), 0xc24b8b70.toInt(), 0xc76c51a3.toInt(),
        0xd192e819.toInt(), 0xd6990624.toInt(), 0xf40e3585.toInt(), 0x106aa070,
        0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5,
        0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814.toInt(), 0x8cc70208.toInt(),
        0x90befffa.toInt(), 0xa4506ceb.toInt(), 0xbef9a3f7.toInt(), 0xc67178f2.toInt(),
    )

    private val H0 = intArrayOf(
        0x6a09e667,
        0xbb67ae85.toInt(),
        0x3c6ef372,
        0xa54ff53a.toInt(),
        0x510e527f,
        0x9b05688c.toInt(),
        0x1f83d9ab,
        0x5be0cd19,
    )

    /**
     * Computes the 32-byte SHA-256 digest of [data].
     */
    public fun digest(data: ByteArray): ByteArray {
        val bitLen = data.size.toLong() * 8L
        val zeroPadLen = ((56 - (data.size + 1) % 64) + 64) % 64
        val padded = ByteArray(data.size + 1 + zeroPadLen + 8)
        data.copyInto(padded)
        padded[data.size] = 0x80.toByte()

        val lenOffset = padded.size - 8
        for (i in 0 until 8) {
            padded[lenOffset + i] = ((bitLen ushr ((7 - i) * 8)) and 0xFFL).toByte()
        }

        val state = H0.copyOf()
        val w = IntArray(64)

        var block = 0
        while (block < padded.size) {
            for (i in 0 until 16) {
                val j = block + i * 4
                w[i] = ((padded[j].toInt() and 0xFF) shl 24) or
                    ((padded[j + 1].toInt() and 0xFF) shl 16) or
                    ((padded[j + 2].toInt() and 0xFF) shl 8) or
                    (padded[j + 3].toInt() and 0xFF)
            }
            for (i in 16 until 64) {
                val s0 = w[i - 15].rotateRight(7) xor w[i - 15].rotateRight(18) xor (w[i - 15] ushr 3)
                val s1 = w[i - 2].rotateRight(17) xor w[i - 2].rotateRight(19) xor (w[i - 2] ushr 10)
                w[i] = w[i - 16] + s0 + w[i - 7] + s1
            }

            var a = state[0]
            var b = state[1]
            var c = state[2]
            var d = state[3]
            var e = state[4]
            var f = state[5]
            var g = state[6]
            var h = state[7]

            for (i in 0 until 64) {
                val s1 = e.rotateRight(6) xor e.rotateRight(11) xor e.rotateRight(25)
                val ch = (e and f) xor (e.inv() and g)
                val temp1 = h + s1 + ch + K[i] + w[i]
                val s0 = a.rotateRight(2) xor a.rotateRight(13) xor a.rotateRight(22)
                val maj = (a and b) xor (a and c) xor (b and c)
                val temp2 = s0 + maj

                h = g
                g = f
                f = e
                e = d + temp1
                d = c
                c = b
                b = a
                a = temp1 + temp2
            }

            state[0] += a
            state[1] += b
            state[2] += c
            state[3] += d
            state[4] += e
            state[5] += f
            state[6] += g
            state[7] += h

            block += 64
        }

        val out = ByteArray(32)
        for (i in 0 until 8) {
            val v = state[i]
            out[i * 4] = ((v ushr 24) and 0xFF).toByte()
            out[i * 4 + 1] = ((v ushr 16) and 0xFF).toByte()
            out[i * 4 + 2] = ((v ushr 8) and 0xFF).toByte()
            out[i * 4 + 3] = (v and 0xFF).toByte()
        }
        return out
    }

    /** Computes base64url (no padding) of SHA-256([data]). */
    public fun base64Url(data: ByteArray): String = EcP256Codec.encodeBase64Url(digest(data))

    /** Computes lowercase hex string of SHA-256([data]). */
    public fun hex(data: ByteArray): String {
        val hash = digest(data)
        val hexChars = "0123456789abcdef"
        val out = CharArray(hash.size * 2)
        for (i in hash.indices) {
            val v = hash[i].toInt() and 0xFF
            out[i * 2] = hexChars[v ushr 4]
            out[i * 2 + 1] = hexChars[v and 0x0F]
        }
        return out.concatToString()
    }

    /** Constant-time equality check over byte arrays. */
    public fun constantTimeEquals(a: ByteArray, b: ByteArray): Boolean {
        if (a.size != b.size) return false
        var diff = 0
        for (i in a.indices) {
            diff = diff or (a[i].toInt() xor b[i].toInt())
        }
        return diff == 0
    }

    /** Constant-time equality check over ASCII/UTF-8 strings. */
    public fun constantTimeEquals(a: String, b: String): Boolean =
        constantTimeEquals(a.encodeToByteArray(), b.encodeToByteArray())
}

/**
 * Cryptographically secure random bytes backed by the platform CSPRNG.
 */
public expect fun secureRandomBytes(size: Int): ByteArray

/**
 * Generates [byteCount] random bytes encoded as base64url without padding.
 */
public fun generateRandomBase64Url(byteCount: Int = 16): String {
    if (byteCount <= 0) {
        throw KothlessException.EncodingException("Random byteCount must be > 0, got $byteCount.")
    }
    return EcP256Codec.encodeBase64Url(secureRandomBytes(byteCount))
}

/**
 * Current wall-clock time in whole seconds since the Unix epoch (1970-01-01T00:00:00Z).
 */
public expect fun currentEpochSeconds(): Long
