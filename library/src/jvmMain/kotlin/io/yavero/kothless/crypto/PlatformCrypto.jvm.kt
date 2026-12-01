package io.yavero.kothless.crypto

import io.yavero.kothless.KothlessException
import java.security.SecureRandom

private val secureRandom = SecureRandom()

public actual fun secureRandomBytes(size: Int): ByteArray {
    if (size < 0) {
        throw KothlessException.EncodingException("Random byte size cannot be negative: $size.")
    }
    return ByteArray(size).also(secureRandom::nextBytes)
}

public actual fun currentEpochSeconds(): Long = System.currentTimeMillis() / 1000L
