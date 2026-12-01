@file:OptIn(ExperimentalForeignApi::class)

package io.yavero.kothless.crypto

import io.yavero.kothless.KothlessException
import kotlinx.cinterop.ExperimentalForeignApi
import kotlinx.cinterop.addressOf
import kotlinx.cinterop.usePinned
import platform.Foundation.NSDate
import platform.Foundation.timeIntervalSince1970
import platform.Security.SecRandomCopyBytes
import platform.Security.errSecSuccess
import platform.Security.kSecRandomDefault

public actual fun secureRandomBytes(size: Int): ByteArray {
    if (size < 0) {
        throw KothlessException.EncodingException("Random byte size cannot be negative: $size.")
    }
    if (size == 0) return ByteArray(0)
    val bytes = ByteArray(size)
    val status = bytes.usePinned { pinned ->
        SecRandomCopyBytes(kSecRandomDefault, size.toULong(), pinned.addressOf(0))
    }
    if (status != errSecSuccess) {
        throw KothlessException.SigningFailed("SecRandomCopyBytes failed with status $status.")
    }
    return bytes
}

public actual fun currentEpochSeconds(): Long = NSDate().timeIntervalSince1970.toLong()
