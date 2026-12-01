package io.yavero.kothless

import kotlin.jvm.JvmInline

/**
 * Validated identifier for a device-bound key pair stored in the platform hardware keystore.
 *
 * Allowed characters: `[A-Za-z0-9._:-]`, length 1..128.
 */
@JvmInline
public value class KeyId(public val value: String) {
    init {
        if (value.isEmpty() || value.length > MAX_LENGTH || !value.all(::isAllowedChar)) {
            throw KothlessException.InvalidKeyId(value)
        }
    }

    private companion object {
        private const val MAX_LENGTH = 128

        private fun isAllowedChar(c: Char): Boolean =
            c in 'A'..'Z' ||
                c in 'a'..'z' ||
                c in '0'..'9' ||
                c == '.' ||
                c == '_' ||
                c == ':' ||
                c == '-'
    }
}
