package io.yavero.kothless.crypto

import io.yavero.kothless.KothlessException

/**
 * Pure-Kotlin strict converter between ASN.1 DER-encoded ECDSA `(r, s)` signatures
 * (produced by JCA `SHA256withECDSA` and Apple `kSecKeyAlgorithmECDSASignatureMessageX962SHA256`)
 * and IEEE P1363 fixed 64-byte `r || s` format (used by JOSE/JWT/WebCrypto).
 */
public object EcdsaSignatureCodec {
    public const val P1363_LENGTH: Int = 64
    private const val COORDINATE_LENGTH: Int = 32
    private const val TAG_SEQUENCE: Int = 0x30
    private const val TAG_INTEGER: Int = 0x02

    /**
     * Converts a strict ASN.1 DER ECDSA P-256 signature to a 64-byte IEEE P1363 signature (`r || s`).
     */
    public fun derToP1363(der: ByteArray): ByteArray {
        if (der.size < 8 || (der[0].toInt() and 0xFF) != TAG_SEQUENCE) {
            throw KothlessException.EncodingException("Invalid DER ECDSA signature: missing SEQUENCE tag.")
        }
        var offset = 1
        val seqLenByte = der[offset++].toInt() and 0xFF
        val seqLen = if (seqLenByte < 0x80) {
            seqLenByte
        } else if (seqLenByte == 0x81) {
            if (offset >= der.size) {
                throw KothlessException.EncodingException("Truncated DER sequence length.")
            }
            val len = der[offset++].toInt() and 0xFF
            if (len < 0x80) {
                throw KothlessException.EncodingException("Non-canonical DER sequence length.")
            }
            len
        } else {
            throw KothlessException.EncodingException("Unsupported DER sequence length encoding.")
        }

        if (offset + seqLen != der.size) {
            throw KothlessException.EncodingException(
                "DER sequence length mismatch: expected ${offset + seqLen} bytes, got ${der.size}.",
            )
        }

        val (r, afterR) = readPositiveInteger(der, offset)
        val (s, afterS) = readPositiveInteger(der, afterR)
        if (afterS != der.size) {
            throw KothlessException.EncodingException("Trailing bytes after second DER integer.")
        }

        val out = ByteArray(P1363_LENGTH)
        writeFixed32(r, out, destOffset = 0)
        writeFixed32(s, out, destOffset = COORDINATE_LENGTH)
        return out
    }

    /**
     * Converts a 64-byte IEEE P1363 ECDSA P-256 signature (`r || s`) to canonical ASN.1 DER.
     */
    public fun p1363ToDer(p1363: ByteArray): ByteArray {
        if (p1363.size != P1363_LENGTH) {
            throw KothlessException.EncodingException(
                "Expected $P1363_LENGTH-byte P1363 signature, got ${p1363.size} bytes.",
            )
        }
        val rSlice = toMinimalPositiveAsn1Int(p1363, 0, COORDINATE_LENGTH, "r")
        val sSlice = toMinimalPositiveAsn1Int(p1363, COORDINATE_LENGTH, P1363_LENGTH, "s")

        val bodyLength = 2 + rSlice.size + 2 + sSlice.size
        val out = ByteArray(2 + bodyLength)
        var pos = 0
        out[pos++] = TAG_SEQUENCE.toByte()
        out[pos++] = bodyLength.toByte()
        out[pos++] = TAG_INTEGER.toByte()
        out[pos++] = rSlice.size.toByte()
        rSlice.copyInto(out, destinationOffset = pos)
        pos += rSlice.size
        out[pos++] = TAG_INTEGER.toByte()
        out[pos++] = sSlice.size.toByte()
        sSlice.copyInto(out, destinationOffset = pos)
        return out
    }

    private fun readPositiveInteger(der: ByteArray, start: Int): Pair<ByteArray, Int> {
        if (start + 2 > der.size || (der[start].toInt() and 0xFF) != TAG_INTEGER) {
            throw KothlessException.EncodingException("Invalid DER integer tag at offset $start.")
        }
        val len = der[start + 1].toInt() and 0xFF
        val valueStart = start + 2
        val valueEnd = valueStart + len
        if (len == 0 || len > COORDINATE_LENGTH + 1 || valueEnd > der.size) {
            throw KothlessException.EncodingException("Invalid DER integer length $len at offset $start.")
        }
        val firstByte = der[valueStart].toInt() and 0xFF
        if ((firstByte and 0x80) != 0) {
            throw KothlessException.EncodingException("DER ECDSA coordinate cannot be negative.")
        }
        if (len > 1 && firstByte == 0x00 && (der[valueStart + 1].toInt() and 0x80) == 0) {
            throw KothlessException.EncodingException("Non-canonical leading zero in DER integer.")
        }
        val stripped = if (firstByte == 0x00 && len > 1) {
            der.copyOfRange(valueStart + 1, valueEnd)
        } else {
            der.copyOfRange(valueStart, valueEnd)
        }
        if (stripped.size > COORDINATE_LENGTH) {
            throw KothlessException.EncodingException("ECDSA coordinate exceeds $COORDINATE_LENGTH bytes.")
        }
        if (stripped.all { it == 0.toByte() }) {
            throw KothlessException.EncodingException("ECDSA coordinate cannot be zero.")
        }
        return stripped to valueEnd
    }

    private fun writeFixed32(src: ByteArray, dest: ByteArray, destOffset: Int) {
        val padding = COORDINATE_LENGTH - src.size
        src.copyInto(dest, destinationOffset = destOffset + padding)
    }

    private fun toMinimalPositiveAsn1Int(
        bytes: ByteArray,
        start: Int,
        end: Int,
        label: String,
    ): ByteArray {
        var firstNonZero = start
        while (firstNonZero < end && bytes[firstNonZero] == 0.toByte()) {
            firstNonZero++
        }
        if (firstNonZero == end) {
            throw KothlessException.EncodingException("ECDSA coordinate '$label' cannot be zero.")
        }
        val magLen = end - firstNonZero
        val needsSignPad = (bytes[firstNonZero].toInt() and 0x80) != 0
        val out = ByteArray(magLen + if (needsSignPad) 1 else 0)
        if (needsSignPad) {
            out[0] = 0x00
            bytes.copyInto(out, destinationOffset = 1, startIndex = firstNonZero, endIndex = end)
        } else {
            bytes.copyInto(out, destinationOffset = 0, startIndex = firstNonZero, endIndex = end)
        }
        return out
    }
}
