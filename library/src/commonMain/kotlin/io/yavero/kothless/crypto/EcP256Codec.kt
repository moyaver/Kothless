package io.yavero.kothless.crypto

import io.yavero.kothless.KothlessException
import kotlin.io.encoding.Base64
import kotlin.io.encoding.ExperimentalEncodingApi

/**
 * Pure-Kotlin lossless conversions for NIST P-256 (`secp256r1` / `prime256v1`) public keys
 * between Apple X9.63 uncompressed format (65 bytes) and X.509 SPKI DER (91 bytes).
 */
@OptIn(ExperimentalEncodingApi::class)
public object EcP256Codec {
    public const val X963_LENGTH: Int = 65
    public const val SPKI_DER_LENGTH: Int = 91
    public const val COORDINATE_LENGTH: Int = 32

    private const val UNCOMPRESSED_POINT_PREFIX: Byte = 0x04

    // ASN.1 DER SubjectPublicKeyInfo header for id-ecPublicKey (1.2.840.10045.2.1) + prime256v1 (1.2.840.10045.3.1.7)
    private val SPKI_HEADER: ByteArray = byteArrayOf(
        0x30, 0x59,
        0x30, 0x13,
        0x06, 0x07, 0x2A, 0x86.toByte(), 0x48, 0xCE.toByte(), 0x3D, 0x02, 0x01,
        0x06, 0x08, 0x2A, 0x86.toByte(), 0x48, 0xCE.toByte(), 0x3D, 0x03, 0x01, 0x07,
        0x03, 0x42, 0x00,
    )

    private val BASE64_URL_NO_PAD = Base64.UrlSafe.withPadding(Base64.PaddingOption.ABSENT)

    /**
     * Converts a 65-byte uncompressed X9.63 point (`0x04 || X || Y`) into a 91-byte X.509 SPKI DER key.
     */
    public fun x963ToSpkiDer(x963: ByteArray): ByteArray {
        validateX963(x963)
        val out = ByteArray(SPKI_DER_LENGTH)
        SPKI_HEADER.copyInto(out, destinationOffset = 0)
        x963.copyInto(out, destinationOffset = SPKI_HEADER.size)
        return out
    }

    /**
     * Converts a 91-byte X.509 SPKI DER P-256 public key into a 65-byte uncompressed X9.63 point.
     */
    public fun spkiDerToX963(spkiDer: ByteArray): ByteArray {
        if (spkiDer.size != SPKI_DER_LENGTH) {
            throw KothlessException.EncodingException(
                "Expected $SPKI_DER_LENGTH-byte P-256 SPKI DER public key, got ${spkiDer.size} bytes.",
            )
        }
        for (i in SPKI_HEADER.indices) {
            if (spkiDer[i] != SPKI_HEADER[i]) {
                throw KothlessException.EncodingException(
                    "Invalid P-256 SPKI DER header at byte $i.",
                )
            }
        }
        val x963 = spkiDer.copyOfRange(SPKI_HEADER.size, SPKI_DER_LENGTH)
        validateX963(x963)
        return x963
    }

    /**
     * Builds a 65-byte uncompressed X9.63 P-256 public key from base64url-encoded JWK `x` and `y` coordinates.
     */
    public fun fromJwkCoordinates(xBase64Url: String, yBase64Url: String): ByteArray {
        val x = decodeBase64Url(xBase64Url)
        val y = decodeBase64Url(yBase64Url)
        if (x.size != COORDINATE_LENGTH) {
            throw KothlessException.EncodingException(
                "Expected $COORDINATE_LENGTH-byte JWK 'x' coordinate, got ${x.size} bytes.",
            )
        }
        if (y.size != COORDINATE_LENGTH) {
            throw KothlessException.EncodingException(
                "Expected $COORDINATE_LENGTH-byte JWK 'y' coordinate, got ${y.size} bytes.",
            )
        }
        val out = ByteArray(X963_LENGTH)
        out[0] = UNCOMPRESSED_POINT_PREFIX
        x.copyInto(out, destinationOffset = 1)
        y.copyInto(out, destinationOffset = 1 + COORDINATE_LENGTH)
        validateX963(out)
        return out
    }

    /**
     * Formats an X.509 SPKI PEM `PUBLIC KEY` block from an X.509 / X9.63 P-256 public key.
     */
    public fun x963ToPem(x963: ByteArray): String {
        val spki = x963ToSpkiDer(x963)
        val b64 = Base64.encode(spki)
        val lines = b64.chunked(64).joinToString("\n")
        return "-----BEGIN PUBLIC KEY-----\n$lines\n-----END PUBLIC KEY-----"
    }

    /**
     * Formats an X9.63 P-256 public key as a canonical RFC 7517 / RFC 7638 JSON Web Key
     * (`crv`, `kty`, `x`, `y` in exact lexicographic order with no whitespace).
     */
    public fun x963ToJwkJson(x963: ByteArray): String {
        validateX963(x963)
        val x = BASE64_URL_NO_PAD.encode(x963, startIndex = 1, endIndex = 1 + COORDINATE_LENGTH)
        val y = BASE64_URL_NO_PAD.encode(
            x963,
            startIndex = 1 + COORDINATE_LENGTH,
            endIndex = X963_LENGTH,
        )
        return """{"crv":"P-256","kty":"EC","x":"$x","y":"$y"}"""
    }

    /**
     * Computes the RFC 7638 SHA-256 JWK Thumbprint (`jkt`) encoded as base64url without padding.
     */
    public fun jwkThumbprint(x963: ByteArray): String =
        Sha256.base64Url(x963ToJwkJson(x963).encodeToByteArray())

    public fun encodeBase64Url(bytes: ByteArray): String = BASE64_URL_NO_PAD.encode(bytes)

    public fun decodeBase64Url(value: String): ByteArray =
        try {
            BASE64_URL_NO_PAD.decode(value)
        } catch (e: IllegalArgumentException) {
            throw KothlessException.EncodingException("Invalid base64url string.", e)
        }

    internal fun validateX963(x963: ByteArray) {
        if (x963.size != X963_LENGTH) {
            throw KothlessException.EncodingException(
                "Expected $X963_LENGTH-byte X9.63 uncompressed P-256 key, got ${x963.size} bytes.",
            )
        }
        if (x963[0] != UNCOMPRESSED_POINT_PREFIX) {
            throw KothlessException.EncodingException(
                "Expected uncompressed X9.63 prefix 0x04, got 0x${(x963[0].toInt() and 0xFF).toString(16)}.",
            )
        }
        val allZeroX = (1..COORDINATE_LENGTH).all { x963[it] == 0.toByte() }
        val allZeroY = (1 + COORDINATE_LENGTH until X963_LENGTH).all { x963[it] == 0.toByte() }
        if (allZeroX && allZeroY) {
            throw KothlessException.EncodingException("Public key point cannot be the point at infinity.")
        }
    }
}
