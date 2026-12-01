package io.yavero.kothless

import io.yavero.kothless.crypto.EcP256Codec

/**
 * Immutable NIST P-256 public key normalized across X.509 SPKI DER (91 bytes)
 * and Apple X9.63 uncompressed point (65 bytes) encodings.
 */
public class PublicKeyMaterial private constructor(
    private val spkiBytes: ByteArray,
    private val x963Bytes: ByteArray,
) {
    /** Returns a defensive copy of the 91-byte X.509 SubjectPublicKeyInfo DER bytes. */
    public fun spkiDer(): ByteArray = spkiBytes.copyOf()

    /** Returns a defensive copy of the 65-byte uncompressed X9.63 (`0x04 || X || Y`) bytes. */
    public fun x963Raw(): ByteArray = x963Bytes.copyOf()

    /** Base64url (no padding) of the 91-byte SPKI DER encoding. */
    public fun spkiBase64Url(): String = EcP256Codec.encodeBase64Url(spkiBytes)

    /** Base64url (no padding) of the 65-byte X9.63 encoding. */
    public fun x963Base64Url(): String = EcP256Codec.encodeBase64Url(x963Bytes)

    /** Standard PEM `PUBLIC KEY` representation. */
    public fun toPem(): String = EcP256Codec.x963ToPem(x963Bytes)

    /** Canonical RFC 7517 / RFC 7638 JSON Web Key (`crv`, `kty`, `x`, `y`) representation. */
    public fun toJwkJson(): String = EcP256Codec.x963ToJwkJson(x963Bytes)

    /** RFC 7638 SHA-256 JWK Thumbprint (`jkt`) encoded as base64url without padding. */
    public fun jwkThumbprint(): String = EcP256Codec.jwkThumbprint(x963Bytes)

    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other !is PublicKeyMaterial) return false
        return x963Bytes.contentEquals(other.x963Bytes)
    }

    override fun hashCode(): Int = x963Bytes.contentHashCode()

    override fun toString(): String = "PublicKeyMaterial(jkt=${jwkThumbprint()})"

    public companion object {
        /** Creates [PublicKeyMaterial] from a 91-byte X.509 SPKI DER P-256 public key. */
        public fun fromSpkiDer(spkiDer: ByteArray): PublicKeyMaterial {
            val spkiCopy = spkiDer.copyOf()
            val x963 = EcP256Codec.spkiDerToX963(spkiCopy)
            return PublicKeyMaterial(spkiCopy, x963)
        }

        /** Creates [PublicKeyMaterial] from a 65-byte uncompressed X9.63 P-256 public key. */
        public fun fromX963(x963Raw: ByteArray): PublicKeyMaterial {
            val x963Copy = x963Raw.copyOf()
            val spki = EcP256Codec.x963ToSpkiDer(x963Copy)
            return PublicKeyMaterial(spki, x963Copy)
        }

        /** Creates [PublicKeyMaterial] from base64url-encoded JWK `x` and `y` coordinates. */
        public fun fromJwkCoordinates(xBase64Url: String, yBase64Url: String): PublicKeyMaterial =
            fromX963(EcP256Codec.fromJwkCoordinates(xBase64Url, yBase64Url))

        /** Decodes [PublicKeyMaterial] from a base64url-encoded 91-byte SPKI DER key. */
        public fun fromSpkiBase64Url(encoded: String): PublicKeyMaterial =
            fromSpkiDer(EcP256Codec.decodeBase64Url(encoded))

        /** Decodes [PublicKeyMaterial] from a base64url-encoded 65-byte X9.63 key. */
        public fun fromX963Base64Url(encoded: String): PublicKeyMaterial =
            fromX963(EcP256Codec.decodeBase64Url(encoded))
    }
}
