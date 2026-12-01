package io.yavero.kothless

import io.yavero.kothless.crypto.EcP256Codec
import io.yavero.kothless.crypto.EcdsaSignatureCodec

/**
 * Immutable ECDSA P-256 signature normalized across ASN.1 DER and 64-byte IEEE P1363 (`r || s`).
 */
public class SignatureBytes private constructor(
    private val derBytes: ByteArray,
    private val p1363Bytes: ByteArray,
) {
    /** Returns a defensive copy of the canonical ASN.1 DER signature bytes. */
    public fun der(): ByteArray = derBytes.copyOf()

    /** Returns a defensive copy of the 64-byte IEEE P1363 (`r || s`) signature bytes. */
    public fun p1363(): ByteArray = p1363Bytes.copyOf()

    /** Base64url (no padding) of the ASN.1 DER signature. */
    public fun derBase64Url(): String = EcP256Codec.encodeBase64Url(derBytes)

    /** Base64url (no padding) of the 64-byte IEEE P1363 signature. */
    public fun p1363Base64Url(): String = EcP256Codec.encodeBase64Url(p1363Bytes)

    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other !is SignatureBytes) return false
        return p1363Bytes.contentEquals(other.p1363Bytes)
    }

    override fun hashCode(): Int = p1363Bytes.contentHashCode()

    override fun toString(): String = "SignatureBytes(p1363Base64Url=${p1363Base64Url()})"

    public companion object {
        /** Parses and validates an ASN.1 DER-encoded ECDSA P-256 signature. */
        public fun fromDer(der: ByteArray): SignatureBytes {
            val p1363 = EcdsaSignatureCodec.derToP1363(der)
            val canonicalDer = EcdsaSignatureCodec.p1363ToDer(p1363)
            return SignatureBytes(canonicalDer, p1363)
        }

        /** Parses and validates a 64-byte IEEE P1363 (`r || s`) ECDSA P-256 signature. */
        public fun fromP1363(p1363: ByteArray): SignatureBytes {
            val p1363Copy = p1363.copyOf()
            val der = EcdsaSignatureCodec.p1363ToDer(p1363Copy)
            return SignatureBytes(der, p1363Copy)
        }

        /** Decodes a base64url-encoded ASN.1 DER ECDSA P-256 signature. */
        public fun fromDerBase64Url(encoded: String): SignatureBytes =
            fromDer(EcP256Codec.decodeBase64Url(encoded))

        /** Decodes a base64url-encoded 64-byte IEEE P1363 ECDSA P-256 signature. */
        public fun fromP1363Base64Url(encoded: String): SignatureBytes =
            fromP1363(EcP256Codec.decodeBase64Url(encoded))
    }
}
