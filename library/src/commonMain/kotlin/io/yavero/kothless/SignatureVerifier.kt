package io.yavero.kothless

/**
 * Verifies ECDSA P-256 SHA-256 signatures against a normalized [PublicKeyMaterial].
 */
public interface SignatureVerifier {
    /**
     * Returns `true` iff [signature] is a valid ECDSA P-256 SHA-256 signature over [payload]
     * under [publicKey]. Never throws on malformed/tampered signatures; returns `false`.
     */
    public fun verify(
        publicKey: PublicKeyMaterial,
        payload: ByteArray,
        signature: SignatureBytes,
    ): Boolean
}
