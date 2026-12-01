package io.yavero.kothless

/**
 * Result of generating a device-bound ECDSA P-256 key pair.
 */
public class GeneratedKey(
    public val keyId: KeyId,
    public val publicKey: PublicKeyMaterial,
    public val backing: KeyBacking,
    attestationChainDer: List<ByteArray> = emptyList(),
) {
    private val _attestationChainDer: List<ByteArray> = attestationChainDer.map { it.copyOf() }

    /**
     * Optional X.509 certificate chain (DER-encoded, leaf first) from Android Key Attestation.
     * Empty on platforms or configurations without key attestation.
     */
    public fun attestationChainDer(): List<ByteArray> = _attestationChainDer.map { it.copyOf() }

    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other !is GeneratedKey) return false
        return keyId == other.keyId &&
            publicKey == other.publicKey &&
            backing == other.backing &&
            _attestationChainDer.size == other._attestationChainDer.size &&
            _attestationChainDer.zip(other._attestationChainDer).all { (a, b) -> a.contentEquals(b) }
    }

    override fun hashCode(): Int {
        var result = keyId.hashCode()
        result = 31 * result + publicKey.hashCode()
        result = 31 * result + backing.hashCode()
        _attestationChainDer.forEach { result = 31 * result + it.contentHashCode() }
        return result
    }
}

/**
 * Cross-platform abstraction over non-extractable ECDSA P-256 keys in Android Keystore
 * and Apple Secure Enclave.
 */
public interface DeviceKeyStore {
    /**
     * Generates a new non-extractable ECDSA P-256 key pair bound to this device.
     *
     * Throws [KothlessException.KeyAlreadyExists] if [keyId] exists and [KeyConfig.replaceExisting] is false.
     * Throws [KothlessException.HardwareUnavailable] if [KeyConfig.hardwarePolicy] cannot be satisfied.
     */
    public suspend fun generateKey(keyId: KeyId, config: KeyConfig = KeyConfig()): GeneratedKey

    /**
     * Returns the public key for [keyId], or `null` if no key exists for that id.
     */
    public suspend fun getPublicKey(keyId: KeyId): PublicKeyMaterial?

    /**
     * Returns `true` if a key exists for [keyId].
     */
    public suspend fun exists(keyId: KeyId): Boolean

    /**
     * Signs [payload] using ECDSA P-256 with SHA-256 (`SHA256withECDSA`).
     *
     * Throws [KothlessException.KeyNotFound] if [keyId] does not exist.
     * Throws [KothlessException.KeyInvalidated] or [KothlessException.UserAuthenticationRequired]
     * when biometric gating rejects or requires interactive authentication.
     */
    public suspend fun sign(keyId: KeyId, payload: ByteArray): SignatureBytes

    /**
     * Deletes the key identified by [keyId]. Returns `true` if a key was deleted, `false` if absent.
     */
    public suspend fun deleteKey(keyId: KeyId): Boolean
}
