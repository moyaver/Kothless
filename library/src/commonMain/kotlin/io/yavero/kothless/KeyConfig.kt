package io.yavero.kothless

/**
 * Policy controlling whether key generation must fail closed when secure hardware is unavailable.
 */
public enum class HardwarePolicy {
    /**
     * Require dedicated secure hardware (Android StrongBox or TEE; Apple Secure Enclave).
     * Fails closed with [KothlessException.HardwareUnavailable] if only software storage exists.
     */
    REQUIRE_HARDWARE,

    /**
     * Require an isolated discrete security chip (Android StrongBox or Apple Secure Enclave).
     * Fails closed with [KothlessException.HardwareUnavailable] if unavailable.
     */
    REQUIRE_STRONGBOX,

    /**
     * Allow non-hardware software fallback (for emulators, iOS Simulator, or JVM unit tests).
     * Never use in production when hardware binding is required.
     */
    ALLOW_SOFTWARE_FALLBACK,
}

/**
 * Policy controlling user authentication gating before the private key can sign.
 */
public enum class UserPresence {
    /** Key can sign without an interactive user prompt. */
    NONE,

    /** Require current biometric enrollment; invalidated if biometrics change. */
    BIOMETRY_CURRENT_SET,

    /** Require biometry or device credential (PIN/pattern/passcode). */
    DEVICE_CREDENTIAL_OR_BIOMETRY,
}

/**
 * Actual storage backing reported after key generation.
 */
public enum class KeyBacking {
    STRONGBOX,
    TEE,
    SECURE_ENCLAVE,
    SOFTWARE,
}

/**
 * Configuration options for generating a new ECDSA P-256 key pair.
 */
public class KeyConfig(
    public val hardwarePolicy: HardwarePolicy = HardwarePolicy.REQUIRE_HARDWARE,
    public val userPresence: UserPresence = UserPresence.NONE,
    attestationChallenge: ByteArray? = null,
    public val replaceExisting: Boolean = false,
) {
    private val _attestationChallenge: ByteArray? = attestationChallenge?.copyOf()

    /**
     * Optional server-provided challenge bytes for Android Key Attestation, defensively copied.
     */
    public fun attestationChallenge(): ByteArray? = _attestationChallenge?.copyOf()

    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other !is KeyConfig) return false
        return hardwarePolicy == other.hardwarePolicy &&
            userPresence == other.userPresence &&
            replaceExisting == other.replaceExisting &&
            (_attestationChallenge?.contentEquals(other._attestationChallenge)
                ?: (other._attestationChallenge == null))
    }

    override fun hashCode(): Int {
        var result = hardwarePolicy.hashCode()
        result = 31 * result + userPresence.hashCode()
        result = 31 * result + replaceExisting.hashCode()
        result = 31 * result + (_attestationChallenge?.contentHashCode() ?: 0)
        return result
    }

    override fun toString(): String =
        "KeyConfig(hardwarePolicy=$hardwarePolicy, userPresence=$userPresence, " +
            "hasAttestationChallenge=${_attestationChallenge != null}, replaceExisting=$replaceExisting)"
}
