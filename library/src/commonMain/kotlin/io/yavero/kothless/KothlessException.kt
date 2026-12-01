package io.yavero.kothless

/**
 * Structured error hierarchy for Kothless key management, signing, and encoding operations.
 */
public sealed class KothlessException(
    message: String,
    cause: Throwable? = null,
) : Exception(message, cause) {

    public class InvalidKeyId(public val keyId: String) :
        KothlessException("Invalid KeyId '$keyId'. Must be 1..128 chars matching [A-Za-z0-9._:-].")

    public class KeyNotFound(public val keyId: KeyId) :
        KothlessException("No key found for id '${keyId.value}'.")

    public class KeyAlreadyExists(public val keyId: KeyId) :
        KothlessException("A key already exists for id '${keyId.value}' and replaceExisting is false.")

    public class HardwareUnavailable(message: String, cause: Throwable? = null) :
        KothlessException(message, cause)

    public class KeyInvalidated(public val keyId: KeyId, cause: Throwable? = null) :
        KothlessException(
            "Key '${keyId.value}' was permanently invalidated (e.g. biometric enrollment changed).",
            cause,
        )

    public class UserAuthenticationRequired(public val keyId: KeyId, cause: Throwable? = null) :
        KothlessException(
            "User authentication is required before key '${keyId.value}' can sign.",
            cause,
        )

    public class SigningFailed(message: String, cause: Throwable? = null) :
        KothlessException(message, cause)

    public class EncodingException(message: String, cause: Throwable? = null) :
        KothlessException(message, cause)
}
