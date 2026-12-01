package io.yavero.kothless

/**
 * Inputs to [RequestSigner] for deterministic, canonical HTTP request signing.
 */
public data class RequestToSign(
    public val method: String,
    public val pathAndQuery: String,
    public val timestampEpochSeconds: Long,
    public val nonce: String,
    public val bodySha256Hex: String = EMPTY_SHA256_HEX,
) {
    init {
        validateSingleLine(method, "method")
        validateSingleLine(pathAndQuery, "pathAndQuery")
        validateSingleLine(nonce, "nonce")
        validateSingleLine(bodySha256Hex, "bodySha256Hex")
        if (method.isBlank()) {
            throw KothlessException.EncodingException("HTTP method cannot be blank.")
        }
        if (nonce.isBlank()) {
            throw KothlessException.EncodingException("Request nonce cannot be blank.")
        }
        if (bodySha256Hex.length != 64 || !bodySha256Hex.all(::isHexDigit)) {
            throw KothlessException.EncodingException(
                "bodySha256Hex must be a 64-character hex SHA-256 digest.",
            )
        }
    }

    /**
     * Canonical newline-delimited signing string shared identically by client and server verifier:
     * `METHOD\nPATH_AND_QUERY\nTIMESTAMP\nNONCE\nBODY_SHA256_HEX`
     */
    public fun canonicalString(): String = buildString {
        append(method.uppercase())
        append('\n')
        append(pathAndQuery)
        append('\n')
        append(timestampEpochSeconds)
        append('\n')
        append(nonce)
        append('\n')
        append(bodySha256Hex.lowercase())
    }

    public fun canonicalBytes(): ByteArray = canonicalString().encodeToByteArray()

    public companion object {
        /** SHA-256 hex digest of an empty body (`e3b0c442...`). */
        public const val EMPTY_SHA256_HEX: String =
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"

        private fun validateSingleLine(value: String, field: String) {
            if ('\n' in value || '\r' in value) {
                throw KothlessException.EncodingException(
                    "Field '$field' cannot contain CR or LF characters.",
                )
            }
        }

        private fun isHexDigit(c: Char): Boolean =
            c in '0'..'9' || c in 'a'..'f' || c in 'A'..'F'
    }
}

/**
 * Signed request metadata produced by [RequestSigner].
 */
public data class SignedRequest(
    public val keyId: KeyId,
    public val timestampEpochSeconds: Long,
    public val nonce: String,
    public val signature: SignatureBytes,
)

/**
 * Signs canonical HTTP requests using a hardware-bound key in [DeviceKeyStore].
 */
public class RequestSigner(
    private val keyStore: DeviceKeyStore,
) {
    public suspend fun sign(keyId: KeyId, request: RequestToSign): SignedRequest {
        val sig = keyStore.sign(keyId, request.canonicalBytes())
        return SignedRequest(
            keyId = keyId,
            timestampEpochSeconds = request.timestampEpochSeconds,
            nonce = request.nonce,
            signature = sig,
        )
    }
}
