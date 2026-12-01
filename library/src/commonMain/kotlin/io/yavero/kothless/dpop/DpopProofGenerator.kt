package io.yavero.kothless.dpop

import io.yavero.kothless.DeviceKeyStore
import io.yavero.kothless.KeyId
import io.yavero.kothless.KothlessException
import io.yavero.kothless.crypto.EcP256Codec
import io.yavero.kothless.crypto.Sha256
import io.yavero.kothless.crypto.currentEpochSeconds
import io.yavero.kothless.crypto.generateRandomBase64Url

/**
 * Parameters for creating an RFC 9449 DPoP proof JWT.
 */
public data class DpopProofRequest(
    public val httpMethod: String,
    public val httpTargetUri: String,
    public val accessToken: String? = null,
    public val nonce: String? = null,
    public val issuedAtEpochSeconds: Long? = null,
    public val jti: String? = null,
) {
    init {
        if (httpMethod.isBlank() || httpMethod.any { it.isWhitespace() || it.code < 0x20 }) {
            throw KothlessException.EncodingException("Invalid HTTP method '$httpMethod'.")
        }
        if (accessToken != null && accessToken.isEmpty()) {
            throw KothlessException.EncodingException("accessToken, when provided, cannot be empty.")
        }
        if (nonce != null && nonce.isEmpty()) {
            throw KothlessException.EncodingException("nonce, when provided, cannot be empty.")
        }
        if (jti != null && jti.isBlank()) {
            throw KothlessException.EncodingException("jti, when provided, cannot be blank.")
        }
    }
}

/**
 * Generated RFC 9449 `dpop+jwt` proof and its normalized claim values.
 */
public data class DpopProof(
    public val jwt: String,
    public val jti: String,
    public val htm: String,
    public val htu: String,
    public val iat: Long,
    public val ath: String?,
    public val nonce: String?,
    public val jkt: String,
)

/**
 * Generates RFC 9449 Demonstrating Proof-of-Possession (`dpop+jwt`) proofs signed directly by
 * a hardware-bound ECDSA P-256 key (`ES256`) in [DeviceKeyStore].
 */
public class DpopProofGenerator(
    private val keyStore: DeviceKeyStore,
    private val clockEpochSeconds: () -> Long = ::currentEpochSeconds,
    private val jtiProvider: () -> String = { generateRandomBase64Url(16) },
) {
    /**
     * Generates and signs a fresh RFC 9449 DPoP proof JWT using the key identified by [keyId].
     *
     * Throws [KothlessException.KeyNotFound] if [keyId] does not exist.
     */
    public suspend fun generate(keyId: KeyId, request: DpopProofRequest): DpopProof {
        val publicKey = keyStore.getPublicKey(keyId)
            ?: throw KothlessException.KeyNotFound(keyId)

        val htm = request.httpMethod.trim().uppercase()
        val htu = DpopUri.normalizeHtu(request.httpTargetUri)
        val iat = request.issuedAtEpochSeconds ?: clockEpochSeconds()
        val jti = request.jti ?: jtiProvider()
        val ath = request.accessToken?.let { Sha256.base64Url(it.encodeToByteArray()) }
        val jkt = publicKey.jwkThumbprint()

        val headerJson = """{"typ":"dpop+jwt","alg":"ES256","jwk":${publicKey.toJwkJson()}}"""
        val payloadJson = buildString {
            append('{')
            append("\"jti\":").append(DpopJson.escapeString(jti))
            append(",\"htm\":").append(DpopJson.escapeString(htm))
            append(",\"htu\":").append(DpopJson.escapeString(htu))
            append(",\"iat\":").append(iat)
            if (ath != null) {
                append(",\"ath\":").append(DpopJson.escapeString(ath))
            }
            if (request.nonce != null) {
                append(",\"nonce\":").append(DpopJson.escapeString(request.nonce))
            }
            append('}')
        }

        val headerB64 = EcP256Codec.encodeBase64Url(headerJson.encodeToByteArray())
        val payloadB64 = EcP256Codec.encodeBase64Url(payloadJson.encodeToByteArray())
        val signingInput = "$headerB64.$payloadB64"
        val signature = keyStore.sign(keyId, signingInput.encodeToByteArray())
        val jwt = "$signingInput.${signature.p1363Base64Url()}"

        return DpopProof(
            jwt = jwt,
            jti = jti,
            htm = htm,
            htu = htu,
            iat = iat,
            ath = ath,
            nonce = request.nonce,
            jkt = jkt,
        )
    }
}
