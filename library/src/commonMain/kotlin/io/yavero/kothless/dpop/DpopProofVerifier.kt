package io.yavero.kothless.dpop

import io.yavero.kothless.KothlessException
import io.yavero.kothless.PublicKeyMaterial
import io.yavero.kothless.SignatureBytes
import io.yavero.kothless.SignatureVerifier
import io.yavero.kothless.crypto.EcP256Codec
import io.yavero.kothless.crypto.Sha256
import io.yavero.kothless.crypto.currentEpochSeconds
import kotlin.math.abs

/**
 * Server/verifier policy describing what a valid RFC 9449 DPoP proof must satisfy for a request.
 */
public data class DpopVerificationPolicy(
    public val expectedHttpMethod: String,
    public val expectedHttpTargetUri: String,
    public val nowEpochSeconds: Long = currentEpochSeconds(),
    public val maxClockSkewSeconds: Long = 60L,
    public val expectedAccessToken: String? = null,
    public val expectedNonce: String? = null,
    public val expectedJkt: String? = null,
    public val isJtiFresh: (String) -> Boolean = { true },
)

/**
 * Specific RFC 9449 validation failure codes returned in [DpopVerificationResult.Invalid].
 */
public enum class DpopRejectionReason {
    MALFORMED_JWT,
    INVALID_HEADER,
    UNSUPPORTED_ALGORITHM,
    INVALID_JWK,
    PRIVATE_KEY_EXPOSED,
    INVALID_SIGNATURE,
    INVALID_CLAIMS,
    METHOD_MISMATCH,
    URI_MISMATCH,
    CLOCK_SKEW_EXCEEDED,
    MISSING_ATH,
    ATH_MISMATCH,
    NONCE_MISMATCH,
    JKT_MISMATCH,
    REPLAYED_JTI,
}

/**
 * Outcome of [DpopProofVerifier.verify].
 */
public sealed class DpopVerificationResult {
    public data class Valid(
        public val publicKey: PublicKeyMaterial,
        public val jkt: String,
        public val jti: String,
        public val htm: String,
        public val htu: String,
        public val iat: Long,
        public val ath: String?,
        public val nonce: String?,
    ) : DpopVerificationResult()

    public data class Invalid(
        public val reason: DpopRejectionReason,
        public val message: String,
    ) : DpopVerificationResult()
}

/**
 * Validates RFC 9449 DPoP (`dpop+jwt`, `ES256`) proof headers against a [DpopVerificationPolicy]
 * using any platform [SignatureVerifier] (such as `JvmSignatureVerifier`, `AndroidSignatureVerifier`,
 * or `IosSignatureVerifier`).
 */
public class DpopProofVerifier(
    private val signatureVerifier: SignatureVerifier,
) {
    /**
     * Verifies [dpopJwt] strictly per RFC 9449 Section 4.3.
     */
    public fun verify(dpopJwt: String, policy: DpopVerificationPolicy): DpopVerificationResult {
        val parts = dpopJwt.split('.')
        if (parts.size != 3 || parts.any { it.isEmpty() }) {
            return DpopVerificationResult.Invalid(
                DpopRejectionReason.MALFORMED_JWT,
                "DPoP JWT must consist of exactly 3 non-empty base64url segments.",
            )
        }

        val headerMap = try {
            val headerBytes = EcP256Codec.decodeBase64Url(parts[0])
            DpopJson.parseObject(headerBytes.decodeToString())
        } catch (e: KothlessException) {
            return DpopVerificationResult.Invalid(
                DpopRejectionReason.INVALID_HEADER,
                "Failed to parse DPoP JWT header: ${e.message}",
            )
        }

        val typ = (headerMap["typ"] as? JsonVal.Str)?.value
        if (!typ.equals("dpop+jwt", ignoreCase = true)) {
            return DpopVerificationResult.Invalid(
                DpopRejectionReason.INVALID_HEADER,
                "Expected JWT typ 'dpop+jwt', got '$typ'.",
            )
        }

        val alg = (headerMap["alg"] as? JsonVal.Str)?.value
        if (alg != "ES256") {
            return DpopVerificationResult.Invalid(
                DpopRejectionReason.UNSUPPORTED_ALGORITHM,
                "Expected DPoP alg 'ES256', got '$alg'.",
            )
        }

        val jwkObj = (headerMap["jwk"] as? JsonVal.Obj)?.entries
            ?: return DpopVerificationResult.Invalid(
                DpopRejectionReason.INVALID_JWK,
                "DPoP header is missing 'jwk' object.",
            )

        if (jwkObj.containsKey("d")) {
            return DpopVerificationResult.Invalid(
                DpopRejectionReason.PRIVATE_KEY_EXPOSED,
                "DPoP header 'jwk' must not contain a private key parameter ('d').",
            )
        }

        val kty = (jwkObj["kty"] as? JsonVal.Str)?.value
        val crv = (jwkObj["crv"] as? JsonVal.Str)?.value
        val x = (jwkObj["x"] as? JsonVal.Str)?.value
        val y = (jwkObj["y"] as? JsonVal.Str)?.value
        if (kty != "EC" || crv != "P-256" || x == null || y == null) {
            return DpopVerificationResult.Invalid(
                DpopRejectionReason.INVALID_JWK,
                "DPoP 'jwk' must be an EC P-256 public key with x and y coordinates.",
            )
        }

        val publicKey = try {
            PublicKeyMaterial.fromJwkCoordinates(x, y)
        } catch (e: KothlessException) {
            return DpopVerificationResult.Invalid(
                DpopRejectionReason.INVALID_JWK,
                "Invalid EC P-256 JWK coordinates: ${e.message}",
            )
        }

        val sigBytes = try {
            SignatureBytes.fromP1363Base64Url(parts[2])
        } catch (e: KothlessException) {
            return DpopVerificationResult.Invalid(
                DpopRejectionReason.INVALID_SIGNATURE,
                "Invalid ES256 signature encoding: ${e.message}",
            )
        }

        val signingInput = "${parts[0]}.${parts[1]}".encodeToByteArray()
        if (!signatureVerifier.verify(publicKey, signingInput, sigBytes)) {
            return DpopVerificationResult.Invalid(
                DpopRejectionReason.INVALID_SIGNATURE,
                "DPoP JWT signature verification failed.",
            )
        }

        val claims = try {
            val payloadBytes = EcP256Codec.decodeBase64Url(parts[1])
            DpopJson.parseObject(payloadBytes.decodeToString())
        } catch (e: KothlessException) {
            return DpopVerificationResult.Invalid(
                DpopRejectionReason.INVALID_CLAIMS,
                "Failed to parse DPoP JWT payload: ${e.message}",
            )
        }

        val jti = (claims["jti"] as? JsonVal.Str)?.value
        val htm = (claims["htm"] as? JsonVal.Str)?.value
        val htu = (claims["htu"] as? JsonVal.Str)?.value
        val iat = (claims["iat"] as? JsonVal.Num)?.value
        if (jti.isNullOrBlank() || htm.isNullOrBlank() || htu.isNullOrBlank() || iat == null) {
            return DpopVerificationResult.Invalid(
                DpopRejectionReason.INVALID_CLAIMS,
                "DPoP payload must include valid jti, htm, htu, and iat claims.",
            )
        }

        val expectedMethod = policy.expectedHttpMethod.trim().uppercase()
        if (htm.uppercase() != expectedMethod) {
            return DpopVerificationResult.Invalid(
                DpopRejectionReason.METHOD_MISMATCH,
                "Expected htm '$expectedMethod', got '$htm'.",
            )
        }

        val expectedUri = try {
            DpopUri.normalizeHtu(policy.expectedHttpTargetUri)
        } catch (e: KothlessException) {
            return DpopVerificationResult.Invalid(
                DpopRejectionReason.URI_MISMATCH,
                "Invalid expected URI: ${e.message}",
            )
        }
        val actualUri = try {
            DpopUri.normalizeHtu(htu)
        } catch (_: KothlessException) {
            return DpopVerificationResult.Invalid(
                DpopRejectionReason.URI_MISMATCH,
                "Malformed htu claim '$htu'.",
            )
        }
        if (htu != actualUri || actualUri != expectedUri) {
            return DpopVerificationResult.Invalid(
                DpopRejectionReason.URI_MISMATCH,
                "Expected htu '$expectedUri', got '$htu'.",
            )
        }

        if (abs(policy.nowEpochSeconds - iat) > policy.maxClockSkewSeconds) {
            return DpopVerificationResult.Invalid(
                DpopRejectionReason.CLOCK_SKEW_EXCEEDED,
                "DPoP iat ($iat) is outside allowed +/-${policy.maxClockSkewSeconds}s window (now=${policy.nowEpochSeconds}).",
            )
        }

        val ath = when (val athVal = claims["ath"]) {
            null -> null
            is JsonVal.Str -> athVal.value
            else -> return DpopVerificationResult.Invalid(
                DpopRejectionReason.INVALID_CLAIMS,
                "DPoP ath claim must be a string.",
            )
        }

        if (policy.expectedAccessToken != null) {
            if (ath == null) {
                return DpopVerificationResult.Invalid(
                    DpopRejectionReason.MISSING_ATH,
                    "DPoP proof is missing required 'ath' claim for bound access token.",
                )
            }
            val expectedAth = Sha256.base64Url(policy.expectedAccessToken.encodeToByteArray())
            if (!Sha256.constantTimeEquals(ath, expectedAth)) {
                return DpopVerificationResult.Invalid(
                    DpopRejectionReason.ATH_MISMATCH,
                    "DPoP 'ath' claim does not match the presented access token.",
                )
            }
        }

        val nonce = when (val nonceVal = claims["nonce"]) {
            null -> null
            is JsonVal.Str -> nonceVal.value
            else -> return DpopVerificationResult.Invalid(
                DpopRejectionReason.INVALID_CLAIMS,
                "DPoP nonce claim must be a string.",
            )
        }

        if (policy.expectedNonce != null) {
            if (nonce == null || !Sha256.constantTimeEquals(nonce, policy.expectedNonce)) {
                return DpopVerificationResult.Invalid(
                    DpopRejectionReason.NONCE_MISMATCH,
                    "DPoP 'nonce' claim does not match the server-issued nonce.",
                )
            }
        }

        val jkt = publicKey.jwkThumbprint()
        if (policy.expectedJkt != null && !Sha256.constantTimeEquals(jkt, policy.expectedJkt)) {
            return DpopVerificationResult.Invalid(
                DpopRejectionReason.JKT_MISMATCH,
                "DPoP key thumbprint does not match the token's cnf.jkt binding.",
            )
        }

        if (!policy.isJtiFresh(jti)) {
            return DpopVerificationResult.Invalid(
                DpopRejectionReason.REPLAYED_JTI,
                "DPoP jti '$jti' has already been used.",
            )
        }

        return DpopVerificationResult.Valid(
            publicKey = publicKey,
            jkt = jkt,
            jti = jti,
            htm = htm,
            htu = actualUri,
            iat = iat,
            ath = ath,
            nonce = nonce,
        )
    }
}
