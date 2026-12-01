package io.yavero.kothless.dpop

import io.yavero.kothless.HardwarePolicy
import io.yavero.kothless.InMemorySoftwareDeviceKeyStore
import io.yavero.kothless.JvmSignatureVerifier
import io.yavero.kothless.KeyConfig
import io.yavero.kothless.KeyId
import io.yavero.kothless.crypto.EcP256Codec
import io.yavero.kothless.crypto.Sha256
import kotlinx.coroutines.test.runTest
import java.security.MessageDigest
import kotlin.io.encoding.Base64
import kotlin.io.encoding.ExperimentalEncodingApi
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertIs

@OptIn(ExperimentalEncodingApi::class)
class DpopEndToEndTest {
    private val keyStore = InMemorySoftwareDeviceKeyStore()
    private val verifier = DpopProofVerifier(JvmSignatureVerifier())
    private val softwareConfig = KeyConfig(hardwarePolicy = HardwarePolicy.ALLOW_SOFTWARE_FALLBACK)

    @Test
    fun sha256AndRfc7638ThumbprintMatchJdkMessageDigest() = runTest {
        val sample = "kothless-dpop-vector-123".encodeToByteArray()
        val jdkSha = MessageDigest.getInstance("SHA-256").digest(sample)
        assertEquals(jdkSha.toList(), Sha256.digest(sample).toList())

        val generated = keyStore.generateKey(KeyId("jkt-check"), softwareConfig)
        val expectedJkt = Base64.UrlSafe.withPadding(Base64.PaddingOption.ABSENT).encode(
            MessageDigest.getInstance("SHA-256").digest(generated.publicKey.toJwkJson().encodeToByteArray()),
        )
        assertEquals(expectedJkt, generated.publicKey.jwkThumbprint())
    }

    @Test
    fun generatesAndVerifiesRfc9449ProofEndToEnd() = runTest {
        val keyId = KeyId("dpop-main")
        val generated = keyStore.generateKey(keyId, softwareConfig)
        val now = 1_796_200_000L
        val generator = DpopProofGenerator(
            keyStore = keyStore,
            clockEpochSeconds = { now },
        )

        val proof = generator.generate(
            keyId,
            DpopProofRequest(
                httpMethod = "post",
                httpTargetUri = "HTTPS://API.YAVERO.IO:443/v1/Transfers?dryRun=true#frag",
                accessToken = "eyJhbGciOiJFUzI1NiJ9.access.token",
                nonce = "server-nonce-42",
            ),
        )

        // htu strips query & fragment, lowercases scheme + authority, keeps path case
        assertEquals("https://api.yavero.io:443/v1/Transfers", proof.htu)
        assertEquals("POST", proof.htm)
        assertEquals(generated.publicKey.jwkThumbprint(), proof.jkt)

        val seenJtis = mutableSetOf<String>()
        val result = verifier.verify(
            proof.jwt,
            DpopVerificationPolicy(
                expectedHttpMethod = "POST",
                expectedHttpTargetUri = "https://api.yavero.io:443/v1/Transfers?ignored=1",
                nowEpochSeconds = now + 5,
                maxClockSkewSeconds = 60,
                expectedAccessToken = "eyJhbGciOiJFUzI1NiJ9.access.token",
                expectedNonce = "server-nonce-42",
                expectedJkt = generated.publicKey.jwkThumbprint(),
                isJtiFresh = { seenJtis.add(it) },
            ),
        )

        val valid = assertIs<DpopVerificationResult.Valid>(result)
        assertEquals(generated.publicKey, valid.publicKey)
        assertEquals(proof.jti, valid.jti)
        assertEquals("server-nonce-42", valid.nonce)
    }

    @Test
    fun enforcesAllRfc9449RejectionPaths() = runTest {
        val keyId = KeyId("dpop-rejections")
        val generated = keyStore.generateKey(keyId, softwareConfig)
        val now = 1_796_200_000L
        val generator = DpopProofGenerator(keyStore = keyStore, clockEpochSeconds = { now })

        val token = "tok-abc"
        val proof = generator.generate(
            keyId,
            DpopProofRequest(
                httpMethod = "GET",
                httpTargetUri = "https://api.example.com/accounts",
                accessToken = token,
                nonce = "nonce-1",
            ),
        )

        fun verifyWith(
            jwt: String = proof.jwt,
            method: String = "GET",
            uri: String = "https://api.example.com/accounts",
            checkNow: Long = now,
            expectedToken: String? = token,
            expectedNonce: String? = "nonce-1",
            expectedJkt: String? = generated.publicKey.jwkThumbprint(),
            isJtiFresh: (String) -> Boolean = { true },
        ): DpopRejectionReason {
            val res = verifier.verify(
                jwt,
                DpopVerificationPolicy(
                    expectedHttpMethod = method,
                    expectedHttpTargetUri = uri,
                    nowEpochSeconds = checkNow,
                    maxClockSkewSeconds = 30,
                    expectedAccessToken = expectedToken,
                    expectedNonce = expectedNonce,
                    expectedJkt = expectedJkt,
                    isJtiFresh = isJtiFresh,
                ),
            )
            return assertIs<DpopVerificationResult.Invalid>(res).reason
        }

        assertEquals(DpopRejectionReason.METHOD_MISMATCH, verifyWith(method = "DELETE"))
        assertEquals(DpopRejectionReason.URI_MISMATCH, verifyWith(uri = "https://api.example.com/other"))
        assertEquals(DpopRejectionReason.CLOCK_SKEW_EXCEEDED, verifyWith(checkNow = now + 31))
        assertEquals(DpopRejectionReason.CLOCK_SKEW_EXCEEDED, verifyWith(checkNow = now - 31))
        assertEquals(DpopRejectionReason.ATH_MISMATCH, verifyWith(expectedToken = "wrong-token"))
        assertEquals(DpopRejectionReason.NONCE_MISMATCH, verifyWith(expectedNonce = "nonce-2"))
        assertEquals(DpopRejectionReason.JKT_MISMATCH, verifyWith(expectedJkt = "different-thumbprint"))
        assertEquals(DpopRejectionReason.REPLAYED_JTI, verifyWith(isJtiFresh = { false }))

        // Missing ath when access token expected
        val noAthProof = generator.generate(
            keyId,
            DpopProofRequest(httpMethod = "GET", httpTargetUri = "https://api.example.com/accounts"),
        )
        assertEquals(
            DpopRejectionReason.MISSING_ATH,
            verifyWith(jwt = noAthProof.jwt, expectedNonce = null),
        )

        // Tampered payload fails signature verification
        val parts = proof.jwt.split('.')
        val tamperedPayload = EcP256Codec.encodeBase64Url(
            """{"jti":"evil","htm":"GET","htu":"https://api.example.com/accounts","iat":$now}"""
                .encodeToByteArray(),
        )
        assertEquals(
            DpopRejectionReason.INVALID_SIGNATURE,
            verifyWith(jwt = "${parts[0]}.$tamperedPayload.${parts[2]}"),
        )

        // Private key parameter "d" inside header jwk must be rejected
        val jwkWithD = """{"typ":"dpop+jwt","alg":"ES256","jwk":{"crv":"P-256","kty":"EC","x":"a","y":"b","d":"secret"}}"""
        val badHeaderB64 = EcP256Codec.encodeBase64Url(jwkWithD.encodeToByteArray())
        assertEquals(
            DpopRejectionReason.PRIVATE_KEY_EXPOSED,
            verifyWith(jwt = "$badHeaderB64.${parts[1]}.${parts[2]}"),
        )

        // Wrong typ / alg
        val wrongTypB64 = EcP256Codec.encodeBase64Url(
            """{"typ":"JWT","alg":"ES256","jwk":${generated.publicKey.toJwkJson()}}""".encodeToByteArray(),
        )
        assertEquals(
            DpopRejectionReason.INVALID_HEADER,
            verifyWith(jwt = "$wrongTypB64.${parts[1]}.${parts[2]}"),
        )
        val wrongAlgB64 = EcP256Codec.encodeBase64Url(
            """{"typ":"dpop+jwt","alg":"RS256","jwk":${generated.publicKey.toJwkJson()}}""".encodeToByteArray(),
        )
        assertEquals(
            DpopRejectionReason.UNSUPPORTED_ALGORITHM,
            verifyWith(jwt = "$wrongAlgB64.${parts[1]}.${parts[2]}"),
        )
        assertEquals(DpopRejectionReason.MALFORMED_JWT, verifyWith(jwt = "only.two"))
    }
}
