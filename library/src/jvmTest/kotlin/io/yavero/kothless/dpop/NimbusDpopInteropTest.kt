package io.yavero.kothless.dpop

import com.nimbusds.jose.JOSEObjectType
import com.nimbusds.jose.JWSAlgorithm
import com.nimbusds.jose.JWSHeader
import com.nimbusds.jose.crypto.ECDSASigner
import com.nimbusds.jose.crypto.ECDSAVerifier
import com.nimbusds.jose.jwk.Curve
import com.nimbusds.jose.jwk.ECKey
import com.nimbusds.jose.jwk.gen.ECKeyGenerator
import com.nimbusds.jwt.JWTClaimsSet
import com.nimbusds.jwt.SignedJWT
import io.yavero.kothless.HardwarePolicy
import io.yavero.kothless.InMemorySoftwareDeviceKeyStore
import io.yavero.kothless.JvmSignatureVerifier
import io.yavero.kothless.KeyConfig
import io.yavero.kothless.KeyId
import io.yavero.kothless.crypto.Sha256
import kotlinx.coroutines.test.runTest
import java.util.Date
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertNotNull
import kotlin.test.assertTrue

/**
 * Bidirectional interoperability tests against Nimbus JOSE+JWT (independent RFC 9449 / RFC 7638 / RFC 7515 implementation).
 */
class NimbusDpopInteropTest {

    @Test
    fun kothlessGeneratedDpopProofAndThumbprintVerifyWithNimbus() = runTest {
        val keyStore = InMemorySoftwareDeviceKeyStore()
        val keyId = KeyId("nimbus-interop-1")
        val generated = keyStore.generateKey(
            keyId,
            KeyConfig(hardwarePolicy = HardwarePolicy.ALLOW_SOFTWARE_FALLBACK),
        )

        val now = 1_796_250_000L
        val accessToken = "eyJhbGciOiJFUzI1NiJ9.nimbus-token-check"
        val generator = DpopProofGenerator(keyStore, clockEpochSeconds = { now })

        val proof = generator.generate(
            keyId,
            DpopProofRequest(
                httpMethod = "POST",
                httpTargetUri = "https://api.yavero.io/v1/transfers?dryRun=true#top",
                accessToken = accessToken,
                nonce = "nimbus-nonce-99",
            ),
        )

        val parsed = SignedJWT.parse(proof.jwt)
        assertEquals("dpop+jwt", parsed.header.type.toString())
        assertEquals(JWSAlgorithm.ES256, parsed.header.algorithm)

        val jwk = assertIs<ECKey>(parsed.header.jwk)
        assertEquals(Curve.P_256, jwk.curve)
        assertFalse(jwk.isPrivate)
        assertEquals(generated.publicKey.jwkThumbprint(), jwk.computeThumbprint().toString())
        assertEquals(proof.jkt, jwk.computeThumbprint().toString())

        assertTrue(parsed.verify(ECDSAVerifier(jwk)))

        val claims = parsed.jwtClaimsSet
        assertEquals(proof.jti, claims.jwtid)
        assertEquals("POST", claims.getStringClaim("htm"))
        assertEquals("https://api.yavero.io/v1/transfers", claims.getStringClaim("htu"))
        assertEquals(now, claims.issueTime.time / 1000L)
        assertEquals(Sha256.base64Url(accessToken.encodeToByteArray()), claims.getStringClaim("ath"))
        assertEquals("nimbus-nonce-99", claims.getStringClaim("nonce"))
        assertNotNull(claims.getStringClaim("ath"))
    }

    @Test
    fun nimbusGeneratedDpopProofVerifiesWithKothless() {
        val nimbusKey: ECKey = ECKeyGenerator(Curve.P_256).generate()
        val now = 1_796_250_100L
        val accessToken = "server-issued-dpop-access-token"
        val ath = Sha256.base64Url(accessToken.encodeToByteArray())

        val header = JWSHeader.Builder(JWSAlgorithm.ES256)
            .type(JOSEObjectType("dpop+jwt"))
            .jwk(nimbusKey.toPublicJWK())
            .build()

        val claims = JWTClaimsSet.Builder()
            .jwtID("nimbus-jti-777")
            .issueTime(Date(now * 1000L))
            .claim("htm", "GET")
            .claim("htu", "https://api.yavero.io/v1/balances")
            .claim("ath", ath)
            .claim("nonce", "srv-nonce-777")
            .build()

        val signedJwt = SignedJWT(header, claims)
        signedJwt.sign(ECDSASigner(nimbusKey))

        val verifier = DpopProofVerifier(JvmSignatureVerifier())
        val result = verifier.verify(
            signedJwt.serialize(),
            DpopVerificationPolicy(
                expectedHttpMethod = "GET",
                expectedHttpTargetUri = "https://api.yavero.io/v1/balances?currency=USD",
                nowEpochSeconds = now + 2,
                expectedAccessToken = accessToken,
                expectedNonce = "srv-nonce-777",
                expectedJkt = nimbusKey.computeThumbprint().toString(),
            ),
        )

        val valid = assertIs<DpopVerificationResult.Valid>(result)
        assertEquals(nimbusKey.computeThumbprint().toString(), valid.jkt)
        assertEquals("nimbus-jti-777", valid.jti)
        assertEquals("GET", valid.htm)
        assertEquals("https://api.yavero.io/v1/balances", valid.htu)
        assertEquals(ath, valid.ath)
        assertEquals("srv-nonce-777", valid.nonce)
    }
}
