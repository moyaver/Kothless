package io.yavero.kothless.ktor

import com.sun.net.httpserver.HttpServer
import io.ktor.client.HttpClient
import io.ktor.client.engine.cio.CIO
import io.ktor.client.request.get
import io.ktor.client.request.header
import io.ktor.client.request.post
import io.ktor.client.request.setBody
import io.ktor.client.statement.bodyAsText
import io.ktor.http.HttpHeaders
import io.ktor.http.HttpStatusCode
import io.yavero.kothless.HardwarePolicy
import io.yavero.kothless.InMemorySoftwareDeviceKeyStore
import io.yavero.kothless.JvmSignatureVerifier
import io.yavero.kothless.KeyConfig
import io.yavero.kothless.KeyId
import io.yavero.kothless.dpop.DpopProofVerifier
import io.yavero.kothless.dpop.DpopVerificationPolicy
import io.yavero.kothless.dpop.DpopVerificationResult
import kotlinx.coroutines.test.runTest
import java.net.InetSocketAddress
import java.util.Collections
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicReference
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue

class KothlessDpopHttpEndToEndTest {

    @Test
    fun fullRfc9449HttpFlowWithNonceChallengeRetryRotationReplayAndKeyBinding() = runTest {
        val clientStore = InMemorySoftwareDeviceKeyStore()
        val attackerStore = InMemorySoftwareDeviceKeyStore()
        val clientKeyId = KeyId("client-device-1")
        val attackerKeyId = KeyId("attacker-device-1")

        val clientKey = clientStore.generateKey(
            clientKeyId,
            KeyConfig(hardwarePolicy = HardwarePolicy.ALLOW_SOFTWARE_FALLBACK),
        )
        attackerStore.generateKey(
            attackerKeyId,
            KeyConfig(hardwarePolicy = HardwarePolicy.ALLOW_SOFTWARE_FALLBACK),
        )

        val expectedAccessToken = "access-token-bound-to-client"
        val expectedJkt = clientKey.publicKey.jwkThumbprint()
        val currentNonce = AtomicReference("srv-nonce-1")
        val usedJtis = Collections.synchronizedSet(mutableSetOf<String>())
        val capturedProofs = Collections.synchronizedList(mutableListOf<String>())
        val requestCount = AtomicInteger(0)
        val verifier = DpopProofVerifier(JvmSignatureVerifier())

        val server = HttpServer.create(InetSocketAddress("127.0.0.1", 0), 0)
        val baseUrl = "http://127.0.0.1:${server.address.port}"

        server.createContext("/") { exchange ->
            requestCount.incrementAndGet()
            val method = exchange.requestMethod
            val rawUri = "$baseUrl${exchange.requestURI}"
            val authHeader = exchange.requestHeaders.getFirst("Authorization")
            val dpopJwt = exchange.requestHeaders.getFirst("DPoP")
            val reqBody = exchange.requestBody.readBytes().decodeToString()

            fun reply(status: Int, body: String, withNonce: Boolean = false) {
                if (withNonce) {
                    exchange.responseHeaders.add("DPoP-Nonce", currentNonce.get())
                }
                val bytes = body.encodeToByteArray()
                exchange.sendResponseHeaders(status, bytes.size.toLong())
                exchange.responseBody.use { it.write(bytes) }
            }

            val presentedToken = authHeader?.removePrefix("DPoP ")?.takeIf { authHeader.startsWith("DPoP ") }
            if (presentedToken == null || (presentedToken != expectedAccessToken && presentedToken != "other-valid-token")) {
                reply(401, "INVALID_TOKEN", withNonce = true)
                return@createContext
            }
            if (dpopJwt == null) {
                reply(401, "MISSING_DPOP", withNonce = true)
                return@createContext
            }

            capturedProofs.add(dpopJwt)
            val result = verifier.verify(
                dpopJwt,
                DpopVerificationPolicy(
                    expectedHttpMethod = method,
                    expectedHttpTargetUri = rawUri,
                    expectedAccessToken = presentedToken,
                    expectedNonce = currentNonce.get(),
                    expectedJkt = expectedJkt,
                    isJtiFresh = { usedJtis.add(it) },
                ),
            )

            when (result) {
                is DpopVerificationResult.Valid ->
                    reply(200, "OK:${result.htm}:${result.htu}:${result.jti}:$reqBody")
                is DpopVerificationResult.Invalid ->
                    reply(401, result.reason.name, withNonce = true)
            }
        }
        server.start()

        val client = HttpClient(CIO) {
            install(KothlessDpop) {
                keyStore = clientStore
                keyId = clientKeyId
            }
        }
        val attackerClient = HttpClient(CIO) {
            install(KothlessDpop) {
                keyStore = attackerStore
                keyId = attackerKeyId
            }
        }
        val rawClient = HttpClient(CIO)

        try {
            // 1. Cold start: hits 401 + DPoP-Nonce: srv-nonce-1, plugin auto-retries with fresh jti + nonce -> 200 OK
            val postResp = client.post("$baseUrl/v1/transfers?dryRun=true") {
                header(HttpHeaders.Authorization, "DPoP $expectedAccessToken")
                setBody("""{"amount":500}""")
            }
            assertEquals(HttpStatusCode.OK, postResp.status)
            val postText = postResp.bodyAsText()
            assertTrue(postText.startsWith("OK:POST:$baseUrl/v1/transfers:"), "Unexpected body: $postText")
            assertTrue(postText.endsWith("{\"amount\":500}"), "POST body lost on retry: $postText")
            assertEquals(2, requestCount.get(), "Expected initial challenge + 1 automatic retry")
            assertEquals(2, capturedProofs.size)

            // 2. Cached nonce: second request succeeds in a single round trip
            val getResp = client.get("$baseUrl/v1/balances") {
                header(HttpHeaders.Authorization, "DPoP $expectedAccessToken")
            }
            assertEquals(HttpStatusCode.OK, getResp.status)
            assertEquals(3, requestCount.get(), "Expected single round trip using cached nonce")

            // 3. Server rotates nonce -> plugin detects new DPoP-Nonce on 401 and retries transparently
            currentNonce.set("srv-nonce-2")
            val rotatedResp = client.get("$baseUrl/v1/balances") {
                header(HttpHeaders.Authorization, "DPoP $expectedAccessToken")
            }
            assertEquals(HttpStatusCode.OK, rotatedResp.status)
            assertEquals(5, requestCount.get())

            // 4. Replay attack blocked: replaying the last valid DPoP header must fail with REPLAYED_JTI
            val lastValidJwt = capturedProofs.last()
            val replayResp = rawClient.get("$baseUrl/v1/balances") {
                header(HttpHeaders.Authorization, "DPoP $expectedAccessToken")
                header("DPoP", lastValidJwt)
            }
            assertEquals(HttpStatusCode.Unauthorized, replayResp.status)
            assertEquals("REPLAYED_JTI", replayResp.bodyAsText())

            // 5. Stolen token used with wrong device key -> rejected with JKT_MISMATCH
            val stolenResp = attackerClient.get("$baseUrl/v1/balances") {
                header(HttpHeaders.Authorization, "DPoP $expectedAccessToken")
            }
            assertEquals(HttpStatusCode.Unauthorized, stolenResp.status)
            assertEquals("JKT_MISMATCH", stolenResp.bodyAsText())

            // 6. Token swap / tampered access token (ath mismatch) -> rejected with ATH_MISMATCH
            val freshProof = io.yavero.kothless.dpop.DpopProofGenerator(clientStore).generate(
                clientKeyId,
                io.yavero.kothless.dpop.DpopProofRequest(
                    httpMethod = "GET",
                    httpTargetUri = "$baseUrl/v1/balances",
                    accessToken = expectedAccessToken,
                    nonce = currentNonce.get(),
                ),
            )
            val athMismatchResp = rawClient.get("$baseUrl/v1/balances") {
                header(HttpHeaders.Authorization, "DPoP other-valid-token")
                header("DPoP", freshProof.jwt)
            }
            assertEquals(HttpStatusCode.Unauthorized, athMismatchResp.status)
            assertEquals("ATH_MISMATCH", athMismatchResp.bodyAsText())
        } finally {
            client.close()
            attackerClient.close()
            rawClient.close()
            server.stop(0)
        }
    }
}
