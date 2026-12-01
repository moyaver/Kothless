package io.yavero.kothless.ktor

import io.ktor.client.plugins.api.ClientPlugin
import io.ktor.client.plugins.api.Send
import io.ktor.client.plugins.api.createClientPlugin
import io.ktor.client.request.HttpRequestBuilder
import io.ktor.client.request.takeFrom
import io.ktor.http.HttpHeaders
import io.ktor.http.HttpStatusCode
import io.yavero.kothless.DeviceKeyStore
import io.yavero.kothless.KeyId
import io.yavero.kothless.crypto.currentEpochSeconds
import io.yavero.kothless.crypto.generateRandomBase64Url
import io.yavero.kothless.dpop.DpopProofGenerator
import io.yavero.kothless.dpop.DpopProofRequest
import io.yavero.kothless.dpop.DpopUri
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock

/**
 * Per-origin cache of server-supplied `DPoP-Nonce` values (RFC 9449 Section 8).
 */
public interface DpopNonceStore {
    public suspend fun getNonce(origin: String): String?
    public suspend fun saveNonce(origin: String, nonce: String)
}

/**
 * Thread-safe in-memory [DpopNonceStore] keyed by normalized origin (`scheme://host[:port]`).
 */
public class InMemoryDpopNonceStore : DpopNonceStore {
    private val mutex = Mutex()
    private val nonces = mutableMapOf<String, String>()

    override suspend fun getNonce(origin: String): String? =
        mutex.withLock { nonces[origin] }

    override suspend fun saveNonce(origin: String, nonce: String) {
        mutex.withLock { nonces[origin] = nonce }
    }
}

/**
 * Configuration for [KothlessDpop].
 */
public class KothlessDpopConfig {
    public var keyStore: DeviceKeyStore? = null
    public var keyId: KeyId? = null
    public var nonceStore: DpopNonceStore = InMemoryDpopNonceStore()
    public var shouldSign: (HttpRequestBuilder) -> Boolean = { true }
    public var clockEpochSeconds: () -> Long = ::currentEpochSeconds
    public var jtiProvider: () -> String = { generateRandomBase64Url(16) }
}

/**
 * Ktor Client plugin that automatically attaches RFC 9449 `DPoP` (`dpop+jwt`, `ES256`) proof headers
 * signed by a device-bound key in [DeviceKeyStore], extracts `ath` from `Authorization: DPoP <token>`,
 * caches `DPoP-Nonce` values per origin, and transparently retries once when a server challenges with
 * a fresh `DPoP-Nonce` on HTTP 400/401.
 */
public val KothlessDpop: ClientPlugin<KothlessDpopConfig> =
    createClientPlugin("KothlessDpop", ::KothlessDpopConfig) {
        val keyStore = requireNotNull(pluginConfig.keyStore) {
            "KothlessDpop requires 'keyStore' to be configured."
        }
        val keyId = requireNotNull(pluginConfig.keyId) {
            "KothlessDpop requires 'keyId' to be configured."
        }
        val nonceStore = pluginConfig.nonceStore
        val shouldSign = pluginConfig.shouldSign
        val generator = DpopProofGenerator(
            keyStore = keyStore,
            clockEpochSeconds = pluginConfig.clockEpochSeconds,
            jtiProvider = pluginConfig.jtiProvider,
        )

        on(Send) { request ->
            if (!shouldSign(request)) {
                return@on proceed(request)
            }

            val rawUrl = request.url.buildString()
            val origin = DpopUri.originOf(rawUrl)
            val accessToken = extractDpopAccessToken(request)

            suspend fun attachProof(target: HttpRequestBuilder, nonce: String?) {
                val proof = generator.generate(
                    keyId = keyId,
                    request = DpopProofRequest(
                        httpMethod = target.method.value,
                        httpTargetUri = target.url.buildString(),
                        accessToken = accessToken,
                        nonce = nonce,
                    ),
                )
                target.headers.remove("DPoP")
                target.headers.append("DPoP", proof.jwt)
            }

            val cachedNonce = nonceStore.getNonce(origin)
            attachProof(request, cachedNonce)

            val firstCall = proceed(request)
            val serverNonce = firstCall.response.headers["DPoP-Nonce"]?.takeIf { it.isNotBlank() }
            if (serverNonce != null) {
                nonceStore.saveNonce(origin, serverNonce)
            }

            val status = firstCall.response.status
            val shouldRetry =
                serverNonce != null &&
                    serverNonce != cachedNonce &&
                    (status == HttpStatusCode.Unauthorized || status == HttpStatusCode.BadRequest)

            if (!shouldRetry) {
                return@on firstCall
            }

            val retryRequest = HttpRequestBuilder().takeFrom(request)
            attachProof(retryRequest, serverNonce)
            val retryCall = proceed(retryRequest)
            val nextNonce = retryCall.response.headers["DPoP-Nonce"]?.takeIf { it.isNotBlank() }
            if (nextNonce != null) {
                nonceStore.saveNonce(origin, nextNonce)
            }
            retryCall
        }
    }

private fun extractDpopAccessToken(request: HttpRequestBuilder): String? {
    val auth = request.headers[HttpHeaders.Authorization] ?: return null
    val trimmed = auth.trim()
    if (!trimmed.startsWith("DPoP ", ignoreCase = true)) return null
    return trimmed.substring(5).trim().takeIf { it.isNotEmpty() }
}
