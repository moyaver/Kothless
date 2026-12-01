package io.yavero.kothless

/**
 * Transport-agnostic backend contract for registering device public keys and verifying signed challenges.
 * Consumers plug in Ktor, Retrofit, gRPC, or any HTTP client without forcing a network dependency on Kothless.
 */
public interface ChallengeTransport {
    public suspend fun registerPublicKey(
        keyId: KeyId,
        publicKey: PublicKeyMaterial,
        attestationChainDer: List<ByteArray>,
    )

    public suspend fun requestChallenge(keyId: KeyId): ByteArray

    public suspend fun submitSignedChallenge(
        keyId: KeyId,
        challenge: ByteArray,
        signature: SignatureBytes,
    ): Boolean
}

/**
 * Orchestrates device key registration and challenge-response authentication over [ChallengeTransport].
 */
public class ChallengeAuthenticator(
    private val keyStore: DeviceKeyStore,
    private val transport: ChallengeTransport,
) {
    /**
     * Generates (or reuses/replaces per [config]) a device key and registers its public key with the server.
     */
    public suspend fun register(
        keyId: KeyId,
        config: KeyConfig = KeyConfig(),
    ): GeneratedKey {
        val generated = keyStore.generateKey(keyId, config)
        transport.registerPublicKey(
            keyId = keyId,
            publicKey = generated.publicKey,
            attestationChainDer = generated.attestationChainDer(),
        )
        return generated
    }

    /**
     * Fetches a fresh server challenge for [keyId], signs it with the hardware key, and submits the signature.
     */
    public suspend fun authenticate(keyId: KeyId): Boolean {
        val challenge = transport.requestChallenge(keyId)
        val signature = keyStore.sign(keyId, challenge)
        return transport.submitSignedChallenge(keyId, challenge, signature)
    }
}
