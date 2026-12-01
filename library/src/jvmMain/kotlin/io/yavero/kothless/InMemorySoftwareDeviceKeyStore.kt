package io.yavero.kothless

import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.Signature
import java.security.spec.ECGenParameterSpec

/**
 * Software in-memory ECDSA P-256 [DeviceKeyStore] for JVM unit testing and development.
 *
 * Enforces [HardwarePolicy] fail-closed semantics: throws [KothlessException.HardwareUnavailable]
 * unless [HardwarePolicy.ALLOW_SOFTWARE_FALLBACK] is explicitly chosen.
 */
public class InMemorySoftwareDeviceKeyStore : DeviceKeyStore {
    private val mutex = Mutex()
    private val keys = mutableMapOf<KeyId, KeyPair>()

    override suspend fun generateKey(keyId: KeyId, config: KeyConfig): GeneratedKey {
        if (config.hardwarePolicy != HardwarePolicy.ALLOW_SOFTWARE_FALLBACK) {
            throw KothlessException.HardwareUnavailable(
                "InMemorySoftwareDeviceKeyStore cannot satisfy ${config.hardwarePolicy}. " +
                    "Use HardwarePolicy.ALLOW_SOFTWARE_FALLBACK for JVM tests.",
            )
        }
        return mutex.withLock {
            if (keys.containsKey(keyId) && !config.replaceExisting) {
                throw KothlessException.KeyAlreadyExists(keyId)
            }
            val generator = KeyPairGenerator.getInstance("EC").apply {
                initialize(ECGenParameterSpec("secp256r1"))
            }
            val pair = generator.generateKeyPair()
            keys[keyId] = pair
            GeneratedKey(
                keyId = keyId,
                publicKey = PublicKeyMaterial.fromSpkiDer(pair.public.encoded),
                backing = KeyBacking.SOFTWARE,
            )
        }
    }

    override suspend fun getPublicKey(keyId: KeyId): PublicKeyMaterial? =
        mutex.withLock {
            keys[keyId]?.let { PublicKeyMaterial.fromSpkiDer(it.public.encoded) }
        }

    override suspend fun exists(keyId: KeyId): Boolean =
        mutex.withLock { keys.containsKey(keyId) }

    override suspend fun sign(keyId: KeyId, payload: ByteArray): SignatureBytes {
        val pair = mutex.withLock { keys[keyId] }
            ?: throw KothlessException.KeyNotFound(keyId)
        val der = try {
            Signature.getInstance("SHA256withECDSA").run {
                initSign(pair.private)
                update(payload)
                sign()
            }
        } catch (e: Exception) {
            throw KothlessException.SigningFailed("Failed to sign with JVM test key '${keyId.value}'.", e)
        }
        return SignatureBytes.fromDer(der)
    }

    override suspend fun deleteKey(keyId: KeyId): Boolean =
        mutex.withLock { keys.remove(keyId) != null }
}
