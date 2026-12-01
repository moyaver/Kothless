package io.yavero.kothless

import android.content.pm.PackageManager
import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyInfo
import android.security.keystore.KeyPermanentlyInvalidatedException
import android.security.keystore.KeyProperties
import android.security.keystore.StrongBoxUnavailableException
import android.security.keystore.UserNotAuthenticatedException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.security.KeyFactory
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.PrivateKey
import java.security.Signature
import java.security.spec.ECGenParameterSpec

/**
 * Hardware-backed [DeviceKeyStore] implementation backed by `AndroidKeyStore` using
 * non-extractable ECDSA P-256 (`secp256r1`) keys with `SHA256withECDSA`.
 */
public class AndroidKeyStoreDeviceKeyStore(
    private val hasStrongBoxFeature: Boolean? = null,
    private val aliasPrefix: String = DEFAULT_ALIAS_PREFIX,
) : DeviceKeyStore {

    public constructor(
        packageManager: PackageManager,
        aliasPrefix: String = DEFAULT_ALIAS_PREFIX,
    ) : this(
        hasStrongBoxFeature = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            packageManager.hasSystemFeature(PackageManager.FEATURE_STRONGBOX_KEYSTORE)
        } else {
            false
        },
        aliasPrefix = aliasPrefix,
    )

    override suspend fun generateKey(keyId: KeyId, config: KeyConfig): GeneratedKey =
        withContext(Dispatchers.IO) {
            val alias = aliasFor(keyId)
            val keyStore = loadKeyStore()
            if (keyStore.containsAlias(alias)) {
                if (!config.replaceExisting) {
                    throw KothlessException.KeyAlreadyExists(keyId)
                }
                keyStore.deleteEntry(alias)
            }

            val challenge = config.attestationChallenge()
            val backing = when (config.hardwarePolicy) {
                HardwarePolicy.REQUIRE_STRONGBOX -> {
                    if (Build.VERSION.SDK_INT < Build.VERSION_CODES.P || hasStrongBoxFeature == false) {
                        throw KothlessException.HardwareUnavailable(
                            "StrongBox Keymaster requires Android 9+ (API 28) with StrongBox hardware.",
                        )
                    }
                    tryGenerate(alias, useStrongBox = true, config.userPresence, challenge)
                    verifyBackingOrDelete(keyStore, alias, config.hardwarePolicy)
                }

                HardwarePolicy.REQUIRE_HARDWARE,
                HardwarePolicy.ALLOW_SOFTWARE_FALLBACK -> {
                    val tryStrongBoxFirst =
                        Build.VERSION.SDK_INT >= Build.VERSION_CODES.P && hasStrongBoxFeature != false
                    var generated = false
                    if (tryStrongBoxFirst) {
                        try {
                            tryGenerate(alias, useStrongBox = true, config.userPresence, challenge)
                            generated = true
                        } catch (_: StrongBoxUnavailableException) {
                            // Fall through to TEE generation
                        } catch (e: Exception) {
                            if (isStrongBoxUnavailable(e)) {
                                // Some OEMs wrap StrongBoxUnavailableException in ProviderException
                            } else {
                                throw KothlessException.HardwareUnavailable(
                                    "Failed to generate AndroidKeyStore EC key for '${keyId.value}'.",
                                    e,
                                )
                            }
                        }
                    }
                    if (!generated) {
                        try {
                            tryGenerate(alias, useStrongBox = false, config.userPresence, challenge)
                        } catch (e: Exception) {
                            throw KothlessException.HardwareUnavailable(
                                "Failed to generate AndroidKeyStore EC key for '${keyId.value}'.",
                                e,
                            )
                        }
                    }
                    verifyBackingOrDelete(keyStore, alias, config.hardwarePolicy)
                }
            }

            val cert = keyStore.getCertificate(alias)
                ?: throw KothlessException.SigningFailed("Generated key missing certificate for '${keyId.value}'.")
            val publicKey = PublicKeyMaterial.fromSpkiDer(cert.publicKey.encoded)
            val chain = if (challenge != null) {
                keyStore.getCertificateChain(alias)?.map { it.encoded } ?: listOf(cert.encoded)
            } else {
                emptyList()
            }

            GeneratedKey(
                keyId = keyId,
                publicKey = publicKey,
                backing = backing,
                attestationChainDer = chain,
            )
        }

    override suspend fun getPublicKey(keyId: KeyId): PublicKeyMaterial? =
        withContext(Dispatchers.IO) {
            val keyStore = loadKeyStore()
            val cert = keyStore.getCertificate(aliasFor(keyId)) ?: return@withContext null
            PublicKeyMaterial.fromSpkiDer(cert.publicKey.encoded)
        }

    override suspend fun exists(keyId: KeyId): Boolean =
        withContext(Dispatchers.IO) {
            loadKeyStore().containsAlias(aliasFor(keyId))
        }

    override suspend fun sign(keyId: KeyId, payload: ByteArray): SignatureBytes =
        withContext(Dispatchers.IO) {
            val signature = initSignature(keyId)
            try {
                signature.update(payload)
                SignatureBytes.fromDer(signature.sign())
            } catch (e: UserNotAuthenticatedException) {
                throw KothlessException.UserAuthenticationRequired(keyId, e)
            } catch (e: KeyPermanentlyInvalidatedException) {
                throw KothlessException.KeyInvalidated(keyId, e)
            } catch (e: KothlessException) {
                throw e
            } catch (e: Exception) {
                throw KothlessException.SigningFailed(
                    "Failed to sign payload with key '${keyId.value}'.",
                    e,
                )
            }
        }

    override suspend fun deleteKey(keyId: KeyId): Boolean =
        withContext(Dispatchers.IO) {
            val alias = aliasFor(keyId)
            val keyStore = loadKeyStore()
            if (!keyStore.containsAlias(alias)) {
                return@withContext false
            }
            keyStore.deleteEntry(alias)
            true
        }

    /**
     * Initializes a [Signature] instance (`SHA256withECDSA`) suitable for passing to
     * `BiometricPrompt.CryptoObject(signature)` when [UserPresence.BIOMETRY_CURRENT_SET] is used.
     */
    public suspend fun createBiometricSignature(keyId: KeyId): Signature =
        withContext(Dispatchers.IO) { initSignature(keyId) }

    /**
     * Finishes signing [payload] using an already-authenticated [Signature] from
     * `BiometricPrompt.AuthenticationResult.cryptoObject?.signature`.
     */
    public fun completeSignature(signature: Signature, payload: ByteArray): SignatureBytes =
        try {
            signature.update(payload)
            SignatureBytes.fromDer(signature.sign())
        } catch (e: Exception) {
            throw KothlessException.SigningFailed("Failed to complete biometric signature.", e)
        }

    private fun initSignature(keyId: KeyId): Signature {
        val alias = aliasFor(keyId)
        val keyStore = loadKeyStore()
        val privateKey = keyStore.getKey(alias, null) as? PrivateKey
            ?: throw KothlessException.KeyNotFound(keyId)
        return try {
            Signature.getInstance(SIGNATURE_ALGORITHM).apply {
                initSign(privateKey)
            }
        } catch (e: KeyPermanentlyInvalidatedException) {
            throw KothlessException.KeyInvalidated(keyId, e)
        } catch (e: UserNotAuthenticatedException) {
            throw KothlessException.UserAuthenticationRequired(keyId, e)
        } catch (e: Exception) {
            throw KothlessException.SigningFailed(
                "Failed to initialize signer for key '${keyId.value}'.",
                e,
            )
        }
    }

    private fun tryGenerate(
        alias: String,
        useStrongBox: Boolean,
        userPresence: UserPresence,
        attestationChallenge: ByteArray?,
    ) {
        val generator = KeyPairGenerator.getInstance(
            KeyProperties.KEY_ALGORITHM_EC,
            ANDROID_KEYSTORE,
        )
        val builder = KeyGenParameterSpec.Builder(
            alias,
            KeyProperties.PURPOSE_SIGN or KeyProperties.PURPOSE_VERIFY,
        )
            .setAlgorithmParameterSpec(ECGenParameterSpec(CURVE_NAME))
            .setDigests(KeyProperties.DIGEST_SHA256)

        if (useStrongBox && Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            builder.setIsStrongBoxBacked(true)
        }

        if (attestationChallenge != null) {
            builder.setAttestationChallenge(attestationChallenge)
        }

        when (userPresence) {
            UserPresence.NONE -> Unit
            UserPresence.BIOMETRY_CURRENT_SET -> {
                builder.setUserAuthenticationRequired(true)
                builder.setInvalidatedByBiometricEnrollment(true)
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                    builder.setUserAuthenticationParameters(
                        0,
                        KeyProperties.AUTH_BIOMETRIC_STRONG,
                    )
                } else {
                    @Suppress("DEPRECATION")
                    builder.setUserAuthenticationValidityDurationSeconds(-1)
                }
            }

            UserPresence.DEVICE_CREDENTIAL_OR_BIOMETRY -> {
                builder.setUserAuthenticationRequired(true)
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                    builder.setUserAuthenticationParameters(
                        0,
                        KeyProperties.AUTH_BIOMETRIC_STRONG or KeyProperties.AUTH_DEVICE_CREDENTIAL,
                    )
                } else {
                    @Suppress("DEPRECATION")
                    builder.setUserAuthenticationValidityDurationSeconds(-1)
                }
            }
        }

        generator.initialize(builder.build())
        generator.generateKeyPair()
    }

    private fun verifyBackingOrDelete(
        keyStore: KeyStore,
        alias: String,
        policy: HardwarePolicy,
    ): KeyBacking {
        val privateKey = keyStore.getKey(alias, null) as? PrivateKey
            ?: throw KothlessException.HardwareUnavailable("Generated key missing from AndroidKeyStore.")
        val factory = KeyFactory.getInstance(privateKey.algorithm, ANDROID_KEYSTORE)
        val keyInfo = factory.getKeySpec(privateKey, KeyInfo::class.java)
        val backing = resolveBacking(keyInfo)

        val acceptable = when (policy) {
            HardwarePolicy.REQUIRE_STRONGBOX -> backing == KeyBacking.STRONGBOX
            HardwarePolicy.REQUIRE_HARDWARE ->
                backing == KeyBacking.STRONGBOX || backing == KeyBacking.TEE
            HardwarePolicy.ALLOW_SOFTWARE_FALLBACK -> true
        }
        if (!acceptable) {
            runCatching { keyStore.deleteEntry(alias) }
            throw KothlessException.HardwareUnavailable(
                "Hardware policy $policy failed closed: actual backing was $backing.",
            )
        }
        return backing
    }

    private fun resolveBacking(keyInfo: KeyInfo): KeyBacking {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
            return when (keyInfo.securityLevel) {
                KeyProperties.SECURITY_LEVEL_STRONGBOX -> KeyBacking.STRONGBOX
                KeyProperties.SECURITY_LEVEL_TRUSTED_ENVIRONMENT,
                KeyProperties.SECURITY_LEVEL_UNKNOWN_SECURE -> KeyBacking.TEE
                else -> KeyBacking.SOFTWARE
            }
        }
        @Suppress("DEPRECATION")
        return if (keyInfo.isInsideSecureHardware) KeyBacking.TEE else KeyBacking.SOFTWARE
    }

    private fun isStrongBoxUnavailable(e: Throwable): Boolean {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P && e is StrongBoxUnavailableException) {
            return true
        }
        return e.cause?.let(::isStrongBoxUnavailable) ?: false
    }

    private fun loadKeyStore(): KeyStore =
        KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }

    private fun aliasFor(keyId: KeyId): String = "$aliasPrefix${keyId.value}"

    public companion object {
        public const val DEFAULT_ALIAS_PREFIX: String = "io.yavero.kothless."
        private const val ANDROID_KEYSTORE = "AndroidKeyStore"
        private const val CURVE_NAME = "secp256r1"
        private const val SIGNATURE_ALGORITHM = "SHA256withECDSA"
    }
}
