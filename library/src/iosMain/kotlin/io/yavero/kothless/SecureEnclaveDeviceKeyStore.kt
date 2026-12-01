@file:OptIn(ExperimentalForeignApi::class)

package io.yavero.kothless

import kotlinx.cinterop.COpaquePointer
import kotlinx.cinterop.CPointer
import kotlinx.cinterop.ExperimentalForeignApi
import kotlinx.cinterop.addressOf
import kotlinx.cinterop.alloc
import kotlinx.cinterop.memScoped
import kotlinx.cinterop.ptr
import kotlinx.cinterop.reinterpret
import kotlinx.cinterop.usePinned
import kotlinx.cinterop.value
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import platform.CoreFoundation.CFBooleanRef
import platform.CoreFoundation.CFDataCreate
import platform.CoreFoundation.CFDataGetBytePtr
import platform.CoreFoundation.CFDataGetLength
import platform.CoreFoundation.CFDataRef
import platform.CoreFoundation.CFDictionaryCreateMutable
import platform.CoreFoundation.CFDictionarySetValue
import platform.CoreFoundation.CFErrorCopyDescription
import platform.CoreFoundation.CFErrorGetCode
import platform.CoreFoundation.CFErrorRef
import platform.CoreFoundation.CFErrorRefVar
import platform.CoreFoundation.CFIndex
import platform.CoreFoundation.CFMutableDictionaryRef
import platform.CoreFoundation.CFNumberCreate
import platform.CoreFoundation.CFNumberRef
import platform.CoreFoundation.CFRelease
import platform.CoreFoundation.CFStringGetCStringPtr
import platform.CoreFoundation.CFStringRef
import platform.CoreFoundation.CFTypeRef
import platform.CoreFoundation.CFTypeRefVar
import platform.CoreFoundation.kCFAllocatorDefault
import platform.CoreFoundation.kCFBooleanFalse
import platform.CoreFoundation.kCFBooleanTrue
import platform.CoreFoundation.kCFNumberIntType
import platform.CoreFoundation.kCFStringEncodingUTF8
import platform.CoreFoundation.kCFTypeDictionaryKeyCallBacks
import platform.CoreFoundation.kCFTypeDictionaryValueCallBacks
import platform.Foundation.CFBridgingRelease
import platform.Security.SecAccessControlCreateWithFlags
import platform.Security.SecAccessControlRef
import platform.Security.SecItemCopyMatching
import platform.Security.SecItemDelete
import platform.Security.SecKeyCopyExternalRepresentation
import platform.Security.SecKeyCopyPublicKey
import platform.Security.SecKeyCreateRandomKey
import platform.Security.SecKeyCreateSignature
import platform.Security.SecKeyRef
import platform.Security.errSecAuthFailed
import platform.Security.errSecItemNotFound
import platform.Security.errSecSuccess
import platform.Security.errSecUserCanceled
import platform.Security.kSecAccessControlBiometryCurrentSet
import platform.Security.kSecAccessControlPrivateKeyUsage
import platform.Security.kSecAccessControlUserPresence
import platform.Security.kSecAttrAccessControl
import platform.Security.kSecAttrAccessible
import platform.Security.kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
import platform.Security.kSecAttrApplicationTag
import platform.Security.kSecAttrIsPermanent
import platform.Security.kSecAttrKeyClass
import platform.Security.kSecAttrKeyClassPrivate
import platform.Security.kSecAttrKeySizeInBits
import platform.Security.kSecAttrKeyType
import platform.Security.kSecAttrKeyTypeECSECPrimeRandom
import platform.Security.kSecAttrTokenID
import platform.Security.kSecAttrTokenIDSecureEnclave
import platform.Security.kSecClass
import platform.Security.kSecClassKey
import platform.Security.kSecKeyAlgorithmECDSASignatureMessageX962SHA256
import platform.Security.kSecPrivateKeyAttrs
import platform.Security.kSecReturnRef
import platform.posix.memcpy

/**
 * Hardware-backed [DeviceKeyStore] implementation using Apple's Secure Enclave (`Security.framework`)
 * with non-extractable ECDSA P-256 (`kSecAttrKeyTypeECSECPrimeRandom`, 256-bit) keys.
 *
 * Set [persistInKeychain] to `false` only for unsigned Simulator unit tests that lack a Keychain
 * entitlement (`errSecMissingEntitlement`); production apps should keep the default `true`.
 */
public class SecureEnclaveDeviceKeyStore(
    private val tagPrefix: String = DEFAULT_TAG_PREFIX,
    private val persistInKeychain: Boolean = true,
) : DeviceKeyStore {

    private val mutex = Mutex()
    private val ephemeralKeys = mutableMapOf<KeyId, SecKeyRef>()

    override suspend fun generateKey(keyId: KeyId, config: KeyConfig): GeneratedKey =
        withContext(Dispatchers.Default) {
            mutex.withLock {
                val existing = findPrivateKey(keyId)
                if (existing != null) {
                    if (!persistInKeychain) {
                        // Do not release; still owned by ephemeralKeys until replaced/deleted
                    } else {
                        CFRelease(existing)
                    }
                    if (!config.replaceExisting) {
                        throw KothlessException.KeyAlreadyExists(keyId)
                    }
                    deleteKeyLocked(keyId)
                }

                val useSecureEnclave = config.hardwarePolicy != HardwarePolicy.ALLOW_SOFTWARE_FALLBACK
                val (privateKey, backing) = generateSecKey(
                    keyId = keyId,
                    useSecureEnclave = useSecureEnclave,
                    userPresence = config.userPresence,
                )

                try {
                    val publicKey = extractPublicKeyMaterial(privateKey, keyId)
                    if (!persistInKeychain) {
                        ephemeralKeys[keyId] = privateKey
                    }
                    GeneratedKey(
                        keyId = keyId,
                        publicKey = publicKey,
                        backing = backing,
                    )
                } catch (t: Throwable) {
                    if (persistInKeychain) {
                        CFRelease(privateKey)
                    }
                    throw t
                }.also {
                    if (persistInKeychain) {
                        CFRelease(privateKey)
                    }
                }
            }
        }

    override suspend fun getPublicKey(keyId: KeyId): PublicKeyMaterial? =
        withContext(Dispatchers.Default) {
            mutex.withLock {
                val privateKey = findPrivateKey(keyId) ?: return@withContext null
                try {
                    extractPublicKeyMaterial(privateKey, keyId)
                } finally {
                    if (persistInKeychain) {
                        CFRelease(privateKey)
                    }
                }
            }
        }

    override suspend fun exists(keyId: KeyId): Boolean =
        withContext(Dispatchers.Default) {
            mutex.withLock {
                val privateKey = findPrivateKey(keyId) ?: return@withContext false
                if (persistInKeychain) {
                    CFRelease(privateKey)
                }
                true
            }
        }

    override suspend fun sign(keyId: KeyId, payload: ByteArray): SignatureBytes =
        withContext(Dispatchers.Default) {
            mutex.withLock {
                val privateKey = findPrivateKey(keyId)
                    ?: throw KothlessException.KeyNotFound(keyId)
                try {
                    memScoped {
                        val payloadData = payload.toCFData()
                        val errorRef = alloc<CFErrorRefVar>()
                        try {
                            val sigData = SecKeyCreateSignature(
                                privateKey,
                                kSecKeyAlgorithmECDSASignatureMessageX962SHA256,
                                payloadData,
                                errorRef.ptr,
                            ) ?: throw mapSigningError(keyId, errorRef.value)
                            try {
                                SignatureBytes.fromDer(sigData.toByteArray())
                            } finally {
                                CFRelease(sigData)
                            }
                        } finally {
                            CFRelease(payloadData)
                        }
                    }
                } finally {
                    if (persistInKeychain) {
                        CFRelease(privateKey)
                    }
                }
            }
        }

    override suspend fun deleteKey(keyId: KeyId): Boolean =
        withContext(Dispatchers.Default) {
            mutex.withLock {
                deleteKeyLocked(keyId)
            }
        }

    private fun deleteKeyLocked(keyId: KeyId): Boolean {
        if (!persistInKeychain) {
            val removed = ephemeralKeys.remove(keyId) ?: return false
            CFRelease(removed)
            return true
        }
        val query = createMutableDict()
        val tagData = tagBytes(keyId).toCFData()
        try {
            CFDictionarySetValue(query, kSecClass, kSecClassKey)
            CFDictionarySetValue(query, kSecAttrKeyClass, kSecAttrKeyClassPrivate)
            CFDictionarySetValue(query, kSecAttrKeyType, kSecAttrKeyTypeECSECPrimeRandom)
            CFDictionarySetValue(query, kSecAttrApplicationTag, tagData)
            val status = SecItemDelete(query)
            return status == errSecSuccess
        } finally {
            CFRelease(tagData)
            CFRelease(query)
        }
    }

    private fun findPrivateKey(keyId: KeyId): SecKeyRef? {
        if (!persistInKeychain) {
            return ephemeralKeys[keyId]
        }
        return memScoped {
            val query = createMutableDict()
            val tagData = tagBytes(keyId).toCFData()
            val resultRef = alloc<CFTypeRefVar>()
            try {
                CFDictionarySetValue(query, kSecClass, kSecClassKey)
                CFDictionarySetValue(query, kSecAttrKeyClass, kSecAttrKeyClassPrivate)
                CFDictionarySetValue(query, kSecAttrKeyType, kSecAttrKeyTypeECSECPrimeRandom)
                CFDictionarySetValue(query, kSecAttrApplicationTag, tagData)
                CFDictionarySetValue(query, kSecReturnRef, kCFBooleanTrue)

                val status = SecItemCopyMatching(query, resultRef.ptr)
                if (status == errSecItemNotFound || status != errSecSuccess) {
                    return null
                }
                resultRef.value?.reinterpret()
            } finally {
                CFRelease(tagData)
                CFRelease(query)
            }
        }
    }

    private fun generateSecKey(
        keyId: KeyId,
        useSecureEnclave: Boolean,
        userPresence: UserPresence,
    ): Pair<SecKeyRef, KeyBacking> = memScoped {
        val attributes = createMutableDict()
        val privateAttrs = createMutableDict()
        val keySizeNum = createIntCFNumber(256)
        val tagData = tagBytes(keyId).toCFData()
        val errorRef = alloc<CFErrorRefVar>()
        var accessControl: SecAccessControlRef? = null

        try {
            CFDictionarySetValue(attributes, kSecAttrKeyType, kSecAttrKeyTypeECSECPrimeRandom)
            CFDictionarySetValue(attributes, kSecAttrKeySizeInBits, keySizeNum)

            if (useSecureEnclave) {
                CFDictionarySetValue(attributes, kSecAttrTokenID, kSecAttrTokenIDSecureEnclave)
            }

            val isPermanent: CFBooleanRef? =
                if (persistInKeychain) kCFBooleanTrue else kCFBooleanFalse
            CFDictionarySetValue(privateAttrs, kSecAttrIsPermanent, isPermanent)
            CFDictionarySetValue(privateAttrs, kSecAttrApplicationTag, tagData)

            val flags = accessControlFlags(useSecureEnclave, userPresence)
            if (flags != 0UL) {
                accessControl = SecAccessControlCreateWithFlags(
                    kCFAllocatorDefault,
                    kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly,
                    flags,
                    errorRef.ptr,
                ) ?: throw KothlessException.HardwareUnavailable(
                    "Failed to create SecAccessControl: ${describeCFError(errorRef.value)}",
                )
                CFDictionarySetValue(privateAttrs, kSecAttrAccessControl, accessControl)
            } else if (persistInKeychain) {
                CFDictionarySetValue(
                    privateAttrs,
                    kSecAttrAccessible,
                    kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly,
                )
            }

            CFDictionarySetValue(attributes, kSecPrivateKeyAttrs, privateAttrs)

            val key = SecKeyCreateRandomKey(attributes, errorRef.ptr)
                ?: throw KothlessException.HardwareUnavailable(
                    if (useSecureEnclave) {
                        "Secure Enclave key generation failed (requires physical iOS device with Secure Enclave): " +
                            describeCFError(errorRef.value)
                    } else {
                        "iOS Keychain key generation failed: ${describeCFError(errorRef.value)}"
                    },
                )

            val backing = if (useSecureEnclave) KeyBacking.SECURE_ENCLAVE else KeyBacking.SOFTWARE
            key to backing
        } finally {
            accessControl?.let { CFRelease(it) }
            CFRelease(tagData)
            CFRelease(keySizeNum)
            CFRelease(privateAttrs)
            CFRelease(attributes)
        }
    }

    private fun extractPublicKeyMaterial(privateKey: SecKeyRef, keyId: KeyId): PublicKeyMaterial =
        memScoped {
            val publicKeyRef = SecKeyCopyPublicKey(privateKey)
                ?: throw KothlessException.SigningFailed("Unable to derive public key for '${keyId.value}'.")
            val errorRef = alloc<CFErrorRefVar>()
            try {
                val x963Data = SecKeyCopyExternalRepresentation(publicKeyRef, errorRef.ptr)
                    ?: throw KothlessException.EncodingException(
                        "Failed to export X9.63 public key for '${keyId.value}': ${describeCFError(errorRef.value)}",
                    )
                try {
                    PublicKeyMaterial.fromX963(x963Data.toByteArray())
                } finally {
                    CFRelease(x963Data)
                }
            } finally {
                CFRelease(publicKeyRef)
            }
        }

    private fun accessControlFlags(useSecureEnclave: Boolean, userPresence: UserPresence): ULong {
        var flags = 0UL
        if (useSecureEnclave) {
            flags = flags or kSecAccessControlPrivateKeyUsage
        }
        flags = when (userPresence) {
            UserPresence.NONE -> flags
            UserPresence.BIOMETRY_CURRENT_SET -> flags or kSecAccessControlBiometryCurrentSet
            UserPresence.DEVICE_CREDENTIAL_OR_BIOMETRY -> flags or kSecAccessControlUserPresence
        }
        return flags
    }

    private fun mapSigningError(keyId: KeyId, error: CFErrorRef?): KothlessException {
        if (error == null) {
            return KothlessException.SigningFailed("Signing failed for key '${keyId.value}'.")
        }
        val code = CFErrorGetCode(error).toInt()
        val message = describeCFError(error)
        return when (code) {
            errSecAuthFailed, errSecUserCanceled ->
                KothlessException.UserAuthenticationRequired(keyId)
            errSecItemNotFound ->
                KothlessException.KeyNotFound(keyId)
            else ->
                KothlessException.SigningFailed("Signing failed for '${keyId.value}' ($code): $message")
        }
    }

    private fun tagBytes(keyId: KeyId): ByteArray = "$tagPrefix${keyId.value}".encodeToByteArray()

    public companion object {
        public const val DEFAULT_TAG_PREFIX: String = "io.yavero.kothless."
    }
}

internal fun createMutableDict(): CFMutableDictionaryRef =
    CFDictionaryCreateMutable(
        kCFAllocatorDefault,
        0,
        kCFTypeDictionaryKeyCallBacks.ptr,
        kCFTypeDictionaryValueCallBacks.ptr,
    ) ?: error("CFDictionaryCreateMutable returned null")

internal fun createIntCFNumber(value: Int): CFNumberRef = memScoped {
    val v = alloc<kotlinx.cinterop.IntVar>()
    v.value = value
    CFNumberCreate(kCFAllocatorDefault, kCFNumberIntType, v.ptr)
        ?: error("CFNumberCreate returned null")
}

internal fun ByteArray.toCFData(): CFDataRef {
    if (isEmpty()) {
        return CFDataCreate(kCFAllocatorDefault, null, 0)
            ?: error("CFDataCreate returned null")
    }
    return usePinned { pinned ->
        CFDataCreate(
            kCFAllocatorDefault,
            pinned.addressOf(0).reinterpret(),
            size.toLong(),
        ) ?: error("CFDataCreate returned null")
    }
}

internal fun CFDataRef.toByteArray(): ByteArray {
    val len = CFDataGetLength(this).toInt()
    if (len == 0) return ByteArray(0)
    val ptr = CFDataGetBytePtr(this) ?: return ByteArray(0)
    return ByteArray(len).apply {
        usePinned { pinned ->
            memcpy(pinned.addressOf(0), ptr, len.toULong())
        }
    }
}

internal fun describeCFError(error: CFErrorRef?): String {
    if (error == null) return "unknown error"
    val desc: CFStringRef = CFErrorCopyDescription(error) ?: return "error code ${CFErrorGetCode(error)}"
    return try {
        val ns = CFBridgingRelease(desc) as? String
        ns ?: "error code ${CFErrorGetCode(error)}"
    } catch (_: Throwable) {
        "error code ${CFErrorGetCode(error)}"
    }
}
