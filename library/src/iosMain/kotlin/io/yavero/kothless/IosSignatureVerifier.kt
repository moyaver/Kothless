@file:OptIn(ExperimentalForeignApi::class)

package io.yavero.kothless

import kotlinx.cinterop.ExperimentalForeignApi
import kotlinx.cinterop.alloc
import kotlinx.cinterop.memScoped
import kotlinx.cinterop.ptr
import kotlinx.cinterop.value
import platform.CoreFoundation.CFDictionarySetValue
import platform.CoreFoundation.CFErrorRefVar
import platform.CoreFoundation.CFRelease
import platform.Security.SecKeyCreateWithData
import platform.Security.SecKeyVerifySignature
import platform.Security.kSecAttrKeyClass
import platform.Security.kSecAttrKeyClassPublic
import platform.Security.kSecAttrKeySizeInBits
import platform.Security.kSecAttrKeyType
import platform.Security.kSecAttrKeyTypeECSECPrimeRandom
import platform.Security.kSecKeyAlgorithmECDSASignatureMessageX962SHA256

/**
 * Apple [SignatureVerifier] using `Security.framework` (`SecKeyVerifySignature` with
 * `kSecKeyAlgorithmECDSASignatureMessageX962SHA256`) against 65-byte X9.63 public keys.
 */
public class IosSignatureVerifier : SignatureVerifier {
    override fun verify(
        publicKey: PublicKeyMaterial,
        payload: ByteArray,
        signature: SignatureBytes,
    ): Boolean = memScoped {
        val attrs = createMutableDict()
        val keySizeNum = createIntCFNumber(256)
        val pubData = publicKey.x963Raw().toCFData()
        val payloadData = payload.toCFData()
        val sigData = signature.der().toCFData()
        val errorRef = alloc<CFErrorRefVar>()

        try {
            CFDictionarySetValue(attrs, kSecAttrKeyType, kSecAttrKeyTypeECSECPrimeRandom)
            CFDictionarySetValue(attrs, kSecAttrKeyClass, kSecAttrKeyClassPublic)
            CFDictionarySetValue(attrs, kSecAttrKeySizeInBits, keySizeNum)

            val secKey = SecKeyCreateWithData(pubData, attrs, errorRef.ptr) ?: return@memScoped false
            try {
                SecKeyVerifySignature(
                    secKey,
                    kSecKeyAlgorithmECDSASignatureMessageX962SHA256,
                    payloadData,
                    sigData,
                    errorRef.ptr,
                )
            } finally {
                CFRelease(secKey)
            }
        } finally {
            CFRelease(sigData)
            CFRelease(payloadData)
            CFRelease(pubData)
            CFRelease(keySizeNum)
            CFRelease(attrs)
        }
    }
}
