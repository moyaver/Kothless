package io.yavero.kothless

import java.security.KeyFactory
import java.security.Signature
import java.security.spec.X509EncodedKeySpec

/**
 * Backend/server [SignatureVerifier] for JVM services (Ktor, Spring, etc.) verifying
 * ECDSA P-256 (`SHA256withECDSA`) signatures produced by Android Keystore or Apple Secure Enclave.
 */
public class JvmSignatureVerifier : SignatureVerifier {
    override fun verify(
        publicKey: PublicKeyMaterial,
        payload: ByteArray,
        signature: SignatureBytes,
    ): Boolean =
        try {
            val ecKey = KeyFactory.getInstance("EC")
                .generatePublic(X509EncodedKeySpec(publicKey.spkiDer()))
            Signature.getInstance("SHA256withECDSA").run {
                initVerify(ecKey)
                update(payload)
                verify(signature.der())
            }
        } catch (_: Exception) {
            false
        }
}
