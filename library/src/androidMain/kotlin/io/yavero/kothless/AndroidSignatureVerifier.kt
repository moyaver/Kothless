package io.yavero.kothless

import java.security.KeyFactory
import java.security.Signature
import java.security.spec.X509EncodedKeySpec

/**
 * Android [SignatureVerifier] using `SHA256withECDSA` against X.509 SPKI DER public keys.
 */
public class AndroidSignatureVerifier : SignatureVerifier {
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
