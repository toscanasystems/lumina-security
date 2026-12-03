package com.lumina.security.data.local

import javax.crypto.Cipher
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/**
 * AES-GCM local. La clave no viaja con el archivo: en la app la guarda Android Keystore.
 *
 * Al cifrar no se pasa un IV propio. Con `setRandomizedEncryptionRequired(true)`,
 * Android Keystore rechaza un IV del llamador (`Caller-provided IV not permitted`)
 * y genera el suyo. Ese IV se antepone al texto cifrado. Al descifrar sí se entrega.
 * El byte de versión del archivo lo añade [HistoryFileFormat], fuera de este cifrado.
 */
class AesGcmHistoryCipher(
    private val key: SecretKey,
) : HistoryCipher {
    override fun encrypt(plain: ByteArray): ByteArray {
        val cipher = Cipher.getInstance(TRANSFORMATION)
        cipher.init(Cipher.ENCRYPT_MODE, key)
        val iv = cipher.iv
        if (iv == null || iv.size != IV_BYTES) {
            throw IllegalStateException("El cifrado no entregó un IV de $IV_BYTES bytes.")
        }
        val body = cipher.doFinal(plain)
        return iv + body
    }

    override fun decrypt(payload: ByteArray): ByteArray {
        if (payload.size <= IV_BYTES) throw IllegalArgumentException("archivo corto")
        val iv = payload.copyOfRange(0, IV_BYTES)
        val body = payload.copyOfRange(IV_BYTES, payload.size)
        val cipher = Cipher.getInstance(TRANSFORMATION)
        cipher.init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(TAG_BITS, iv))
        return cipher.doFinal(body)
    }

    private companion object {
        const val TRANSFORMATION = "AES/GCM/NoPadding"
        const val IV_BYTES = 12
        const val TAG_BITS = 128
    }
}
