package com.lumina.security.data.local

import com.lumina.security.domain.HistoryAccessException
import com.lumina.security.domain.HistoryFailure

/**
 * Se usa cuando Android Keystore no entrega la clave. No cifra ni descifra,
 * y no borra el archivo que ya exista.
 */
class UnavailableHistoryCipher : HistoryCipher {
    override fun encrypt(plain: ByteArray): ByteArray =
        throw HistoryAccessException(
            HistoryFailure.KEY_UNAVAILABLE,
            "La clave del historial no está disponible.",
        )

    override fun decrypt(payload: ByteArray): ByteArray =
        throw HistoryAccessException(
            HistoryFailure.KEY_UNAVAILABLE,
            "La clave del historial no está disponible.",
        )
}