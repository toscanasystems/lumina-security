package com.lumina.security.data.local

interface HistoryCipher {
    fun encrypt(plain: ByteArray): ByteArray

    fun decrypt(payload: ByteArray): ByteArray
}
