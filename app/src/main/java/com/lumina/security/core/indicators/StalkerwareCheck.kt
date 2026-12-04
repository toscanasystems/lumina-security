package com.lumina.security.core.indicators

enum class StalkerwareVia(val label: String) {
    PACKAGE("nombre de paquete"),
    CERTIFICATE("huella SHA-1 del certificado"),
}

data class StalkerwareMatch(
    val family: String,
    val via: StalkerwareVia,
    val source: String,
)

/**
 * Compara un paquete o un certificado con la lista citada de Echap.
 * Coincidencia exacta: un prefijo o un nombre parecido no cuenta.
 * No puntúa, no entra al historial y no confirma que algo sea stalkerware.
 */
object StalkerwareCheck {
    private val sha1 = Regex("[0-9A-Fa-f]{40}")
    private val packageName = Regex("[A-Za-z][A-Za-z0-9_]*(\\.[A-Za-z0-9_]+)+")

    fun accepts(entry: StalkerwareEntry): Boolean =
        entry.family.isNotBlank() &&
            entry.source.isNotBlank() &&
            entry.listedOn.isNotBlank() &&
            (entry.packages.isNotEmpty() || entry.certificates.isNotEmpty())

    fun matchPackage(name: String, entries: List<StalkerwareEntry>): List<StalkerwareMatch> {
        val observed = name.trim()
        if (!packageName.matches(observed)) return emptyList()
        return entries.filter { accepts(it) }
            .filter { entry -> entry.packages.any { it.equals(observed, ignoreCase = true) } }
            .map { StalkerwareMatch(it.family, StalkerwareVia.PACKAGE, it.source) }
    }

    fun matchCertificate(sha1Hex: String?, entries: List<StalkerwareEntry>): List<StalkerwareMatch> {
        val observed = sha1Hex?.trim().orEmpty()
        if (!sha1.matches(observed)) return emptyList()
        return entries.filter { accepts(it) }
            .filter { entry -> entry.certificates.any { it.equals(observed, ignoreCase = true) } }
            .map { StalkerwareMatch(it.family, StalkerwareVia.CERTIFICATE, it.source) }
    }

    /** Paquete y certificado de una misma aplicación, sin repetir familia y vía. */
    fun matchApp(
        packageName: String,
        certificateSha1: String?,
        entries: List<StalkerwareEntry> = KnownStalkerware.entries,
    ): List<StalkerwareMatch> =
        (matchPackage(packageName, entries) + matchCertificate(certificateSha1, entries)).distinct()
}
