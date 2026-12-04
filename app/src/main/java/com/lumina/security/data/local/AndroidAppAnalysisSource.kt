package com.lumina.security.data.local

import android.content.Context
import android.content.pm.ApplicationInfo
import android.content.pm.PackageInfo
import android.content.pm.PackageManager
import android.content.pm.ProviderInfo
import android.net.Uri
import android.os.Build
import com.lumina.security.core.appscan.AppAnalysis
import com.lumina.security.core.appscan.AppFacts
import com.lumina.security.core.appscan.AppOrigin
import com.lumina.security.core.appscan.AppStaticAnalyzer
import com.lumina.security.core.appscan.ApkDexScanner
import com.lumina.security.core.appscan.ComponentFact
import com.lumina.security.core.indicators.KnownTracker
import com.lumina.security.core.indicators.KnownTrackers
import com.lumina.security.core.indicators.StalkerwareCheck
import com.lumina.security.core.indicators.TrackerCheck
import com.lumina.security.core.indicators.TrackerHit
import com.lumina.security.domain.AppAnalysisSource
import com.lumina.security.domain.SdkProbe
import java.io.ByteArrayInputStream
import java.io.File
import java.io.IOException
import java.security.MessageDigest
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.util.UUID

/**
 * Lee el manifiesto y las clases de un APK con las API del sistema.
 * No pide permisos nuevos. El archivo elegido se copia a la caché de la app,
 * se analiza y se borra. Nada se envía a ningún sitio.
 */
class AndroidAppAnalysisSource(
    private val context: Context,
    private val trackers: List<KnownTracker> = KnownTrackers.entries,
) : AppAnalysisSource {
    private val packageManager = context.packageManager

    override fun analyzeInstalled(packageName: String): AppAnalysis {
        val (info, componentsRead) = installedInfo(packageName)
        val application = info.applicationInfo ?: error("Sin datos de la aplicación")
        val facts = facts(info, application, componentsRead, application.loadLabel(packageManager).toString())
        val paths = listOfNotNull(application.sourceDir) + (application.splitSourceDirs?.toList() ?: emptyList())
        return build(AppOrigin.INSTALLED, facts, paths)
    }

    override fun analyzeFile(uri: String): AppAnalysis {
        val dir = File(context.cacheDir, "apk-inspect").apply { mkdirs() }
        dir.listFiles()?.forEach { it.delete() }
        val copy = File(dir, "${UUID.randomUUID()}.apk")
        try {
            copyPicked(Uri.parse(uri), copy)
            val info = archiveInfo(copy) ?: error("El archivo no es un APK que Android pueda leer")
            val application = (info.applicationInfo ?: error("El APK no trae datos de aplicación")).apply {
                sourceDir = copy.absolutePath
                publicSourceDir = copy.absolutePath
            }
            val label = runCatching { application.loadLabel(packageManager).toString() }.getOrNull()
                ?.takeIf { it.isNotBlank() } ?: info.packageName
            return build(AppOrigin.FILE, facts(info, application, true, label), listOf(copy.absolutePath))
        } finally {
            copy.delete()
        }
    }

    override fun probeSdks(packageName: String): SdkProbe {
        val application = try {
            packageManager.getApplicationInfo(packageName, 0)
        } catch (_: PackageManager.NameNotFoundException) {
            return SdkProbe(apkRead = false, hits = emptyList())
        }
        val paths = listOfNotNull(application.sourceDir) + (application.splitSourceDirs?.toList() ?: emptyList())
        val scan = scanPaths(paths)
        return SdkProbe(
            apkRead = scan.dexFiles > 0,
            hits = TrackerCheck.hitsInClasses(packageName, scan.names, trackers),
        )
    }

    // ---------- lectura ----------

    private fun build(origin: AppOrigin, facts: AppFacts, paths: List<String>): AppAnalysis {
        val scan = scanPaths(paths)
        val read = scan.dexFiles > 0
        val hits: List<TrackerHit> = if (read) {
            TrackerCheck.hitsInClasses(facts.packageName, scan.names, trackers)
        } else {
            emptyList()
        }
        val note = when {
            read && scan.skipped > 0 -> "Se omitieron ${scan.skipped} archivos DEX por tamaño."
            read -> null
            scan.failed -> "No se pudo abrir el APK. No se buscaron SDKs."
            else -> "El APK no trae archivos DEX que Lúmina pueda leer. No se buscaron SDKs."
        }
        val stalkerware = StalkerwareCheck.matchApp(facts.packageName, facts.signerSha1)
        return AppAnalysis(
            origin = origin,
            facts = facts,
            findings = AppStaticAnalyzer.analyze(facts, hits, stalkerware),
            stalkerware = stalkerware,
            trackerHits = hits,
            apkRead = read,
            apkNote = note,
            classesRead = scan.names.size,
            dexFiles = scan.dexFiles,
        )
    }

    private class PathScan(val names: List<String>, val dexFiles: Int, val skipped: Int, val failed: Boolean)

    private fun scanPaths(paths: List<String>): PathScan {
        val names = ArrayList<String>()
        var files = 0
        var skipped = 0
        var failed = false
        paths.forEach { path ->
            try {
                val scan = ApkDexScanner.scan(File(path))
                names += scan.classNames
                files += scan.dexFiles
                skipped += scan.skippedFiles
            } catch (_: IOException) {
                failed = true
            } catch (_: SecurityException) {
                failed = true
            }
        }
        return PathScan(names, files, skipped, failed)
    }

    private fun copyPicked(uri: Uri, target: File) {
        val input = context.contentResolver.openInputStream(uri) ?: throw IOException("No se pudo abrir el archivo")
        input.use { source ->
            target.outputStream().use { sink ->
                val buffer = ByteArray(64 * 1024)
                var total = 0L
                while (true) {
                    val read = source.read(buffer)
                    if (read < 0) break
                    total += read
                    if (total > MAX_APK_BYTES) throw IOException("El archivo supera los 500 MB")
                    sink.write(buffer, 0, read)
                }
            }
        }
    }

    private fun installedInfo(packageName: String): Pair<PackageInfo, Boolean> {
        return try {
            packageManager.getPackageInfo(packageName, FULL_FLAGS or signingFlag()) to true
        } catch (_: PackageManager.NameNotFoundException) {
            throw IllegalStateException("La aplicación ya no está instalada")
        } catch (_: RuntimeException) {
            // Un manifiesto muy grande puede no caber en la respuesta del sistema.
            packageManager.getPackageInfo(packageName, PackageManager.GET_PERMISSIONS or signingFlag()) to false
        }
    }

    private fun archiveInfo(file: File): PackageInfo? = try {
        packageManager.getPackageArchiveInfo(file.absolutePath, FULL_FLAGS or signingFlag())
    } catch (_: RuntimeException) {
        null
    }

    @Suppress("DEPRECATION")
    private fun signingFlag(): Int =
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            PackageManager.GET_SIGNING_CERTIFICATES
        } else {
            PackageManager.GET_SIGNATURES
        }

    private fun facts(
        info: PackageInfo,
        application: ApplicationInfo,
        componentsRead: Boolean,
        label: String,
    ): AppFacts {
        val certificate = certificateBytes(info)?.let(::parseCertificate)
        return AppFacts(
            packageName = info.packageName,
            label = label.ifBlank { info.packageName },
            versionName = info.versionName?.trim().orEmpty(),
            versionCode = versionCode(info),
            targetSdk = application.targetSdkVersion,
            minSdk = application.minSdkVersion,
            systemApp = application.flags and ApplicationInfo.FLAG_SYSTEM != 0,
            debuggable = application.flags and ApplicationInfo.FLAG_DEBUGGABLE != 0,
            allowBackup = application.flags and ApplicationInfo.FLAG_ALLOW_BACKUP != 0,
            cleartextTraffic = application.flags and ApplicationInfo.FLAG_USES_CLEARTEXT_TRAFFIC != 0,
            requestedPermissions = info.requestedPermissions?.toList().orEmpty(),
            componentsRead = componentsRead,
            services = info.services?.map { ComponentFact(it.name, it.exported, it.permission) }.orEmpty(),
            receivers = info.receivers?.map { ComponentFact(it.name, it.exported, it.permission) }.orEmpty(),
            providers = info.providers?.map { ComponentFact(it.name, it.exported, providerPermission(it)) }.orEmpty(),
            signerSubject = certificate?.subject,
            signerSha256 = certificate?.sha256,
            signerSha1 = certificate?.sha1,
        )
    }

    private fun providerPermission(provider: ProviderInfo): String? =
        provider.readPermission?.takeIf { it.isNotBlank() } ?: provider.writePermission?.takeIf { it.isNotBlank() }

    private fun versionCode(info: PackageInfo): Long =
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            info.longVersionCode
        } else {
            @Suppress("DEPRECATION")
            info.versionCode.toLong()
        }

    @Suppress("DEPRECATION")
    private fun certificateBytes(info: PackageInfo): ByteArray? =
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            val signing = info.signingInfo
            val list = when {
                signing == null -> null
                signing.hasMultipleSigners() -> signing.apkContentsSigners
                else -> signing.signingCertificateHistory
            }
            list?.firstOrNull()?.toByteArray()
        } else {
            info.signatures?.firstOrNull()?.toByteArray()
        }

    private class CertificateFacts(val subject: String?, val sha256: String, val sha1: String)

    private fun parseCertificate(bytes: ByteArray): CertificateFacts {
        val subject = try {
            val cert = CertificateFactory.getInstance("X.509").generateCertificate(ByteArrayInputStream(bytes))
            (cert as? X509Certificate)?.subjectX500Principal?.name
        } catch (_: Exception) {
            null
        }
        fun hex(algorithm: String) =
            MessageDigest.getInstance(algorithm).digest(bytes).joinToString("") { "%02x".format(it) }
        return CertificateFacts(subject, hex("SHA-256"), hex("SHA-1"))
    }

    private companion object {
        const val MAX_APK_BYTES = 500L * 1024 * 1024

        val FULL_FLAGS = PackageManager.GET_PERMISSIONS or
            PackageManager.GET_SERVICES or
            PackageManager.GET_RECEIVERS or
            PackageManager.GET_PROVIDERS
    }
}
