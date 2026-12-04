package com.lumina.security.data.local

import android.app.AppOpsManager
import android.app.usage.NetworkStats
import android.app.usage.NetworkStatsManager
import android.app.usage.UsageStatsManager
import android.content.Context
import android.content.pm.ApplicationInfo
import android.content.pm.PackageManager
import android.net.ConnectivityManager
import android.os.Build
import android.os.Process
import com.lumina.security.core.activity.AppUsage
import com.lumina.security.domain.AppActivitySource

/**
 * Lee `UsageStatsManager` y `NetworkStatsManager`. Ambos exigen el acceso de uso,
 * que el usuario concede a mano en Ajustes. No ejecuta ni intercepta ninguna aplicación.
 */
class AndroidAppActivitySource(
    private val context: Context,
    private val clock: () -> Long = { System.currentTimeMillis() },
) : AppActivitySource {
    private val packageManager = context.packageManager

    override fun accessGranted(): Boolean {
        val ops = context.getSystemService(Context.APP_OPS_SERVICE) as AppOpsManager
        val mode = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            ops.unsafeCheckOpNoThrow(AppOpsManager.OPSTR_GET_USAGE_STATS, Process.myUid(), context.packageName)
        } else {
            @Suppress("DEPRECATION")
            ops.checkOpNoThrow(AppOpsManager.OPSTR_GET_USAGE_STATS, Process.myUid(), context.packageName)
        }
        return mode == AppOpsManager.MODE_ALLOWED
    }

    override fun read(days: Int): List<AppUsage> {
        if (!accessGranted()) return emptyList()
        val end = clock()
        val begin = end - days * DAY_MILLIS
        val usage = context.getSystemService(Context.USAGE_STATS_SERVICE) as UsageStatsManager
        val stats = usage.queryAndAggregateUsageStats(begin, end)
        val mobile = bytesByUid(ConnectivityManager.TYPE_MOBILE, begin, end)
        val wifi = bytesByUid(ConnectivityManager.TYPE_WIFI, begin, end)
        val packages = LinkedHashSet<String>()
        packages += stats.keys
        return packages.map { name ->
            val info = applicationInfo(name)
            val uid = info?.uid
            val entry = stats[name]
            AppUsage(
                packageName = name,
                label = info?.let { packageManager.getApplicationLabel(it).toString().trim() }
                    ?.takeIf { it.isNotEmpty() } ?: name,
                visible = info != null,
                systemApp = info != null && (info.flags and ApplicationInfo.FLAG_SYSTEM) != 0,
                foregroundMillis = entry?.totalTimeInForeground ?: 0L,
                lastUsedEpochMillis = entry?.lastTimeUsed ?: 0L,
                mobileBytes = if (uid != null && mobile != null) mobile[uid] ?: 0L else null,
                wifiBytes = if (uid != null && wifi != null) wifi[uid] ?: 0L else null,
            )
        }
    }

    private fun applicationInfo(packageName: String): ApplicationInfo? = try {
        packageManager.getApplicationInfo(packageName, 0)
    } catch (_: PackageManager.NameNotFoundException) {
        null
    }

    /** Devuelve null si el sistema no deja leer ese tipo de red; no se inventa un cero. */
    private fun bytesByUid(networkType: Int, begin: Long, end: Long): Map<Int, Long>? {
        val manager = context.getSystemService(Context.NETWORK_STATS_SERVICE) as NetworkStatsManager
        val totals = HashMap<Int, Long>()
        return try {
            val summary = manager.querySummary(networkType, null, begin, end)
            val bucket = NetworkStats.Bucket()
            while (summary.hasNextBucket()) {
                summary.getNextBucket(bucket)
                totals[bucket.uid] = (totals[bucket.uid] ?: 0L) + bucket.rxBytes + bucket.txBytes
            }
            summary.close()
            totals
        } catch (_: SecurityException) {
            null
        } catch (_: RuntimeException) {
            null
        }
    }

    private companion object {
        const val DAY_MILLIS = 24L * 60L * 60L * 1000L
    }
}
