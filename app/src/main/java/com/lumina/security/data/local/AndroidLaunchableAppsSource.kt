package com.lumina.security.data.local

import android.content.Context
import android.content.Intent
import android.content.pm.ApplicationInfo
import android.content.pm.PackageInfo
import android.content.pm.PackageManager
import android.os.Build
import com.lumina.security.core.apps.AppInventory
import com.lumina.security.core.apps.AppSight
import com.lumina.security.domain.LaunchableAppsSource

/**
 * Lee los paquetes que la visibilidad del manifiesto deja ver.
 * No pide QUERY_ALL_PACKAGES. No abre archivos ni datos de esas aplicaciones.
 */
class AndroidLaunchableAppsSource(
    context: Context,
) : LaunchableAppsSource {
    private val packageManager = context.packageManager
    private val selfPackage = context.packageName

    override fun read(): List<AppSight> {
        val launcherLabels = launcherLabels()
        val visible = LinkedHashMap<String, ApplicationInfo>()
        packageManager.getInstalledApplications(0).forEach { info ->
            visible[info.packageName] = info
        }
        launcherLabels.keys.forEach { packageName ->
            if (packageName in visible) return@forEach
            val info = applicationInfo(packageName) ?: return@forEach
            visible[packageName] = info
        }
        return AppInventory.ordered(
            visible.map { (packageName, info) ->
                sight(
                    packageName = packageName,
                    launcherLabel = launcherLabels[packageName],
                    applicationInfo = info,
                    launchable = packageName in launcherLabels,
                )
            },
        )
    }

    private fun launcherLabels(): Map<String, String> {
        val intent = Intent(Intent.ACTION_MAIN).addCategory(Intent.CATEGORY_LAUNCHER)
        val labels = LinkedHashMap<String, String>()
        packageManager.queryIntentActivities(intent, 0).forEach { info ->
            val packageName = info.activityInfo?.packageName ?: return@forEach
            if (packageName in labels) return@forEach
            val label = info.loadLabel(packageManager)?.toString()?.trim().orEmpty()
            labels[packageName] = label.ifEmpty { packageName }
        }
        return labels
    }

    private fun sight(
        packageName: String,
        launcherLabel: String?,
        applicationInfo: ApplicationInfo,
        launchable: Boolean,
    ): AppSight {
        val info = packageInfo(packageName)
        val granted = grantedPermissions(info)
        val installer = installerPackage(packageName)
        val systemApp = (applicationInfo.flags and ApplicationInfo.FLAG_SYSTEM) != 0
        val label = launcherLabel?.takeIf { it.isNotBlank() }
            ?: applicationInfo.loadLabel(packageManager)?.toString()?.trim().orEmpty()
        return AppSight(
            packageName = packageName,
            label = label.ifEmpty { packageName },
            installerPackage = installer,
            tags = AppInventory.tagsOf(packageName, systemApp, installer, selfPackage),
            firstInstallTime = info?.firstInstallTime ?: 0L,
            lastUpdateTime = info?.lastUpdateTime ?: 0L,
            systemApp = systemApp,
            launchable = launchable,
            grantedRisk = AppInventory.grantedRisk(granted),
            versionName = info?.versionName?.trim().orEmpty(),
            versionCode = info?.let(::versionCode) ?: 0L,
        )
    }

    private fun versionCode(info: PackageInfo): Long =
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            info.longVersionCode
        } else {
            @Suppress("DEPRECATION")
            info.versionCode.toLong()
        }

    private fun packageInfo(packageName: String): PackageInfo? = try {
        packageManager.getPackageInfo(packageName, PackageManager.GET_PERMISSIONS)
    } catch (_: PackageManager.NameNotFoundException) {
        null
    }

    private fun grantedPermissions(info: PackageInfo?): List<String> {
        val requested = info?.requestedPermissions ?: return emptyList()
        val flags = info.requestedPermissionsFlags ?: return emptyList()
        return requested.filterIndexed { index, _ ->
            val flag = flags.getOrNull(index) ?: 0
            flag and PackageInfo.REQUESTED_PERMISSION_GRANTED != 0
        }
    }

    private fun applicationInfo(packageName: String): ApplicationInfo? = try {
        packageManager.getApplicationInfo(packageName, 0)
    } catch (_: PackageManager.NameNotFoundException) {
        null
    }

    private fun installerPackage(packageName: String): String? = try {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            packageManager.getInstallSourceInfo(packageName).installingPackageName
        } else {
            @Suppress("DEPRECATION")
            packageManager.getInstallerPackageName(packageName)
        }
    } catch (_: PackageManager.NameNotFoundException) {
        null
    }
}
