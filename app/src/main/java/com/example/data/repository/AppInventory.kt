package com.example.data.repository

import android.content.Context
import android.content.pm.ApplicationInfo
import android.content.pm.PackageManager
import android.graphics.drawable.Drawable
import com.example.data.model.InstalledAppInfo
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import java.util.concurrent.ConcurrentHashMap

/**
 * Knows which apps are installed and maps UIDs to packages and labels.
 * Holds only runtime caches; it never touches the database.
 */
class AppInventory(private val context: Context) {

    private val pm: PackageManager = context.packageManager

    private val _apps = MutableStateFlow<List<InstalledAppInfo>>(emptyList())
    val apps: StateFlow<List<InstalledAppInfo>> = _apps.asStateFlow()

    private val uidLabels = ConcurrentHashMap<Int, String>()
    private val uidPackages = ConcurrentHashMap<Int, List<String>>()
    private val icons = ConcurrentHashMap<String, Drawable>()

    /** Called with the candidate packages of a UID seen for the first time (packet thread: must not block). */
    @Volatile
    var onNewUidPackages: (List<String>) -> Unit = {}

    private val order = compareBy<InstalledAppInfo> { it.isSystemApp }.thenBy { it.label.lowercase() }

    fun isSystem(packageName: String): Boolean =
        packageName.startsWith("uid:") || _apps.value.firstOrNull { it.packageName == packageName }?.isSystemApp == true

    fun systemPackages(): Set<String> =
        _apps.value.asSequence().filter { it.isSystemApp }.map { it.packageName }.toSet()

    fun reload() {
        val packages = pm.getInstalledPackages(PackageManager.GET_META_DATA)
        val own = context.packageName
        val result = ArrayList<InstalledAppInfo>(packages.size + SPECIAL.size)
        for ((uid, pkg, label) in SPECIAL) {
            result.add(InstalledAppInfo(pkg, uid, label, isSystemApp = true))
            uidLabels[uid] = label
            uidPackages[uid] = listOf(pkg)
        }
        val seen = HashSet<String>(packages.size)
        for (info in packages) {
            if (!seen.add(info.packageName)) continue
            result.add(toInstalledApp(info) ?: continue)
        }
        result.sortWith(order)
        _apps.value = result
    }

    /** Null for this app itself and the Android system UID (those never get rules from the user). */
    private fun toInstalledApp(info: android.content.pm.PackageInfo): InstalledAppInfo? {
        val app = info.applicationInfo ?: return null
        if (info.packageName == context.packageName || app.uid == 1000) return null
        val system = (app.flags and ApplicationInfo.FLAG_SYSTEM) != 0 &&
            (app.flags and ApplicationInfo.FLAG_UPDATED_SYSTEM_APP) == 0
        val label = runCatching { app.loadLabel(pm).toString() }.getOrDefault(info.packageName)
        uidLabels[app.uid] = label
        uidPackages[app.uid] = listOf(info.packageName)
        return InstalledAppInfo(info.packageName, app.uid, label, system)
    }

    /** Install / update event: refreshes exactly one entry instead of re-listing every package. */
    fun upsertPackage(packageName: String) {
        forget(packageName)
        val info = runCatching { pm.getPackageInfo(packageName, PackageManager.GET_META_DATA) }.getOrNull() ?: return
        val entry = toInstalledApp(info) ?: return
        _apps.value = (_apps.value.filter { it.packageName != packageName } + entry).sortedWith(order)
    }

    /** Uninstall event: drops exactly one entry. */
    fun removePackage(packageName: String) {
        forget(packageName)
        _apps.value = _apps.value.filter { it.packageName != packageName }
    }

    fun icon(packageName: String): Drawable? {
        if (packageName.startsWith("uid:")) return null
        icons[packageName]?.let { return it }
        return runCatching { pm.getApplicationIcon(packageName) }.getOrNull()?.also { icons[packageName] = it }
    }

    fun forget(packageName: String) {
        icons.remove(packageName)
        val stale = uidPackages.entries.filter { packageName in it.value }.map { it.key }
        for (uid in stale) {
            uidPackages.remove(uid)
            uidLabels.remove(uid)
        }
    }

    fun packageForUid(uid: Int): String? {
        // Traffic the OS cannot attribute to any UID is a pseudo-app of its own, so it can have rules like any app.
        if (uid < 0) return UNATTRIBUTED_PACKAGE
        SPECIAL.firstOrNull { it.uid == uid }?.let { return it.pkg }
        if (uid == android.os.Process.myUid()) return context.packageName
        uidPackages[uid]?.firstOrNull()?.let { return it }

        val pkgs = runCatching { pm.getPackagesForUid(uid)?.toList() }.getOrNull().orEmpty()
        if (pkgs.isNotEmpty()) {
            onNewUidPackages(pkgs)
            uidPackages[uid] = pkgs
            remember(pkgs.first(), uid)
            return pkgs.first()
        }
        val fallback = "uid:$uid"
        uidPackages[uid] = listOf(fallback)
        remember(fallback, uid)
        return fallback
    }

    fun labelForUid(uid: Int, packageName: String?): String {
        SPECIAL.firstOrNull { it.uid == uid }?.let { return it.label }
        uidLabels[uid]?.let { return it }
        val pkg = packageName ?: packageForUid(uid) ?: return "UID $uid"
        if (pkg.startsWith("uid:")) return unknownComponentLabel(pkg)
        val label = labelOf(pkg)
        uidLabels[uid] = label
        return label
    }

    private fun remember(packageName: String, uid: Int) {
        if (packageName == context.packageName) return
        if (_apps.value.any { it.packageName == packageName }) return
        val label = if (packageName.startsWith("uid:")) unknownComponentLabel(packageName) else labelOf(packageName)
        uidLabels[uid] = label
        val added = InstalledAppInfo(packageName, uid, label, packageName.startsWith("uid:") || uid < 10000)
        // Atomic: resolver workers and the selector thread can both learn a new uid at the same time.
        _apps.update { current ->
            if (current.any { it.packageName == packageName }) current else (current + added).sortedWith(order)
        }
    }

    private fun labelOf(pkg: String): String =
        runCatching { pm.getApplicationInfo(pkg, 0).loadLabel(pm).toString() }.getOrDefault(pkg)

    private fun unknownComponentLabel(pkg: String) = "רכיב מערכת ($pkg)"

    private data class Special(val uid: Int, val pkg: String, val label: String)

    companion object {
        /** Pseudo package for traffic that belongs to no app (owner UID unknown). Part of the IPC contract. */
        const val UNATTRIBUTED_PACKAGE = "uid:-1"

        private val SPECIAL = listOf(
            Special(-1, UNATTRIBUTED_PACKAGE, "תעבורה ללא אפליקציה"),
            Special(1000, "uid:1000", "מערכת אנדרואיד (UID 1000)"),
            Special(0, "uid:0", "ליבה ו-Root (UID 0)"),
            Special(1051, "uid:1051", "שירות DNS מערכתי (Netd)")
        )
    }
}
