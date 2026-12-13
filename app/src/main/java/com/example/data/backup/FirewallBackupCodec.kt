package com.example.data.backup

import com.example.data.db.AppRuleEntity
import com.example.data.db.AppSignatureEntity
import com.example.data.db.DomainRuleEntity
import com.example.data.model.AppRuleAction
import com.example.data.model.ConditionScope
import com.example.data.model.DomainFilterMode
import com.example.data.model.DomainListType
import com.example.data.model.DomainMatchMode
import com.example.data.model.FilterProvider
import com.example.data.model.LogGroupingMode
import com.example.data.model.ConnectionIdentity
import com.example.data.preferences.FirewallSettings
import com.example.domain.RuleEvaluator

data class BackupPayload(
    val settings: FirewallSettings,
    val appRules: List<AppRuleEntity>,
    val domainRules: List<DomainRuleEntity>,
    val appSignatures: List<AppSignatureEntity> = emptyList()
)

/**
 * Reads and writes the backup file. The file layout is a contract with existing backups: names and
 * value spellings must not change. Decoding is forgiving per field (unknown values fall back to the
 * safe default) but strict about the file itself (format id, version, settings block).
 */
object FirewallBackupCodec {
    const val FORMAT_ID = "netwall_backup"
    const val CURRENT_VERSION = 1

    // ---------------------------------------------------------------------------------------------
    // Encode
    // ---------------------------------------------------------------------------------------------

    fun encode(
        settings: FirewallSettings,
        appRules: List<AppRuleEntity>,
        domainRules: List<DomainRuleEntity>,
        appSignatures: List<AppSignatureEntity> = emptyList(),
        exportedAtMs: Long = System.currentTimeMillis()
    ): String {
        val root = linkedMapOf<String, Any?>(
            "format" to FORMAT_ID,
            "version" to CURRENT_VERSION,
            "exportedAt" to exportedAtMs,
            "settings" to settingsToJson(settings),
            "appRules" to appRules.map(::appRuleToJson),
            "domainRules" to domainRules.map(::domainRuleToJson),
            "appSignatures" to appSignatures.map(::signatureToJson)
        )
        return MiniJson.stringify(root, indent = 0)
    }

    private fun settingsToJson(s: FirewallSettings) = linkedMapOf<String, Any?>(
        "defaultNewAppAction" to s.defaultNewAppAction.name,
        "defaultSystemAppAction" to s.defaultSystemAppAction.name,
        "globalDomainMode" to s.globalDomainMode.name,
        "domainMatchMode" to s.domainMatchMode.name,
        "logGroupingMode" to s.logGroupingMode.name,
        "loggingEnabled" to s.loggingEnabled,
        "showSystemApps" to s.showSystemApps,
        "autoProbeOnNetworkChange" to s.autoProbeOnNetworkChange,
        "netfreeProbeUrl" to s.netfreeProbeUrl,
        "etrogProbeHost" to s.etrogProbeHost,
        "etrogKeywords" to s.etrogKeywords,
        "manualProviderOverride" to s.manualProviderOverride?.name,
        "advancedSignatureProtection" to s.advancedSignatureProtection,
        "allowedConnections" to ConnectionIdentity.encodeSet(s.allowedConnections),
        "appAllowedConnections" to ConnectionIdentity.encodeAppMap(s.appAllowedConnections),
        "knownConnections" to ConnectionIdentity.encodeKnown(s.knownConnections)
    )

    private fun appRuleToJson(r: AppRuleEntity) = linkedMapOf<String, Any?>(
        "packageName" to r.packageName,
        "defaultAction" to r.defaultAction.name,
        "wifiAction" to r.wifiAction.name,
        "cellularAction" to r.cellularAction.name,
        "netfreeAction" to r.netfreeAction.name,
        "etrogAction" to r.etrogAction.name,
        "domainFilterMode" to r.domainFilterMode.name,
        "updatedAt" to r.updatedAt
    )

    private fun domainRuleToJson(r: DomainRuleEntity) = linkedMapOf<String, Any?>(
        "pattern" to r.pattern,
        "pathPattern" to r.pathPattern,
        "includeSubpaths" to r.includeSubpaths,
        "listType" to r.listType.name,
        "scope" to r.scope.name,
        "matchMode" to r.matchMode.name,
        "packageName" to r.packageName,
        "enabled" to r.enabled,
        "createdAt" to r.createdAt
    )

    private fun signatureToJson(s: AppSignatureEntity) = linkedMapOf<String, Any?>(
        "packageName" to s.packageName,
        "signatureSha256" to s.signatureSha256,
        "recordedAt" to s.recordedAt
    )

    // ---------------------------------------------------------------------------------------------
    // Decode
    // ---------------------------------------------------------------------------------------------

    fun decode(jsonString: String): BackupPayload {
        val root = try {
            MiniJson.parseObject(jsonString)
        } catch (_: Exception) {
            throw IllegalArgumentException("קובץ הגיבוי אינו בפורמט JSON תקין")
        }
        if (root["format"] as? String != FORMAT_ID) {
            throw IllegalArgumentException("קובץ זה אינו קובץ גיבוי של חומת רשת")
        }
        if (((root["version"] as? Number)?.toInt() ?: 0) < 1) {
            throw IllegalArgumentException("גרסת קובץ הגיבוי אינה נתמכת")
        }
        @Suppress("UNCHECKED_CAST")
        val settingsObj = root["settings"] as? Map<String, Any?>
            ?: throw IllegalArgumentException("קובץ הגיבוי חסר הגדרות כלליות")

        val settings = settingsFromJson(settingsObj)
        return BackupPayload(
            settings = settings,
            appRules = objects(root["appRules"]).mapNotNull(::appRuleFromJson).distinctBy { it.packageName },
            domainRules = objects(root["domainRules"]).mapNotNull { domainRuleFromJson(it, settings.domainMatchMode) },
            appSignatures = objects(root["appSignatures"]).mapNotNull(::signatureFromJson)
                .distinctBy { it.packageName }
        )
    }

    private fun settingsFromJson(o: Map<String, Any?>): FirewallSettings {
        val d = FirewallSettings()
        fun text(key: String, default: String) = (o[key] as? String)?.trim()?.ifEmpty { default } ?: default
        return FirewallSettings(
            vpnDesiredEnabled = false,
            defaultNewAppAction = enumOr(o["defaultNewAppAction"], d.defaultNewAppAction).concrete(),
            defaultSystemAppAction = enumOr(o["defaultSystemAppAction"], d.defaultSystemAppAction).concrete(),
            globalDomainMode = enumOr(o["globalDomainMode"], d.globalDomainMode).let {
                if (it == DomainFilterMode.USE_GLOBAL) DomainFilterMode.WHITELIST_ONLY else it
            },
            domainMatchMode = enumOr(o["domainMatchMode"], d.domainMatchMode),
            logGroupingMode = enumOr<LogGroupingMode>(o["logGroupingMode"], d.logGroupingMode),
            loggingEnabled = o["loggingEnabled"] as? Boolean ?: d.loggingEnabled,
            showSystemApps = o["showSystemApps"] as? Boolean ?: d.showSystemApps,
            autoProbeOnNetworkChange = o["autoProbeOnNetworkChange"] as? Boolean ?: d.autoProbeOnNetworkChange,
            netfreeProbeUrl = text("netfreeProbeUrl", d.netfreeProbeUrl),
            etrogProbeHost = text("etrogProbeHost", d.etrogProbeHost),
            etrogKeywords = text("etrogKeywords", d.etrogKeywords),
            manualProviderOverride = enumOrNull<FilterProvider>(o["manualProviderOverride"]),
            advancedSignatureProtection = o["advancedSignatureProtection"] as? Boolean
                ?: d.advancedSignatureProtection,
            // Added later: files made before simply have no connection lists.
            allowedConnections = ConnectionIdentity.decodeSet(o["allowedConnections"] as? String),
            appAllowedConnections = ConnectionIdentity.decodeAppMap(o["appAllowedConnections"] as? String),
            knownConnections = ConnectionIdentity.decodeKnown(o["knownConnections"] as? String)
        )
    }

    private fun appRuleFromJson(o: Map<String, Any?>): AppRuleEntity? {
        val pkg = (o["packageName"] as? String)?.trim().orEmpty()
        if (pkg.isEmpty()) return null
        return AppRuleEntity(
            packageName = pkg,
            defaultAction = enumOr(o["defaultAction"], AppRuleAction.BLOCK),
            wifiAction = enumOr(o["wifiAction"], AppRuleAction.INHERIT),
            cellularAction = enumOr(o["cellularAction"], AppRuleAction.INHERIT),
            netfreeAction = enumOr(o["netfreeAction"], AppRuleAction.INHERIT),
            etrogAction = enumOr(o["etrogAction"], AppRuleAction.INHERIT),
            domainFilterMode = enumOr(o["domainFilterMode"], DomainFilterMode.USE_GLOBAL),
            updatedAt = (o["updatedAt"] as? Number)?.toLong() ?: System.currentTimeMillis()
        )
    }

    private fun domainRuleFromJson(o: Map<String, Any?>, defaultMatch: DomainMatchMode): DomainRuleEntity? {
        val (host, pathInPattern) = RuleEvaluator.parseDomainAndPath((o["pattern"] as? String).orEmpty())
            ?: return null
        val explicitPath = RuleEvaluator.normalizePathPattern(o["pathPattern"] as? String)
        return DomainRuleEntity(
            id = 0L,
            pattern = host,
            pathPattern = explicitPath ?: pathInPattern,
            includeSubpaths = o["includeSubpaths"] as? Boolean ?: true,
            listType = enumOr(o["listType"], DomainListType.BLACKLIST),
            scope = enumOr(o["scope"], ConditionScope.ALWAYS),
            matchMode = enumOr(o["matchMode"], defaultMatch),
            packageName = (o["packageName"] as? String)?.trim()?.takeIf { it.isNotEmpty() },
            enabled = o["enabled"] as? Boolean ?: true,
            createdAt = (o["createdAt"] as? Number)?.toLong() ?: System.currentTimeMillis()
        )
    }

    private fun signatureFromJson(o: Map<String, Any?>): AppSignatureEntity? {
        val pkg = (o["packageName"] as? String)?.trim().orEmpty()
        val sha = (o["signatureSha256"] as? String)?.trim()?.uppercase().orEmpty()
        if (pkg.isEmpty() || sha.isEmpty()) return null
        return AppSignatureEntity(
            packageName = pkg,
            signatureSha256 = sha,
            recordedAt = (o["recordedAt"] as? Number)?.toLong() ?: System.currentTimeMillis()
        )
    }

    // ---------------------------------------------------------------------------------------------
    // Helpers
    // ---------------------------------------------------------------------------------------------

    @Suppress("UNCHECKED_CAST")
    private fun objects(value: Any?): List<Map<String, Any?>> =
        (value as? List<*>).orEmpty().mapNotNull { it as? Map<String, Any?> }

    private fun AppRuleAction.concrete() = if (this == AppRuleAction.INHERIT) AppRuleAction.BLOCK else this

    private inline fun <reified T : Enum<T>> enumOr(raw: Any?, fallback: T): T =
        enumOrNull<T>(raw) ?: fallback

    private inline fun <reified T : Enum<T>> enumOrNull(raw: Any?): T? {
        val name = (raw as? String)?.takeIf { it.isNotBlank() } ?: return null
        return enumValues<T>().firstOrNull { it.name == name }
    }
}
