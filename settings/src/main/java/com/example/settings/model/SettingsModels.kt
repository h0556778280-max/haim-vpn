package com.example.settings.model

enum class AppRuleAction {
    INHERIT,
    ALLOW,
    BLOCK,
    DOMAIN_FILTER
}

enum class DomainFilterMode {
    USE_GLOBAL,
    BLACKLIST_ONLY,
    WHITELIST_ONLY
}

enum class DomainMatchMode {
    FLEXIBLE,
    EXACT
}

enum class LogGroupingMode {
    FLEXIBLE,
    EXACT,
    NONE
}

enum class NetworkTransport {
    UNKNOWN,
    WIFI,
    CELLULAR,
    ETHERNET
}

enum class FilterProvider {
    UNKNOWN,
    STANDARD,
    NETFREE,
    ETROG
}

enum class ConditionScope {
    ALWAYS,
    WIFI_ONLY,
    CELLULAR_ONLY,
    NETFREE_ONLY,
    ETROG_ONLY
}

enum class DomainListType {
    WHITELIST,
    BLACKLIST
}

enum class ConnectionState {
    CONNECTING,
    CONNECTED,
    VPN_APP_MISSING,
    SIGNATURE_MISMATCH,
    ERROR
}

data class NetworkContext(
    val transport: NetworkTransport = NetworkTransport.UNKNOWN,
    val provider: FilterProvider = FilterProvider.UNKNOWN,
    val isConnected: Boolean = false,
    val carrierOrNetworkName: String = "",
    val interfaceName: String = "",
    val dnsServers: List<String> = emptyList(),
    val probeSummary: String = "",
    val lastProbeTimestampMs: Long = 0L,
    val isManualProviderOverride: Boolean = false,
    val netfreeCertInstalled: Boolean = false,
    val etrogCertInstalled: Boolean = false,
    val localCaInstalled: Boolean = false,
    val connectionKey: String = "",
    val connectionLabel: String = ""
)

data class InstalledAppInfo(
    val packageName: String,
    val uid: Int,
    val label: String,
    val isSystemApp: Boolean
)

data class VpnStats(
    val isRunning: Boolean = false,
    val isAlwaysOnDetected: Boolean = false,
    val activeTcpSessions: Int = 0,
    val activeUdpSessions: Int = 0,
    val allowedPackets: Long = 0L,
    val blockedPackets: Long = 0L,
    val bytesForwarded: Long = 0L,
    val engineLoadPercent: Int = 0,
    val engineLoadPeakPercent: Int = 0,
    val lastError: String? = null
)

data class FirewallSettings(
    val vpnDesiredEnabled: Boolean = false,
    val defaultNewAppAction: AppRuleAction = AppRuleAction.BLOCK,
    val defaultSystemAppAction: AppRuleAction = AppRuleAction.BLOCK,
    val globalDomainMode: DomainFilterMode = DomainFilterMode.WHITELIST_ONLY,
    val domainMatchMode: DomainMatchMode = DomainMatchMode.FLEXIBLE,
    val logGroupingMode: LogGroupingMode = LogGroupingMode.EXACT,
    val loggingEnabled: Boolean = true,
    val showSystemApps: Boolean = false,
    val autoProbeOnNetworkChange: Boolean = true,
    val netfreeProbeUrl: String = "https://api.internal.netfree.link/user/0",
    val etrogProbeHost: String = "welcome.etrog.net.il",
    val etrogKeywords: String = "etrog,rimon,netspark",
    val manualProviderOverride: FilterProvider? = null,
    val advancedSignatureProtection: Boolean = false,
    val allowedConnections: Set<String> = emptySet(),
    val appAllowedConnections: Map<String, Set<String>> = emptyMap(),
    val knownConnections: List<KnownConnection> = emptyList()
)

data class AppRuleEntity(
    val packageName: String,
    val defaultAction: AppRuleAction = AppRuleAction.BLOCK,
    val wifiAction: AppRuleAction = AppRuleAction.INHERIT,
    val cellularAction: AppRuleAction = AppRuleAction.INHERIT,
    val netfreeAction: AppRuleAction = AppRuleAction.INHERIT,
    val etrogAction: AppRuleAction = AppRuleAction.INHERIT,
    val domainFilterMode: DomainFilterMode = DomainFilterMode.USE_GLOBAL,
    val updatedAt: Long = 0L
)

data class AppSignatureInfo(
    val packageName: String,
    val signatureSha256: String,
    val recordedAt: Long = 0L
)

data class DomainRuleEntity(
    val id: Long = 0L,
    val pattern: String,
    val pathPattern: String? = null,
    val includeSubpaths: Boolean = true,
    val listType: DomainListType,
    val scope: ConditionScope = ConditionScope.ALWAYS,
    val matchMode: DomainMatchMode = DomainMatchMode.FLEXIBLE,
    val packageName: String? = null,
    val enabled: Boolean = true,
    val createdAt: Long = 0L
)

data class ConnectionLogEntity(
    val id: Long = 0L,
    val timestamp: Long = 0L,
    val uid: Int,
    val packageName: String,
    val appLabel: String,
    val destinationIp: String,
    val destinationPort: Int,
    val protocol: String,
    val domain: String?,
    val allowed: Boolean,
    val reason: String,
    val transport: NetworkTransport,
    val provider: FilterProvider
)

fun resolveEffectiveAppAction(
    app: InstalledAppInfo,
    rule: AppRuleEntity?,
    settings: FirewallSettings,
    networkContext: NetworkContext
): Pair<AppRuleAction, DomainFilterMode> {
    val fallback = if (app.isSystemApp || app.packageName.startsWith("uid:")) {
        settings.defaultSystemAppAction
    } else {
        settings.defaultNewAppAction
    }
    val resolvedFallback = if (fallback == AppRuleAction.INHERIT) AppRuleAction.BLOCK else fallback

    if (rule == null) {
        return resolvedFallback to settings.globalDomainMode
    }

    val effectiveMode = if (rule.domainFilterMode == DomainFilterMode.USE_GLOBAL) {
        settings.globalDomainMode
    } else {
        rule.domainFilterMode
    }

    val providerOverride = when (networkContext.provider) {
        FilterProvider.NETFREE -> rule.netfreeAction
        FilterProvider.ETROG -> rule.etrogAction
        else -> AppRuleAction.INHERIT
    }
    if (providerOverride != AppRuleAction.INHERIT) {
        return providerOverride to effectiveMode
    }

    val transportOverride = when (networkContext.transport) {
        NetworkTransport.WIFI -> rule.wifiAction
        NetworkTransport.CELLULAR -> rule.cellularAction
        else -> AppRuleAction.INHERIT
    }
    if (transportOverride != AppRuleAction.INHERIT) {
        return transportOverride to effectiveMode
    }

    val baseAction = if (rule.defaultAction != AppRuleAction.INHERIT) {
        rule.defaultAction
    } else {
        resolvedFallback
    }
    return baseAction to effectiveMode
}
