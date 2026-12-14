package com.example.data.model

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

enum class DomainMatchMode {
    FLEXIBLE,
    EXACT
}

enum class LogGroupingMode {
    FLEXIBLE,
    EXACT,
    NONE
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
    /** Stable id of the current connection (see ConnectionIdentity); empty when it cannot be identified. */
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
    /** Share of time the engine's selector thread was busy in the last window, 0..100. */
    val engineLoadPercent: Int = 0,
    /** Highest load among the recent windows (about the last 15 seconds). */
    val engineLoadPeakPercent: Int = 0,
    val lastError: String? = null
)
