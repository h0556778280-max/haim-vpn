package com.example

import com.example.data.model.AppRuleAction
import com.example.data.model.ConditionScope
import com.example.data.model.DomainFilterMode
import com.example.data.model.KnownConnection
import com.example.data.model.DomainListType
import com.example.data.model.DomainMatchMode
import com.example.data.model.FilterProvider
import com.example.data.model.LogGroupingMode

/** Live counters of the engine. */
data class UiStats(
    val activeTcp: Int = 0,
    val activeUdp: Int = 0,
    val allowedPackets: Long = 0,
    val blockedPackets: Long = 0,
    val bytesForwarded: Long = 0,
    val engineLoad: Int = 0,
    val engineLoadPeak: Int = 0,
    val alwaysOn: Boolean = false
)

/** Everything the settings app can configure, as plain values. The VPN app only displays it. */
data class UiSettings(
    val defaultNewApp: AppRuleAction = AppRuleAction.BLOCK,
    val defaultSystemApp: AppRuleAction = AppRuleAction.BLOCK,
    val globalDomainMode: DomainFilterMode = DomainFilterMode.WHITELIST_ONLY,
    val domainMatchMode: DomainMatchMode = DomainMatchMode.FLEXIBLE,
    val logGrouping: LogGroupingMode = LogGroupingMode.EXACT,
    val loggingEnabled: Boolean = true,
    val autoProbe: Boolean = true,
    val netfreeUrl: String = "",
    val etrogHost: String = "",
    val etrogKeywords: String = "",
    val manualProvider: FilterProvider? = null,
    val advancedSignatureProtection: Boolean = false,
    val protectedSignatureCount: Int = 0,
    val allowedConnections: Set<String> = emptySet(),
    val appAllowedConnections: Map<String, Set<String>> = emptyMap(),
    val knownConnections: List<KnownConnection> = emptyList()
)

/** Technical details of the current network and the certificates relevant to filtering. */
data class UiNetworkDetails(
    val interfaceName: String = "",
    val dnsServers: List<String> = emptyList(),
    val lastProbeMs: Long = 0L,
    val netfreeCert: Boolean = false,
    val etrogCert: Boolean = false,
    val localCa: Boolean = false,
    val connectionKey: String = "",
    val connectionLabel: String = ""
)

/** An app's own rule. Null on [UiApp.rule] means the app was never configured and only the defaults apply. */
data class UiAppRule(
    val default: AppRuleAction,
    val wifi: AppRuleAction,
    val cellular: AppRuleAction,
    val netfree: AppRuleAction,
    val etrog: AppRuleAction,
    val domainFilterMode: DomainFilterMode
)

data class UiApp(
    val packageName: String,
    val label: String,
    val isSystem: Boolean,
    val rule: UiAppRule?,
    val domainRuleCount: Int,
    val signatureProtected: Boolean,
    /** Names of this app's own "only through these connections" list; empty when it follows the global list. */
    val allowedConnections: String = ""
)

data class UiDomainRule(
    val id: Long,
    val pattern: String,
    val path: String?,
    val includeSubpaths: Boolean,
    val listType: DomainListType,
    val scope: ConditionScope,
    val matchMode: DomainMatchMode,
    val packageName: String?,
    val enabled: Boolean
)
