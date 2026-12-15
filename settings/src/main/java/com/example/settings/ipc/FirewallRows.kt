package com.example.settings.ipc

import com.example.settings.model.ConnectionIdentity
import com.example.settings.model.AppRuleAction
import com.example.settings.model.AppRuleEntity
import com.example.settings.model.AppSignatureInfo
import com.example.settings.model.ConditionScope
import com.example.settings.model.ConnectionLogEntity
import com.example.settings.model.DomainFilterMode
import com.example.settings.model.DomainListType
import com.example.settings.model.DomainMatchMode
import com.example.settings.model.DomainRuleEntity
import com.example.settings.model.FilterProvider
import com.example.settings.model.FirewallSettings
import com.example.settings.model.InstalledAppInfo
import com.example.settings.model.LogGroupingMode
import com.example.settings.model.NetworkContext
import com.example.settings.model.NetworkTransport
import com.example.settings.model.VpnStats

/** Row -> model mappers for every provider table (column names are the wire contract). */
internal object FirewallRows {

    fun vpnStats(r: RowReader) = VpnStats(
        isRunning = r.bool("vpn_running"),
        isAlwaysOnDetected = r.bool("vpn_always_on"),
        activeTcpSessions = r.int("active_tcp"),
        activeUdpSessions = r.int("active_udp"),
        allowedPackets = r.long("allowed_packets"),
        blockedPackets = r.long("blocked_packets"),
        bytesForwarded = r.long("bytes_forwarded"),
        engineLoadPercent = r.int("engine_load"),
        engineLoadPeakPercent = r.int("engine_load_peak"),
        lastError = r.string("last_error")
    )

    fun networkContext(r: RowReader) = NetworkContext(
        transport = r.enum("net_transport", NetworkTransport.UNKNOWN),
        provider = r.enum("net_provider", FilterProvider.UNKNOWN),
        isConnected = r.bool("net_connected"),
        carrierOrNetworkName = r.string("net_carrier").orEmpty(),
        interfaceName = r.string("net_iface").orEmpty(),
        dnsServers = r.string("net_dns").orEmpty().split(',').filter { it.isNotBlank() },
        probeSummary = r.string("net_probe_summary").orEmpty(),
        lastProbeTimestampMs = r.long("net_probe_ts"),
        isManualProviderOverride = r.bool("net_manual_override"),
        netfreeCertInstalled = r.bool("net_nf_cert"),
        etrogCertInstalled = r.bool("net_etrog_cert"),
        localCaInstalled = r.bool("net_local_ca_installed"),
        connectionKey = r.string("net_connection_key").orEmpty(),
        connectionLabel = r.string("net_connection_label").orEmpty()
    )

    fun settings(r: RowReader) = FirewallSettings(
        vpnDesiredEnabled = r.bool("set_vpn_desired"),
        defaultNewAppAction = r.enum("set_default_new_app", AppRuleAction.BLOCK),
        defaultSystemAppAction = r.enum("set_default_system_app", AppRuleAction.BLOCK),
        globalDomainMode = r.enum("set_global_domain_mode", DomainFilterMode.WHITELIST_ONLY),
        domainMatchMode = r.enum("set_domain_match_mode", DomainMatchMode.FLEXIBLE),
        logGroupingMode = r.enum("set_log_grouping_mode", LogGroupingMode.EXACT),
        loggingEnabled = r.bool("set_logging_enabled", default = true),
        showSystemApps = r.bool("set_show_system_apps"),
        autoProbeOnNetworkChange = r.bool("set_auto_probe", default = true),
        netfreeProbeUrl = r.string("set_nf_url").orEmpty(),
        etrogProbeHost = r.string("set_etrog_host").orEmpty(),
        etrogKeywords = r.string("set_etrog_keywords").orEmpty(),
        manualProviderOverride = r.string("set_manual_provider")
            ?.takeIf { it.isNotBlank() }
            ?.let { raw -> runCatching { enumValueOf<FilterProvider>(raw) }.getOrDefault(FilterProvider.UNKNOWN) },
        advancedSignatureProtection = r.bool("set_advanced_sig_protection"),
        allowedConnections = ConnectionIdentity.decodeSet(r.string("set_allowed_connections")),
        appAllowedConnections = ConnectionIdentity.decodeAppMap(r.string("set_app_allowed_connections")),
        knownConnections = ConnectionIdentity.decodeKnown(r.string("set_known_connections"))
    )

    fun installedApp(r: RowReader) = InstalledAppInfo(
        packageName = r.string("package_name").orEmpty(),
        uid = r.int("uid"),
        label = r.string("label").orEmpty(),
        isSystemApp = r.bool("is_system")
    )

    fun appRule(r: RowReader) = AppRuleEntity(
        packageName = r.string("package_name").orEmpty(),
        defaultAction = r.enum("default_action", AppRuleAction.ALLOW),
        wifiAction = r.enum("wifi_action", AppRuleAction.INHERIT),
        cellularAction = r.enum("cellular_action", AppRuleAction.INHERIT),
        netfreeAction = r.enum("netfree_action", AppRuleAction.INHERIT),
        etrogAction = r.enum("etrog_action", AppRuleAction.INHERIT),
        domainFilterMode = r.enum("domain_filter_mode", DomainFilterMode.USE_GLOBAL),
        updatedAt = r.long("updated_at")
    )

    fun domainRule(r: RowReader) = DomainRuleEntity(
        id = r.long("id"),
        pattern = r.string("pattern").orEmpty(),
        pathPattern = r.string("path_pattern"),
        includeSubpaths = r.bool("include_subpaths", default = true),
        listType = r.enum("list_type", DomainListType.BLACKLIST),
        scope = r.enum("scope", ConditionScope.ALWAYS),
        matchMode = r.enum("match_mode", DomainMatchMode.FLEXIBLE),
        packageName = r.string("package_name"),
        enabled = r.bool("enabled"),
        createdAt = r.long("created_at")
    )

    fun log(r: RowReader) = ConnectionLogEntity(
        id = r.long("id"),
        timestamp = r.long("timestamp"),
        uid = r.int("uid"),
        packageName = r.string("package_name").orEmpty(),
        appLabel = r.string("app_label").orEmpty(),
        destinationIp = r.string("dst_ip").orEmpty(),
        destinationPort = r.int("dst_port"),
        protocol = r.string("protocol").orEmpty(),
        domain = r.string("domain"),
        allowed = r.bool("allowed"),
        reason = r.string("reason").orEmpty(),
        transport = r.enum("transport", NetworkTransport.UNKNOWN),
        provider = r.enum("provider", FilterProvider.UNKNOWN)
    )

    fun signature(r: RowReader) = AppSignatureInfo(
        packageName = r.string("package_name").orEmpty(),
        signatureSha256 = r.string("signature_sha256").orEmpty(),
        recordedAt = r.long("recorded_at")
    )
}
