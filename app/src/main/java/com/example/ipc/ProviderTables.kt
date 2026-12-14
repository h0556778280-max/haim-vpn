package com.example.ipc

import android.database.MatrixCursor
import com.example.data.db.AppRuleEntity
import com.example.data.db.AppSignatureEntity
import com.example.data.db.ConnectionLogEntity
import com.example.data.db.DomainRuleEntity
import com.example.data.model.ConnectionIdentity
import com.example.data.model.InstalledAppInfo
import com.example.data.model.NetworkContext
import com.example.data.model.VpnStats
import com.example.data.preferences.FirewallSettings

/**
 * One provider table: ordered columns, each with the accessor that produces its value.
 * Column names and row values come from the same list, so they cannot drift apart.
 */
internal class TableSpec<T>(private val columns: List<Column<T>>) {
    class Column<T>(val name: String, val value: (T) -> Any?)

    val columnNames: Array<String> = columns.map { it.name }.toTypedArray()

    fun cursor(rows: List<T>): MatrixCursor {
        val cursor = MatrixCursor(columnNames, rows.size)
        for (row in rows) cursor.addRow(Array(columns.size) { columns[it].value(row) })
        return cursor
    }
}

/** Everything the status row exposes, captured at one instant. */
internal class StatusSnapshot(
    val stats: VpnStats,
    val net: NetworkContext,
    val settings: FirewallSettings,
    val protectedSignatureCount: Int
)

private fun Boolean.toInt() = if (this) 1 else 0

private fun <T> table(build: TableBuilder<T>.() -> Unit): TableSpec<T> =
    TableSpec(TableBuilder<T>().apply(build).columns)

private class TableBuilder<T> {
    val columns = ArrayList<TableSpec.Column<T>>()
    infix fun String.from(value: (T) -> Any?) { columns.add(TableSpec.Column(this, value)) }
}

/** Every table exposed by [FirewallControlProvider]; names are the wire contract with the settings app. */
internal object ProviderTables {

    val apps = table<InstalledAppInfo> {
        "package_name" from { it.packageName }
        "uid" from { it.uid }
        "label" from { it.label }
        "is_system" from { it.isSystemApp.toInt() }
    }

    val appRules = table<AppRuleEntity> {
        "package_name" from { it.packageName }
        "default_action" from { it.defaultAction.name }
        "wifi_action" from { it.wifiAction.name }
        "cellular_action" from { it.cellularAction.name }
        "netfree_action" from { it.netfreeAction.name }
        "etrog_action" from { it.etrogAction.name }
        "domain_filter_mode" from { it.domainFilterMode.name }
        "updated_at" from { it.updatedAt }
    }

    val domainRules = table<DomainRuleEntity> {
        "id" from { it.id }
        "pattern" from { it.pattern }
        "path_pattern" from { it.pathPattern }
        "include_subpaths" from { it.includeSubpaths.toInt() }
        "list_type" from { it.listType.name }
        "scope" from { it.scope.name }
        "match_mode" from { it.matchMode.name }
        "package_name" from { it.packageName }
        "enabled" from { it.enabled.toInt() }
        "created_at" from { it.createdAt }
    }

    val logs = table<ConnectionLogEntity> {
        "id" from { it.id }
        "timestamp" from { it.timestamp }
        "uid" from { it.uid }
        "package_name" from { it.packageName }
        "app_label" from { it.appLabel }
        "dst_ip" from { it.destinationIp }
        "dst_port" from { it.destinationPort }
        "protocol" from { it.protocol }
        "domain" from { it.domain }
        "allowed" from { it.allowed.toInt() }
        "reason" from { it.reason }
        "transport" from { it.transport.name }
        "provider" from { it.provider.name }
    }

    val signatures = table<AppSignatureEntity> {
        "package_name" from { it.packageName }
        "signature_sha256" from { it.signatureSha256 }
        "recorded_at" from { it.recordedAt }
    }

    val status = table<StatusSnapshot> {
        "vpn_running" from { it.stats.isRunning.toInt() }
        "vpn_always_on" from { it.stats.isAlwaysOnDetected.toInt() }
        "active_tcp" from { it.stats.activeTcpSessions }
        "active_udp" from { it.stats.activeUdpSessions }
        "allowed_packets" from { it.stats.allowedPackets }
        "blocked_packets" from { it.stats.blockedPackets }
        "bytes_forwarded" from { it.stats.bytesForwarded }
        "engine_load" from { it.stats.engineLoadPercent }
        "engine_load_peak" from { it.stats.engineLoadPeakPercent }
        "last_error" from { it.stats.lastError }
        "net_transport" from { it.net.transport.name }
        "net_provider" from { it.net.provider.name }
        "net_connected" from { it.net.isConnected.toInt() }
        "net_carrier" from { it.net.carrierOrNetworkName }
        "net_iface" from { it.net.interfaceName }
        "net_dns" from { it.net.dnsServers.joinToString(",") }
        "net_probe_summary" from { it.net.probeSummary }
        "net_probe_ts" from { it.net.lastProbeTimestampMs }
        "net_manual_override" from { it.net.isManualProviderOverride.toInt() }
        "net_nf_cert" from { it.net.netfreeCertInstalled.toInt() }
        "net_etrog_cert" from { it.net.etrogCertInstalled.toInt() }
        "net_local_ca_installed" from { it.net.localCaInstalled.toInt() }
        "net_connection_key" from { it.net.connectionKey }
        "net_connection_label" from { it.net.connectionLabel }
        "set_vpn_desired" from { it.settings.vpnDesiredEnabled.toInt() }
        "set_default_new_app" from { it.settings.defaultNewAppAction.name }
        "set_default_system_app" from { it.settings.defaultSystemAppAction.name }
        "set_global_domain_mode" from { it.settings.globalDomainMode.name }
        "set_logging_enabled" from { it.settings.loggingEnabled.toInt() }
        "set_show_system_apps" from { it.settings.showSystemApps.toInt() }
        "set_auto_probe" from { it.settings.autoProbeOnNetworkChange.toInt() }
        "set_nf_url" from { it.settings.netfreeProbeUrl }
        "set_etrog_host" from { it.settings.etrogProbeHost }
        "set_etrog_keywords" from { it.settings.etrogKeywords }
        "set_manual_provider" from { it.settings.manualProviderOverride?.name }
        "set_domain_match_mode" from { it.settings.domainMatchMode.name }
        "set_log_grouping_mode" from { it.settings.logGroupingMode.name }
        "set_advanced_sig_protection" from { it.settings.advancedSignatureProtection.toInt() }
        "protected_sig_count" from { it.protectedSignatureCount }
        "set_allowed_connections" from { ConnectionIdentity.encodeSet(it.settings.allowedConnections) }
        "set_app_allowed_connections" from { ConnectionIdentity.encodeAppMap(it.settings.appAllowedConnections) }
        "set_known_connections" from { ConnectionIdentity.encodeKnown(it.settings.knownConnections) }
    }
}
