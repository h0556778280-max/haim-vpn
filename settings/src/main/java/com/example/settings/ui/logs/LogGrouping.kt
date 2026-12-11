package com.example.settings.ui.logs

import com.example.settings.model.ConnectionLogEntity
import com.example.settings.model.LogGroupingMode

/** One row of the log list: a single connection, or several merged ones. */
internal data class GroupedLogEntry(
    val key: String,
    val representative: ConnectionLogEntity,
    val displayTarget: String,
    val count: Int,
    /** Set only for flexible grouping of a named host: the base domain a rule could be created for. */
    val groupedBaseDomain: String?
)

/** Pure grouping of the connection log, in the three modes the user can choose. */
internal object LogGrouping {

    private val MULTI_PART_SLDS = setOf("co", "com", "org", "net", "gov", "ac", "edu", "muni", "k12", "idf")

    fun group(logs: List<ConnectionLogEntity>, mode: LogGroupingMode): List<GroupedLogEntry> = when (mode) {
        LogGroupingMode.NONE -> logs.map { log ->
            GroupedLogEntry(
                key = "raw_${log.id}",
                representative = log,
                displayTarget = exactTarget(log),
                count = 1,
                groupedBaseDomain = null
            )
        }
        LogGroupingMode.EXACT -> logs
            .groupBy { log ->
                val host = log.domain?.lowercase() ?: log.destinationIp
                "${log.packageName}|$host|${log.destinationPort}|${log.protocol}|${log.allowed}"
            }
            .map { (groupKey, items) ->
                val rep = items.first()
                GroupedLogEntry("exact_${rep.id}_${groupKey.hashCode()}", rep, exactTarget(rep), items.size, null)
            }
        LogGroupingMode.FLEXIBLE -> logs
            .groupBy { log -> "${log.packageName}|${baseDomainOrIp(log.domain, log.destinationIp)}|${log.allowed}" }
            .map { (groupKey, items) ->
                val rep = items.first()
                val base = baseDomainOrIp(rep.domain, rep.destinationIp)
                val hosts = items.map { (it.domain ?: it.destinationIp).lowercase() }.distinct()
                val target = when {
                    hosts.size > 1 -> "$base (${hosts.size} כתובות שונות)"
                    rep.domain != null && rep.domain.lowercase() != base -> "$base · ${rep.domain}"
                    else -> exactTarget(rep)
                }
                GroupedLogEntry(
                    key = "flex_${rep.id}_${groupKey.hashCode()}",
                    representative = rep,
                    displayTarget = target,
                    count = items.size,
                    groupedBaseDomain = if (!rep.domain.isNullOrBlank()) base else null
                )
            }
    }

    private fun exactTarget(log: ConnectionLogEntity) =
        "${log.domain ?: log.destinationIp}:${log.destinationPort} (${log.protocol})"

    /** "a.b.example.co.il" -> "example.co.il"; IPs and bare hosts are returned as is; no domain -> the IP. */
    fun baseDomainOrIp(domain: String?, ip: String): String {
        val host = domain?.trim()?.substringBefore('/')?.lowercase()?.trimEnd('.')?.takeIf { it.isNotEmpty() }
            ?: return ip
        if (':' in host) return host // IPv6
        val parts = host.split('.').filter { it.isNotEmpty() }
        if (parts.all { part -> part.all { it.isDigit() } }) return host // IPv4
        if (parts.size <= 2) return host
        val tld = parts.last()
        val sld = parts[parts.size - 2]
        return if (tld.length == 2 && sld in MULTI_PART_SLDS) parts.takeLast(3).joinToString(".")
        else parts.takeLast(2).joinToString(".")
    }
}
