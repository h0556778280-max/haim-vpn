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
import com.example.data.preferences.FirewallSettings
import com.example.domain.RuleEvaluator

data class BackupPayload(
    val settings: FirewallSettings,
    val appRules: List<AppRuleEntity>,
    val domainRules: List<DomainRuleEntity>,
    val appSignatures: List<AppSignatureEntity> = emptyList()
)

object FirewallBackupCodec {
    const val FORMAT_ID = "netwall_backup"
    const val CURRENT_VERSION = 1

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
            "settings" to linkedMapOf<String, Any?>(
                "defaultNewAppAction" to settings.defaultNewAppAction.name,
                "defaultSystemAppAction" to settings.defaultSystemAppAction.name,
                "globalDomainMode" to settings.globalDomainMode.name,
                "domainMatchMode" to settings.domainMatchMode.name,
                "logGroupingMode" to settings.logGroupingMode.name,
                "loggingEnabled" to settings.loggingEnabled,
                "showSystemApps" to settings.showSystemApps,
                "autoProbeOnNetworkChange" to settings.autoProbeOnNetworkChange,
                "netfreeProbeUrl" to settings.netfreeProbeUrl,
                "etrogProbeHost" to settings.etrogProbeHost,
                "etrogKeywords" to settings.etrogKeywords,
                "manualProviderOverride" to settings.manualProviderOverride?.name,
                "advancedSignatureProtection" to settings.advancedSignatureProtection
            ),
            "appRules" to appRules.map { rule ->
                linkedMapOf<String, Any?>(
                    "packageName" to rule.packageName,
                    "defaultAction" to rule.defaultAction.name,
                    "wifiAction" to rule.wifiAction.name,
                    "cellularAction" to rule.cellularAction.name,
                    "netfreeAction" to rule.netfreeAction.name,
                    "etrogAction" to rule.etrogAction.name,
                    "domainFilterMode" to rule.domainFilterMode.name,
                    "updatedAt" to rule.updatedAt
                )
            },
            "domainRules" to domainRules.map { rule ->
                linkedMapOf<String, Any?>(
                    "pattern" to rule.pattern,
                    "pathPattern" to rule.pathPattern,
                    "includeSubpaths" to rule.includeSubpaths,
                    "listType" to rule.listType.name,
                    "scope" to rule.scope.name,
                    "matchMode" to rule.matchMode.name,
                    "packageName" to rule.packageName,
                    "enabled" to rule.enabled,
                    "createdAt" to rule.createdAt
                )
            },
            "appSignatures" to appSignatures.map { sig ->
                linkedMapOf<String, Any?>(
                    "packageName" to sig.packageName,
                    "signatureSha256" to sig.signatureSha256,
                    "recordedAt" to sig.recordedAt
                )
            }
        )
        return MiniJson.stringify(root, indent = 0)
    }

    fun decode(jsonString: String): BackupPayload {
        val parsedRoot = try {
            MiniJson.parseObject(jsonString)
        } catch (_: Exception) {
            throw IllegalArgumentException("קובץ הגיבוי אינו בפורמט JSON תקין")
        }

        val format = parsedRoot["format"] as? String ?: ""
        if (format != FORMAT_ID) {
            throw IllegalArgumentException("קובץ זה אינו קובץ גיבוי של חומת רשת")
        }
        val version = (parsedRoot["version"] as? Number)?.toInt() ?: 0
        if (version < 1) {
            throw IllegalArgumentException("גרסת קובץ הגיבוי אינה נתמכת")
        }

        val defaults = FirewallSettings()
        @Suppress("UNCHECKED_CAST")
        val settingsObj = parsedRoot["settings"] as? Map<String, Any?>
            ?: throw IllegalArgumentException("קובץ הגיבוי חסר הגדרות כלליות")

        val manualRaw = (settingsObj["manualProviderOverride"] as? String)?.takeIf { it.isNotBlank() }

        val parsedSettings = FirewallSettings(
            vpnDesiredEnabled = false,
            defaultNewAppAction = parseEnum(
                settingsObj["defaultNewAppAction"] as? String,
                defaults.defaultNewAppAction
            ).let { if (it == AppRuleAction.INHERIT) AppRuleAction.BLOCK else it },
            defaultSystemAppAction = parseEnum(
                settingsObj["defaultSystemAppAction"] as? String,
                defaults.defaultSystemAppAction
            ).let { if (it == AppRuleAction.INHERIT) AppRuleAction.BLOCK else it },
            globalDomainMode = parseEnum(
                settingsObj["globalDomainMode"] as? String,
                defaults.globalDomainMode
            ).let { if (it == DomainFilterMode.USE_GLOBAL) DomainFilterMode.WHITELIST_ONLY else it },
            domainMatchMode = parseEnum(
                settingsObj["domainMatchMode"] as? String,
                defaults.domainMatchMode
            ),
            logGroupingMode = parseEnum(
                settingsObj["logGroupingMode"] as? String,
                defaults.logGroupingMode
            ),
            loggingEnabled = settingsObj["loggingEnabled"] as? Boolean ?: defaults.loggingEnabled,
            showSystemApps = settingsObj["showSystemApps"] as? Boolean ?: defaults.showSystemApps,
            autoProbeOnNetworkChange = settingsObj["autoProbeOnNetworkChange"] as? Boolean
                ?: defaults.autoProbeOnNetworkChange,
            netfreeProbeUrl = (settingsObj["netfreeProbeUrl"] as? String)?.trim()
                ?.ifEmpty { defaults.netfreeProbeUrl } ?: defaults.netfreeProbeUrl,
            etrogProbeHost = (settingsObj["etrogProbeHost"] as? String)?.trim()
                ?.ifEmpty { defaults.etrogProbeHost } ?: defaults.etrogProbeHost,
            etrogKeywords = (settingsObj["etrogKeywords"] as? String)?.trim()
                ?.ifEmpty { defaults.etrogKeywords } ?: defaults.etrogKeywords,
            manualProviderOverride = manualRaw?.let { parseNullableEnum<FilterProvider>(it) },
            advancedSignatureProtection = settingsObj["advancedSignatureProtection"] as? Boolean
                ?: defaults.advancedSignatureProtection
        )

        val rawAppRules = parsedRoot["appRules"] as? List<*> ?: emptyList<Any?>()
        val parsedAppRules = ArrayList<AppRuleEntity>(rawAppRules.size)
        val seenPackages = HashSet<String>(rawAppRules.size)
        for (item in rawAppRules) {
            @Suppress("UNCHECKED_CAST")
            val obj = item as? Map<String, Any?> ?: continue
            val pkg = (obj["packageName"] as? String)?.trim().orEmpty()
            if (pkg.isEmpty() || !seenPackages.add(pkg)) continue
            parsedAppRules.add(
                AppRuleEntity(
                    packageName = pkg,
                    defaultAction = parseEnum(obj["defaultAction"] as? String, AppRuleAction.BLOCK),
                    wifiAction = parseEnum(obj["wifiAction"] as? String, AppRuleAction.INHERIT),
                    cellularAction = parseEnum(obj["cellularAction"] as? String, AppRuleAction.INHERIT),
                    netfreeAction = parseEnum(obj["netfreeAction"] as? String, AppRuleAction.INHERIT),
                    etrogAction = parseEnum(obj["etrogAction"] as? String, AppRuleAction.INHERIT),
                    domainFilterMode = parseEnum(obj["domainFilterMode"] as? String, DomainFilterMode.USE_GLOBAL),
                    updatedAt = (obj["updatedAt"] as? Number)?.toLong() ?: System.currentTimeMillis()
                )
            )
        }

        val rawDomainRules = parsedRoot["domainRules"] as? List<*> ?: emptyList<Any?>()
        val parsedDomainRules = ArrayList<DomainRuleEntity>(rawDomainRules.size)
        for (item in rawDomainRules) {
            @Suppress("UNCHECKED_CAST")
            val obj = item as? Map<String, Any?> ?: continue
            val rawPattern = (obj["pattern"] as? String).orEmpty()
            val explicitPath = RuleEvaluator.normalizePathPattern(obj["pathPattern"] as? String)
            val parsed = RuleEvaluator.parseDomainAndPath(rawPattern) ?: continue
            val normalizedPattern = parsed.first
            val finalPath = explicitPath ?: parsed.second
            val includeSubpaths = obj["includeSubpaths"] as? Boolean ?: true
            val pkg = (obj["packageName"] as? String)?.trim()?.takeIf { it.isNotEmpty() }
            parsedDomainRules.add(
                DomainRuleEntity(
                    id = 0L,
                    pattern = normalizedPattern,
                    pathPattern = finalPath,
                    includeSubpaths = includeSubpaths,
                    listType = parseEnum(obj["listType"] as? String, DomainListType.BLACKLIST),
                    scope = parseEnum(obj["scope"] as? String, ConditionScope.ALWAYS),
                    matchMode = parseEnum(obj["matchMode"] as? String, parsedSettings.domainMatchMode),
                    packageName = pkg,
                    enabled = obj["enabled"] as? Boolean ?: true,
                    createdAt = (obj["createdAt"] as? Number)?.toLong() ?: System.currentTimeMillis()
                )
            )
        }

        val rawSignatures = parsedRoot["appSignatures"] as? List<*> ?: emptyList<Any?>()
        val parsedSignatures = ArrayList<AppSignatureEntity>(rawSignatures.size)
        val seenSigPackages = HashSet<String>(rawSignatures.size)
        for (item in rawSignatures) {
            @Suppress("UNCHECKED_CAST")
            val obj = item as? Map<String, Any?> ?: continue
            val pkg = (obj["packageName"] as? String)?.trim().orEmpty()
            val sha = (obj["signatureSha256"] as? String)?.trim()?.uppercase().orEmpty()
            if (pkg.isEmpty() || sha.isEmpty() || !seenSigPackages.add(pkg)) continue
            parsedSignatures.add(
                AppSignatureEntity(
                    packageName = pkg,
                    signatureSha256 = sha,
                    recordedAt = (obj["recordedAt"] as? Number)?.toLong() ?: System.currentTimeMillis()
                )
            )
        }

        return BackupPayload(
            settings = parsedSettings,
            appRules = parsedAppRules,
            domainRules = parsedDomainRules,
            appSignatures = parsedSignatures
        )
    }

    private inline fun <reified T : Enum<T>> parseEnum(raw: String?, fallback: T): T {
        if (raw.isNullOrBlank()) return fallback
        return runCatching { enumValueOf<T>(raw) }.getOrDefault(fallback)
    }

    private inline fun <reified T : Enum<T>> parseNullableEnum(raw: String?): T? {
        if (raw.isNullOrBlank()) return null
        return runCatching { enumValueOf<T>(raw) }.getOrNull()
    }
}

private object MiniJson {
    fun stringify(value: Any?, indent: Int): String {
        val sb = StringBuilder()
        writeValue(sb, value, indent)
        return sb.toString()
    }

    private fun writeValue(sb: StringBuilder, value: Any?, indent: Int) {
        when (value) {
            null -> sb.append("null")
            is Boolean, is Int, is Long, is Double, is Float -> sb.append(value.toString())
            is String -> writeString(sb, value)
            is Map<*, *> -> {
                if (value.isEmpty()) {
                    sb.append("{}")
                    return
                }
                sb.append("{\n")
                val entries = value.entries.toList()
                entries.forEachIndexed { idx, (k, v) ->
                    appendIndent(sb, indent + 2)
                    writeString(sb, k.toString())
                    sb.append(": ")
                    writeValue(sb, v, indent + 2)
                    if (idx < entries.lastIndex) sb.append(',')
                    sb.append('\n')
                }
                appendIndent(sb, indent)
                sb.append('}')
            }
            is List<*> -> {
                if (value.isEmpty()) {
                    sb.append("[]")
                    return
                }
                sb.append("[\n")
                value.forEachIndexed { idx, item ->
                    appendIndent(sb, indent + 2)
                    writeValue(sb, item, indent + 2)
                    if (idx < value.lastIndex) sb.append(',')
                    sb.append('\n')
                }
                appendIndent(sb, indent)
                sb.append(']')
            }
            else -> writeString(sb, value.toString())
        }
    }

    private fun appendIndent(sb: StringBuilder, spaces: Int) {
        repeat(spaces) { sb.append(' ') }
    }

    private fun writeString(sb: StringBuilder, s: String) {
        sb.append('"')
        for (ch in s) {
            when (ch) {
                '"' -> sb.append("\\\"")
                '\\' -> sb.append("\\\\")
                '\b' -> sb.append("\\b")
                '\u000C' -> sb.append("\\f")
                '\n' -> sb.append("\\n")
                '\r' -> sb.append("\\r")
                '\t' -> sb.append("\\t")
                else -> if (ch.code < 0x20) {
                    sb.append("\\u%04x".format(ch.code))
                } else {
                    sb.append(ch)
                }
            }
        }
        sb.append('"')
    }

    fun parseObject(input: String): Map<String, Any?> {
        val parser = Parser(input)
        val result = parser.parseValue()
        parser.skipWhitespace()
        if (!parser.isAtEnd()) throw IllegalArgumentException("Unexpected trailing JSON tokens")
        @Suppress("UNCHECKED_CAST")
        return result as? Map<String, Any?> ?: throw IllegalArgumentException("Expected JSON object")
    }

    private class Parser(private val src: String) {
        private var pos = 0

        fun isAtEnd(): Boolean = pos >= src.length

        fun skipWhitespace() {
            while (pos < src.length && src[pos].isWhitespace()) pos++
        }

        fun parseValue(): Any? {
            skipWhitespace()
            if (isAtEnd()) throw IllegalArgumentException("Unexpected EOF")
            return when (val ch = src[pos]) {
                '{' -> parseObject()
                '[' -> parseArray()
                '"' -> parseString()
                't' -> expectLiteral("true", true)
                'f' -> expectLiteral("false", false)
                'n' -> expectLiteral("null", null)
                '-', in '0'..'9' -> parseNumber()
                else -> throw IllegalArgumentException("Unexpected char '$ch' at $pos")
            }
        }

        private fun parseObject(): Map<String, Any?> {
            pos++ // '{'
            skipWhitespace()
            val map = linkedMapOf<String, Any?>()
            if (!isAtEnd() && src[pos] == '}') {
                pos++
                return map
            }
            while (true) {
                skipWhitespace()
                if (isAtEnd() || src[pos] != '"') throw IllegalArgumentException("Expected key at $pos")
                val key = parseString()
                skipWhitespace()
                if (isAtEnd() || src[pos] != ':') throw IllegalArgumentException("Expected ':' at $pos")
                pos++
                val value = parseValue()
                map[key] = value
                skipWhitespace()
                if (isAtEnd()) throw IllegalArgumentException("Unterminated object")
                when (src[pos]) {
                    ',' -> pos++
                    '}' -> {
                        pos++
                        return map
                    }
                    else -> throw IllegalArgumentException("Expected ',' or '}' at $pos")
                }
            }
        }

        private fun parseArray(): List<Any?> {
            pos++ // '['
            skipWhitespace()
            val list = ArrayList<Any?>()
            if (!isAtEnd() && src[pos] == ']') {
                pos++
                return list
            }
            while (true) {
                list.add(parseValue())
                skipWhitespace()
                if (isAtEnd()) throw IllegalArgumentException("Unterminated array")
                when (src[pos]) {
                    ',' -> pos++
                    ']' -> {
                        pos++
                        return list
                    }
                    else -> throw IllegalArgumentException("Expected ',' or ']' at $pos")
                }
            }
        }

        private fun parseString(): String {
            pos++ // '"'
            val sb = StringBuilder()
            while (pos < src.length) {
                val ch = src[pos++]
                when (ch) {
                    '"' -> return sb.toString()
                    '\\' -> {
                        if (pos >= src.length) throw IllegalArgumentException("Unterminated escape")
                        when (val esc = src[pos++]) {
                            '"' -> sb.append('"')
                            '\\' -> sb.append('\\')
                            '/' -> sb.append('/')
                            'b' -> sb.append('\b')
                            'f' -> sb.append('\u000C')
                            'n' -> sb.append('\n')
                            'r' -> sb.append('\r')
                            't' -> sb.append('\t')
                            'u' -> {
                                if (pos + 4 > src.length) throw IllegalArgumentException("Bad unicode escape")
                                val hex = src.substring(pos, pos + 4)
                                pos += 4
                                sb.append(hex.toInt(16).toChar())
                            }
                            else -> throw IllegalArgumentException("Unknown escape '\\$esc'")
                        }
                    }
                    else -> sb.append(ch)
                }
            }
            throw IllegalArgumentException("Unterminated string")
        }

        private fun <T> expectLiteral(lit: String, value: T): T {
            if (!src.startsWith(lit, pos)) throw IllegalArgumentException("Expected '$lit' at $pos")
            pos += lit.length
            return value
        }

        private fun parseNumber(): Number {
            val start = pos
            if (src[pos] == '-') pos++
            while (pos < src.length && src[pos].isDigit()) pos++
            var isFloat = false
            if (pos < src.length && src[pos] == '.') {
                isFloat = true
                pos++
                while (pos < src.length && src[pos].isDigit()) pos++
            }
            if (pos < src.length && (src[pos] == 'e' || src[pos] == 'E')) {
                isFloat = true
                pos++
                if (pos < src.length && (src[pos] == '+' || src[pos] == '-')) pos++
                while (pos < src.length && src[pos].isDigit()) pos++
            }
            val token = src.substring(start, pos)
            return if (isFloat) token.toDouble() else token.toLong()
        }
    }
}
