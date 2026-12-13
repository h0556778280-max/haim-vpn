package com.example.ipc

import android.net.Uri

object FirewallIpcContract {
    const val VPN_APP_PACKAGE = "com.aistudio.netwall.jstarx"
    const val SETTINGS_APP_PACKAGE = "com.aistudio.netwall.settings.jstarx"
    const val PERMISSION_MANAGE_FIREWALL = "com.aistudio.netwall.jstarx.permission.MANAGE_FIREWALL"
    const val AUTHORITY = "com.aistudio.netwall.jstarx.firewall.provider"

    val BASE_URI: Uri = Uri.parse("content://$AUTHORITY")
    val URI_STATUS: Uri = Uri.withAppendedPath(BASE_URI, "status")
    val URI_APPS: Uri = Uri.withAppendedPath(BASE_URI, "apps")
    val URI_APP_RULES: Uri = Uri.withAppendedPath(BASE_URI, "app_rules")
    val URI_DOMAIN_RULES: Uri = Uri.withAppendedPath(BASE_URI, "domain_rules")
    val URI_LOGS: Uri = Uri.withAppendedPath(BASE_URI, "logs")
    val URI_SIGNATURES: Uri = Uri.withAppendedPath(BASE_URI, "signatures")

    // Call methods
    const val METHOD_TRIGGER_PROBE = "trigger_probe"
    const val METHOD_REFRESH_APPS = "refresh_apps"
    const val METHOD_SET_DEFAULT_NEW_APP_ACTION = "set_default_new_app_action"
    const val METHOD_SET_DEFAULT_SYSTEM_APP_ACTION = "set_default_system_app_action"
    const val METHOD_SET_GLOBAL_DOMAIN_MODE = "set_global_domain_mode"
    const val METHOD_SET_DOMAIN_MATCH_MODE = "set_domain_match_mode"
    const val METHOD_SET_LOG_GROUPING_MODE = "set_log_grouping_mode"
    const val METHOD_SET_LOGGING_ENABLED = "set_logging_enabled"
    const val METHOD_SET_SHOW_SYSTEM_APPS = "set_show_system_apps"
    const val METHOD_SET_AUTO_PROBE = "set_auto_probe"
    const val METHOD_SET_MANUAL_PROVIDER = "set_manual_provider"
    const val METHOD_UPDATE_PROBE_CONFIG = "update_probe_config"
    const val METHOD_SET_APP_DEFAULT_ACTION = "set_app_default_action"
    const val METHOD_UPDATE_APP_RULE_FIELDS = "update_app_rule_fields"
    const val METHOD_APPLY_ALL_SYSTEM_APPS = "apply_all_system_apps"
    const val METHOD_RESET_SYSTEM_APPS = "reset_system_apps"
    const val METHOD_RESET_APP_RULE = "reset_app_rule"
    const val METHOD_REFRESH_SIGNATURES = "refresh_signatures"
    const val METHOD_SET_ALLOWED_CONNECTIONS = "set_allowed_connections"
    const val METHOD_SET_APP_ALLOWED_CONNECTIONS = "set_app_allowed_connections"
    const val METHOD_ADD_KNOWN_CONNECTION = "add_known_connection"
    const val METHOD_FORGET_CONNECTION = "forget_connection"
    const val METHOD_ADD_DOMAIN_RULE = "add_domain_rule"
    const val METHOD_ADD_DOMAIN_RULES_BULK = "add_domain_rules_bulk"
    const val METHOD_SET_DOMAIN_RULE_ENABLED = "set_domain_rule_enabled"
    const val METHOD_SET_DOMAIN_RULE_MATCH_MODE = "set_domain_rule_match_mode"
    const val METHOD_SET_DOMAIN_RULE_INCLUDE_SUBPATHS = "set_domain_rule_include_subpaths"
    const val METHOD_DELETE_DOMAIN_RULE = "delete_domain_rule"
    const val METHOD_CLEAR_LOGS = "clear_logs"
    const val METHOD_EXPORT_BACKUP = "export_backup"
    const val METHOD_IMPORT_BACKUP = "import_backup"
    const val METHOD_GET_CA_CERT = "get_ca_cert"
    const val METHOD_SET_ADVANCED_SIGNATURE_PROTECTION = "set_advanced_signature_protection"

    // Bundle extra keys
    const val KEY_OK = "ok"
    const val KEY_CONNECTIONS = "connections"
    const val KEY_CONNECTION_KEY = "connection_key"
    const val KEY_CONNECTION_LABEL = "connection_label"
    const val KEY_ADDED_COUNT = "added_count"
    const val KEY_ERROR = "error"

    const val KEY_PACKAGE_NAME = "package_name"
    const val KEY_ACTION = "action"
    const val KEY_DEFAULT_ACTION = "default_action"
    const val KEY_WIFI_ACTION = "wifi_action"
    const val KEY_CELLULAR_ACTION = "cellular_action"
    const val KEY_NETFREE_ACTION = "netfree_action"
    const val KEY_ETROG_ACTION = "etrog_action"
    const val KEY_DOMAIN_FILTER_MODE = "domain_filter_mode"
    const val KEY_MODE = "mode"
    const val KEY_ENABLED = "enabled"
    const val KEY_PROVIDER = "provider"
    const val KEY_NETFREE_URL = "netfree_url"
    const val KEY_ETROG_HOST = "etrog_host"
    const val KEY_ETROG_KEYWORDS = "etrog_keywords"
    const val KEY_PATTERN = "pattern"
    const val KEY_RAW_LINES = "raw_lines"
    const val KEY_LIST_TYPE = "list_type"
    const val KEY_SCOPE = "scope"
    const val KEY_MATCH_MODE = "match_mode"
    const val KEY_INCLUDE_SUBPATHS = "include_subpaths"
    const val KEY_ID = "id"
    const val KEY_BACKUP_JSON = "backup_json"
    const val KEY_APP_RULES_COUNT = "app_rules_count"
    const val KEY_DOMAIN_RULES_COUNT = "domain_rules_count"
    const val KEY_CERT_BYTES = "cert_bytes"
    const val KEY_CA_INSTALLED = "ca_installed"

    // Optional query parameters for paged reads of list URIs
    const val QUERY_OFFSET = "offset"
    const val QUERY_LIMIT = "limit"
}
