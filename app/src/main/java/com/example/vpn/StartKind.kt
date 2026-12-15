package com.example.vpn

/** How a call to FirewallVpnService.onStartCommand should be treated. Pure so it can be unit tested. */
internal enum class StartKind {
    /** Explicit stop from the notification or the app. */
    STOP,
    /** No intent (the system restarted the sticky service after the process died) or our own revive alarm. */
    RECOVER,
    /** The user pressed the button in our app. */
    EXPLICIT,
    /** The system started us (Always-On VPN at boot or after a network change): no extras can be relied on. */
    SYSTEM
}

internal fun classifyStart(action: String?, hasIntent: Boolean, explicitExtra: Boolean): StartKind = when {
    action == FirewallVpnService.ACTION_STOP -> StartKind.STOP
    !hasIntent || action == FirewallVpnService.ACTION_REVIVE -> StartKind.RECOVER
    explicitExtra -> StartKind.EXPLICIT
    else -> StartKind.SYSTEM
}
