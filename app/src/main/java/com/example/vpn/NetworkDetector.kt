package com.example.vpn

import android.content.Context
import android.net.ConnectivityManager
import android.net.LinkProperties
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.telephony.TelephonyManager
import com.example.data.model.FilterProvider
import com.example.data.model.KnownConnection
import com.example.data.model.NetworkContext
import com.example.data.model.NetworkTransport
import com.example.data.preferences.FirewallSettings
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.isActive
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import java.net.InetAddress
import java.net.Socket
import java.security.KeyStore
import java.security.cert.X509Certificate
import java.util.concurrent.atomic.AtomicReference

class NetworkDetector(
    private val context: Context,
    private val localCaManager: LocalCaManager? = null
) {

    private val connectivityManager =
        context.getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager
    private val telephonyManager =
        context.getSystemService(Context.TELEPHONY_SERVICE) as? TelephonyManager

    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private val connectionResolver = ConnectionResolver(context)

    /** Called once per run for every identifiable connection, so the settings app can offer it as a choice. */
    @Volatile
    var onConnectionSeen: (KnownConnection) -> Unit = {}
    private val announcedConnections = java.util.concurrent.ConcurrentHashMap.newKeySet<String>()

    private val _networkContext = MutableStateFlow(NetworkContext())
    val networkContext: StateFlow<NetworkContext> = _networkContext.asStateFlow()

    private val latestSettings = AtomicReference(FirewallSettings())
    private val socketProtectorRef = AtomicReference<((Socket) -> Boolean)?>(null)
    private var probeJob: Job? = null
    private var callbackRegistered = false

    @Volatile
    private var underlyingNetwork: Network? = null

    private val physicalNetworkCallback = object : ConnectivityManager.NetworkCallback() {
        override fun onAvailable(network: Network) {
            // Our own VPN network also fires onAvailable; it is not a physical change.
            val caps = runCatching { connectivityManager.getNetworkCapabilities(network) }.getOrNull()
            if (caps != null && caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) return
            refreshPhysicalState(triggerProbe = true)
        }

        override fun onCapabilitiesChanged(network: Network, networkCapabilities: NetworkCapabilities) {
            if (!networkCapabilities.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) {
                refreshPhysicalState(triggerProbe = false)
            }
        }

        override fun onLinkPropertiesChanged(network: Network, linkProperties: LinkProperties) {
            refreshPhysicalState(triggerProbe = false)
        }

        override fun onLost(network: Network) {
            refreshPhysicalState(triggerProbe = true)
        }
    }

    fun start() {
        if (!callbackRegistered) {
            callbackRegistered = true
            val request = NetworkRequest.Builder()
                .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
                .build()
            runCatching {
                connectivityManager.registerNetworkCallback(request, physicalNetworkCallback)
            }
        }
        refreshPhysicalState(triggerProbe = true)
    }

    fun stop() {
        if (callbackRegistered) {
            callbackRegistered = false
            runCatching {
                connectivityManager.unregisterNetworkCallback(physicalNetworkCallback)
            }
        }
    }

    fun setSocketProtector(protector: ((Socket) -> Boolean)?) {
        socketProtectorRef.set(protector)
    }

    fun updateSettings(settings: FirewallSettings) {
        val old = latestSettings.getAndSet(settings)
        if (old.manualProviderOverride != settings.manualProviderOverride ||
            old.netfreeProbeUrl != settings.netfreeProbeUrl ||
            old.etrogProbeHost != settings.etrogProbeHost ||
            old.etrogKeywords != settings.etrogKeywords
        ) {
            refreshPhysicalState(triggerProbe = true)
        }
    }

    fun getCurrentContext(): NetworkContext = _networkContext.value

    fun getUpstreamDnsServers(): List<InetAddress> {
        val net = findBestPhysicalNetwork()
        val linkProps = net?.let { runCatching { connectivityManager.getLinkProperties(it) }.getOrNull() }
        val dns = linkProps?.dnsServers?.filterNotNull().orEmpty()
        if (dns.isNotEmpty()) return dns
        return listOf(
            InetAddress.getByName("1.1.1.1"),
            InetAddress.getByName("8.8.8.8")
        )
    }

    fun getBestPhysicalNetwork(): Network? = findBestPhysicalNetwork()

    /**
     * Cheap re-read of which Wi-Fi / SIM this is. The Wi-Fi name only becomes readable once the location permission is
     * granted, which no network callback reports, so status queries call this.
     */
    fun refreshConnectionIdentity() {
        val net = underlyingNetwork ?: return
        val prev = _networkContext.value
        val caps = runCatching { connectivityManager.getNetworkCapabilities(net) }.getOrNull()
        val connection = connectionResolver.identify(prev.transport, caps)
        if (connection.key == prev.connectionKey && connection.label == prev.connectionLabel) return
        if (connection.key.isNotEmpty() && announcedConnections.add(connection.key)) {
            onConnectionSeen(KnownConnection(connection.key, connection.label, prev.transport))
        }
        _networkContext.value = prev.copy(connectionKey = connection.key, connectionLabel = connection.label)
    }

    fun triggerManualProbe() {
        refreshPhysicalState(triggerProbe = true, forceProbe = true)
    }

    fun refreshCaCertStatus(): Boolean {
        val installed = localCaManager?.isCaInstalledInAndroidStore() == true
        if (_networkContext.value.localCaInstalled != installed) {
            _networkContext.value = _networkContext.value.copy(localCaInstalled = installed)
        }
        return installed
    }

    private fun findBestPhysicalNetwork(): Network? {
        val candidates = connectivityManager.allNetworks.mapNotNull { net ->
            val caps = runCatching { connectivityManager.getNetworkCapabilities(net) }.getOrNull()
                ?: return@mapNotNull null
            if (caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) return@mapNotNull null
            if (!caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)) return@mapNotNull null
            net to caps
        }
        if (candidates.isEmpty()) return null
        return candidates.maxByOrNull { (_, caps) ->
            var score = 0
            if (caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED)) score += 100
            if (caps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET)) score += 30
            if (caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI)) score += 20
            if (caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR)) score += 10
            score
        }?.first
    }

    private fun refreshPhysicalState(triggerProbe: Boolean, forceProbe: Boolean = false) {
        val net = findBestPhysicalNetwork()
        underlyingNetwork = net
        val caps = net?.let { runCatching { connectivityManager.getNetworkCapabilities(it) }.getOrNull() }
        val linkProps = net?.let { runCatching { connectivityManager.getLinkProperties(it) }.getOrNull() }

        val transport = when {
            caps == null -> NetworkTransport.UNKNOWN
            caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) -> NetworkTransport.WIFI
            caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) -> NetworkTransport.CELLULAR
            caps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET) -> NetworkTransport.ETHERNET
            else -> NetworkTransport.UNKNOWN
        }

        val carrierName = when (transport) {
            NetworkTransport.CELLULAR -> {
                val simOp = runCatching { telephonyManager?.simOperatorName }.getOrNull().orEmpty()
                val netOp = runCatching { telephonyManager?.networkOperatorName }.getOrNull().orEmpty()
                netOp.ifBlank { simOp }.ifBlank { "סלולר (SIM)" }
            }
            NetworkTransport.WIFI -> "Wi-Fi"
            NetworkTransport.ETHERNET -> "Ethernet"
            NetworkTransport.UNKNOWN -> "ללא חיבור"
        }

        val connection = connectionResolver.identify(transport, caps)
        if (connection.key.isNotEmpty() && announcedConnections.add(connection.key)) {
            onConnectionSeen(KnownConnection(connection.key, connection.label, transport))
        }

        val dnsStrings = linkProps?.dnsServers?.mapNotNull { it.hostAddress }.orEmpty()
        val iface = linkProps?.interfaceName.orEmpty()
        val settings = latestSettings.get()

        val manual = settings.manualProviderOverride
        val prev = _networkContext.value
        val currentHandle = net?.networkHandle ?: 0L
        val networkChanged = currentHandle != lastSeenNetworkHandle
        if (networkChanged) {
            lastSeenNetworkHandle = currentHandle
            probeJob?.cancel() // a probe of the previous network must not label the new one
        }
        val (hasNetfreeCert, hasEtrogCert) = inspectInstalledCaCerts(settings)
        val hasLocalCa = localCaManager?.isCaInstalledInAndroidStore() == true

        val updated = prev.copy(
            transport = transport,
            isConnected = net != null,
            carrierOrNetworkName = carrierName,
            connectionKey = connection.key,
            connectionLabel = connection.label,
            interfaceName = iface,
            dnsServers = dnsStrings,
            // Unknown network = no NetFree/Etrog assumed. A changed network never inherits the old provider.
            provider = manual ?: if (net == null || networkChanged) FilterProvider.UNKNOWN else prev.provider,
            isManualProviderOverride = manual != null,
            netfreeCertInstalled = hasNetfreeCert,
            etrogCertInstalled = hasEtrogCert,
            localCaInstalled = hasLocalCa,
            probeSummary = if (manual != null) {
                "בחירה ידנית: ${providerLabel(manual)}"
            } else if (net == null) {
                "אין רשת פעילה"
            } else if (networkChanged) {
                "לא זוהה סינון (ממתין לבדיקה)"
            } else {
                prev.probeSummary
            },
            lastProbeTimestampMs = if (networkChanged) 0L else prev.lastProbeTimestampMs
        )
        _networkContext.value = updated

        val handle = currentHandle
        val now = android.os.SystemClock.elapsedRealtime()
        val sameNetworkRecently = handle == lastProbedNetworkHandle && now - lastProbeStartedMs < MIN_PROBE_INTERVAL_MS
        // Automatic probes only matter (and only cost battery) while the VPN engine is filtering traffic.
        val engineActive = FirewallVpnService.vpnStats.value.isRunning
        if (net != null && manual == null &&
            (forceProbe || (triggerProbe && engineActive && settings.autoProbeOnNetworkChange && !sameNetworkRecently))
        ) {
            lastProbedNetworkHandle = handle
            lastProbeStartedMs = now
            runProbeAsync(net)
        }
    }

    @Volatile private var lastSeenNetworkHandle: Long = 0L
    @Volatile private var lastProbedNetworkHandle: Long = 0L
    @Volatile private var lastProbeStartedMs: Long = 0L
    @Volatile private var caScanCache: Triple<String, Long, Pair<Boolean, Boolean>>? = null

    private val tracker = ProviderTracker()

    /**
     * Probes [network] now, then keeps re-checking while the engine filters: quickly after an inconclusive round,
     * once more to confirm before dropping a filtered result, and every few minutes to notice later changes.
     */
    private fun runProbeAsync(network: Network) {
        probeJob?.cancel()
        tracker.reset()
        probeJob = scope.launch {
            val transport = SocketProbeTransport(network, socketProtectorRef.get())
            var attempt = 0
            while (isActive) {
                val settings = latestSettings.get()
                val domains = runCatching { connectivityManager.getLinkProperties(network)?.domains }.getOrNull()
                val outcome = ProviderProbe.detect(domains, settings, transport)
                // Drop stale results: probe cancelled, network changed or a manual override took over meanwhile.
                if (!isActive || underlyingNetwork?.networkHandle != network.networkHandle) return@launch
                if (latestSettings.get().manualProviderOverride != null) return@launch

                val current = _networkContext.value
                val decision = tracker.apply(current.provider, outcome)
                _networkContext.value = current.copy(
                    provider = decision.provider,
                    probeSummary = decision.summary,
                    lastProbeTimestampMs = if (outcome.conclusive) System.currentTimeMillis() else current.lastProbeTimestampMs,
                    isManualProviderOverride = false
                )

                // Re-checking costs battery and only matters while the engine is filtering traffic.
                if (!FirewallVpnService.vpnStats.value.isRunning) return@launch
                val wait = ProbeSchedule.nextDelayMs(attempt, outcome, tracker.pendingDowngrade)
                attempt = if (outcome.conclusive) 0 else attempt + 1
                delay(wait)
            }
        }
    }

    private fun inspectInstalledCaCerts(settings: FirewallSettings): Pair<Boolean, Boolean> {
        val now = android.os.SystemClock.elapsedRealtime()
        caScanCache?.let { (kw, at, res) ->
            if (kw == settings.etrogKeywords && now - at < 60_000L) return res
        }
        val res = scanInstalledCaCerts(settings)
        caScanCache = Triple(settings.etrogKeywords, now, res)
        return res
    }

    private fun scanInstalledCaCerts(settings: FirewallSettings): Pair<Boolean, Boolean> {
        val etrogWords = ProviderProbe.keywords(settings.etrogKeywords)

        var foundNetfree = false
        var foundEtrog = false

        runCatching {
            val ks = KeyStore.getInstance("AndroidCAStore")
            ks.load(null, null)
            val aliases = ks.aliases()
            while (aliases.hasMoreElements()) {
                val alias = aliases.nextElement()
                val cert = ks.getCertificate(alias) as? X509Certificate ?: continue
                val info = "${cert.subjectX500Principal.name} ${cert.issuerX500Principal.name}".lowercase()
                if (info.contains("netfree")) foundNetfree = true
                if (etrogWords.any { info.contains(it) }) foundEtrog = true
                if (foundNetfree && foundEtrog) break
            }
        }
        return foundNetfree to foundEtrog
    }

    companion object {
        private const val MIN_PROBE_INTERVAL_MS = 30_000L

        fun providerLabel(provider: FilterProvider): String = when (provider) {
            FilterProvider.NETFREE -> "נטפרי (NetFree)"
            FilterProvider.ETROG -> "אתרוג (Etrog)"
            FilterProvider.STANDARD -> "רשת רגילה"
            FilterProvider.UNKNOWN -> "לא ידוע"
        }
    }
}
