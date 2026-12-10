package com.example.vpn

import android.content.Context
import android.net.ConnectivityManager
import android.net.LinkProperties
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.telephony.TelephonyManager
import com.example.data.model.FilterProvider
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
import kotlinx.coroutines.launch
import java.io.BufferedReader
import java.io.InputStreamReader
import java.net.Inet4Address
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import java.net.URL
import java.security.KeyStore
import java.security.cert.X509Certificate
import java.util.concurrent.atomic.AtomicReference
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLSocket
import javax.net.ssl.TrustManager
import javax.net.ssl.TrustManagerFactory
import javax.net.ssl.X509TrustManager

class NetworkDetector(
    private val context: Context,
    private val localCaManager: LocalCaManager? = null
) {

    private val connectivityManager =
        context.getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager
    private val telephonyManager =
        context.getSystemService(Context.TELEPHONY_SERVICE) as? TelephonyManager

    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)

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
            runProbeAsync(net, linkProps, settings)
        }
    }

    @Volatile private var lastSeenNetworkHandle: Long = 0L
    @Volatile private var lastProbedNetworkHandle: Long = 0L
    @Volatile private var lastProbeStartedMs: Long = 0L
    @Volatile private var caScanCache: Triple<String, Long, Pair<Boolean, Boolean>>? = null

    private fun runProbeAsync(
        network: Network,
        linkProps: LinkProperties?,
        settings: FirewallSettings
    ) {
        probeJob?.cancel()
        probeJob = scope.launch {
            val result = executeDetectionProbe(network, linkProps, settings)
            // Drop stale results: probe cancelled, or the active network changed while it ran.
            if (!isActive || underlyingNetwork?.networkHandle != network.networkHandle) return@launch
            // Only apply if manual override wasn't enabled during probe
            if (latestSettings.get().manualProviderOverride == null) {
                _networkContext.value = _networkContext.value.copy(
                    provider = result.first,
                    probeSummary = result.second,
                    lastProbeTimestampMs = System.currentTimeMillis(),
                    isManualProviderOverride = false
                )
            }
        }
    }

    private fun executeDetectionProbe(
        network: Network,
        linkProps: LinkProperties?,
        settings: FirewallSettings
    ): Pair<FilterProvider, String> {
        val keywords = settings.etrogKeywords
            .split(',', ';')
            .map { it.trim().lowercase() }
            .filter { it.isNotEmpty() }

        // Step 1: Passive DNS / Search-domain metadata check
        val domainHint = linkProps?.domains?.lowercase().orEmpty()
        if (keywords.any { domainHint.contains(it) }) {
            return FilterProvider.ETROG to "זוהה לפי סיומת DNS ($domainHint)"
        }
        if (domainHint.contains("netfree")) {
            return FilterProvider.NETFREE to "זוהה לפי סיומת DNS ($domainHint)"
        }

        // Step 2: Active NetFree probe (protected socket / bound to physical network)
        val netfreeProbe = checkNetFreeEndpoint(network, settings.netfreeProbeUrl)
        if (netfreeProbe != null) {
            return FilterProvider.NETFREE to netfreeProbe
        }

        // Step 3: TLS Certificate Issuer inspection on standard HTTPS host (detects NetFree or Etrog SSL filtering)
        val certIssuer = inspectTlsIssuer(network, "www.google.com", 443)
        if (certIssuer != null) {
            val lowerIssuer = certIssuer.lowercase()
            if (lowerIssuer.contains("netfree")) {
                return FilterProvider.NETFREE to "זוהתה תעודת SSL של נטפרי"
            }
            if (keywords.any { lowerIssuer.contains(it) }) {
                return FilterProvider.ETROG to "זוהתה תעודת SSL של אתרוג/רימון"
            }
        }

        // Step 4: Active Etrog / Rimon portal host probe
        val etrogHost = settings.etrogProbeHost.trim()
        if (etrogHost.isNotEmpty()) {
            val etrogCheck = checkHostContainsKeywords(network, etrogHost, keywords + listOf("etrog", "rimon", "אתרוג", "רימון"))
            if (etrogCheck != null) {
                return FilterProvider.ETROG to etrogCheck
            }
        }

        return FilterProvider.STANDARD to "רשת רגילה (לא זוהה סינון נטפרי או אתרוג)"
    }

    private fun openProtectedSocket(network: Network, host: String, port: Int, timeoutMs: Int = 2500): Socket? {
        val protector = socketProtectorRef.get()
        return runCatching {
            val addrs = network.getAllByName(host)
            val targetAddr = addrs.firstOrNull { it is Inet4Address } ?: addrs.firstOrNull() ?: return null
            val socket = Socket()
            try {
                if (protector != null) {
                    if (!protector(socket)) throw java.io.IOException("protect() failed")
                } else {
                    network.bindSocket(socket)
                }
                socket.soTimeout = timeoutMs
                socket.connect(InetSocketAddress(targetAddr, port), timeoutMs)
                socket
            } catch (e: Exception) {
                runCatching { socket.close() }
                throw e
            }
        }.getOrNull()
    }

    private fun checkNetFreeEndpoint(network: Network, probeUrl: String): String? {
        val parsed = runCatching { URL(probeUrl) }.getOrNull() ?: return null
        val host = parsed.host
        val port = if (parsed.port > 0) parsed.port else if (parsed.protocol == "https") 443 else 80
        val path = parsed.file.ifEmpty { "/user/0" }

        return runCatching {
            val rawSocket = openProtectedSocket(network, host, port) ?: return null
            rawSocket.use { sock ->
                if (parsed.protocol == "https") {
                    val sslSocket = createTrustAllSslFactory().createSocket(sock, host, port, true) as SSLSocket
                    sslSocket.soTimeout = 2500
                    sslSocket.startHandshake()
                    val certs = sslSocket.session.peerCertificates
                    val issuer = (certs.firstOrNull() as? X509Certificate)?.issuerX500Principal?.name.orEmpty()
                    if (issuer.lowercase().contains("netfree")) {
                        return "זוהה שרת ותעודת נטפרי ($host)"
                    }
                    val out = sslSocket.outputStream
                    out.write("GET $path HTTP/1.1\r\nHost: $host\r\nConnection: close\r\n\r\n".toByteArray())
                    out.flush()
                    val body = BufferedReader(InputStreamReader(sslSocket.inputStream)).readText()
                    if (body.contains("isNetFree", ignoreCase = true) || body.contains("netfree", ignoreCase = true)) {
                        return "זוהה חיבור נטפרי פעיל ($host)"
                    }
                } else {
                    val out = sock.getOutputStream()
                    out.write("GET $path HTTP/1.1\r\nHost: $host\r\nConnection: close\r\n\r\n".toByteArray())
                    out.flush()
                    val body = BufferedReader(InputStreamReader(sock.getInputStream())).readText()
                    if (body.contains("isNetFree", ignoreCase = true) || body.contains("netfree", ignoreCase = true)) {
                        return "זוהה חיבור נטפרי פעיל ($host)"
                    }
                }
            }
            null
        }.getOrNull()
    }

    private fun inspectTlsIssuer(network: Network, host: String, port: Int): String? {
        return runCatching {
            val rawSocket = openProtectedSocket(network, host, port) ?: return null
            rawSocket.use { sock ->
                val sslSocket = createTrustAllSslFactory().createSocket(sock, host, port, true) as SSLSocket
                sslSocket.soTimeout = 2500
                sslSocket.startHandshake()
                val cert = sslSocket.session.peerCertificates.firstOrNull() as? X509Certificate
                cert?.issuerX500Principal?.name
            }
        }.getOrNull()
    }

    private fun checkHostContainsKeywords(
        network: Network,
        host: String,
        keywords: List<String>
    ): String? {
        return runCatching {
            val rawSocket = openProtectedSocket(network, host, 80) ?: return null
            rawSocket.use { sock ->
                val out = sock.getOutputStream()
                out.write("GET / HTTP/1.1\r\nHost: $host\r\nConnection: close\r\n\r\n".toByteArray())
                out.flush()
                val response = BufferedReader(InputStreamReader(sock.getInputStream())).readText().take(4096).lowercase()
                if (keywords.any { response.contains(it) }) {
                    "זוהה פורטל אתרוג/רימון ($host)"
                } else {
                    null
                }
            }
        }.getOrNull()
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
        val etrogWords = settings.etrogKeywords
            .split(',', ';')
            .map { it.trim().lowercase() }
            .filter { it.isNotEmpty() }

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

    private fun createTrustAllSslFactory() = SSLContext.getInstance("TLS").apply {
        val defaultTmf = runCatching {
            TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm()).apply {
                init(null as KeyStore?)
            }
        }.getOrNull()
        val defaultTm = defaultTmf?.trustManagers?.filterIsInstance<X509TrustManager>()?.firstOrNull()

        val probeTm = arrayOf<TrustManager>(object : X509TrustManager {
            override fun checkClientTrusted(chain: Array<X509Certificate>, authType: String) {}
            override fun checkServerTrusted(chain: Array<X509Certificate>, authType: String) {
                // Delegate to OS TrustManager (which trusts System + User NetFree CA certs via network_security_config)
                // while still allowing peer-issuer inspection if the device hasn't installed the filter CA yet.
                runCatching { defaultTm?.checkServerTrusted(chain, authType) }
            }
            override fun getAcceptedIssuers(): Array<X509Certificate> =
                defaultTm?.acceptedIssuers ?: emptyArray()
        })
        init(null, probeTm, null)
    }.socketFactory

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
