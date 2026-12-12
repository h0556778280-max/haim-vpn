package com.example.vpn

import android.net.Network
import java.io.BufferedReader
import java.io.IOException
import java.io.InputStreamReader
import java.net.Inet4Address
import java.net.InetSocketAddress
import java.net.Socket
import java.net.URL
import java.security.KeyStore
import java.security.cert.X509Certificate
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLSocket
import javax.net.ssl.TrustManager
import javax.net.ssl.TrustManagerFactory
import javax.net.ssl.X509TrustManager

/**
 * Probe traffic over real sockets bound to the physical [network] (or protected from our own VPN).
 * Every call returns null on any failure: a probe that cannot run never claims a provider.
 */
internal class SocketProbeTransport(
    private val network: Network,
    private val protector: ((Socket) -> Boolean)?
) : ProbeTransport {

    override fun netFreeEndpoint(probeUrl: String): NetFreeReply? {
        val url = runCatching { URL(probeUrl) }.getOrNull() ?: return null
        val https = url.protocol == "https"
        val port = if (url.port > 0) url.port else if (https) 443 else 80
        val path = url.file.ifEmpty { "/user/0" }
        return runCatching {
            open(url.host, port)?.use { raw ->
                if (https) {
                    val ssl = tlsFactory.createSocket(raw, url.host, port, true) as SSLSocket
                    ssl.soTimeout = TIMEOUT_MS
                    ssl.startHandshake()
                    val issuer = chainNamesOf(ssl)
                    val body = if (issuer.contains("netfree")) null
                    else httpGet(ssl, url.host, path)
                    NetFreeReply(url.host, issuer, body)
                } else {
                    NetFreeReply(url.host, "", httpGet(raw, url.host, path))
                }
            }
        }.getOrNull()
    }

    override fun tlsChain(host: String, port: Int): String? = runCatching {
        open(host, port)?.use { raw ->
            val ssl = tlsFactory.createSocket(raw, host, port, true) as SSLSocket
            ssl.soTimeout = TIMEOUT_MS
            ssl.startHandshake()
            chainNamesOf(ssl).ifEmpty { null }
        }
    }.getOrNull()

    override fun portalPage(host: String): String? = runCatching {
        open(host, 80)?.use { raw -> httpGet(raw, host, "/").take(4096).lowercase() }
    }.getOrNull()

    /** Subject and issuer of every presented certificate, lowercased. */
    private fun chainNamesOf(ssl: SSLSocket): String =
        ssl.session.peerCertificates.filterIsInstance<X509Certificate>()
            .joinToString(" | ") { "${it.subjectX500Principal.name} ; ${it.issuerX500Principal.name}" }
            .lowercase()

    private fun httpGet(socket: Socket, host: String, path: String): String {
        val out = socket.getOutputStream()
        out.write("GET $path HTTP/1.1\r\nHost: $host\r\nConnection: close\r\n\r\n".toByteArray())
        out.flush()
        return BufferedReader(InputStreamReader(socket.getInputStream())).readText()
    }

    private fun open(host: String, port: Int): Socket? {
        val addresses = network.getAllByName(host)
        val target = addresses.firstOrNull { it is Inet4Address } ?: addresses.firstOrNull() ?: return null
        val socket = Socket()
        try {
            // Bind to the physical network being probed (the default one may be another) and keep the socket
            // out of our own TUN. A failed bind alone is fine while protect() works, and vice versa.
            val bound = runCatching { network.bindSocket(socket) }.isSuccess
            val protectedOk = protector?.invoke(socket) ?: false
            if (!bound && !protectedOk) throw IOException("probe socket could not leave the VPN")
            socket.soTimeout = TIMEOUT_MS
            socket.connect(InetSocketAddress(target, port), TIMEOUT_MS)
            return socket
        } catch (e: Exception) {
            runCatching { socket.close() }
            throw e
        }
    }

    private companion object {
        const val TIMEOUT_MS = 2500

        /**
         * Handshake that still lets us read the peer certificate when the device does not yet trust the
         * filter's CA: validation failures are swallowed on purpose, the probe only inspects the issuer.
         */
        val tlsFactory by lazy {
            val defaultTm = runCatching {
                TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm())
                    .apply { init(null as KeyStore?) }
                    .trustManagers.filterIsInstance<X509TrustManager>().firstOrNull()
            }.getOrNull()
            val inspecting = object : X509TrustManager {
                override fun checkClientTrusted(chain: Array<X509Certificate>, authType: String) {}
                override fun checkServerTrusted(chain: Array<X509Certificate>, authType: String) {
                    runCatching { defaultTm?.checkServerTrusted(chain, authType) }
                }
                override fun getAcceptedIssuers(): Array<X509Certificate> =
                    defaultTm?.acceptedIssuers ?: emptyArray()
            }
            SSLContext.getInstance("TLS").apply { init(null, arrayOf<TrustManager>(inspecting), null) }.socketFactory
        }
    }
}
