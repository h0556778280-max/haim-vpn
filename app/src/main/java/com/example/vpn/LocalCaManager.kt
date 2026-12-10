package com.example.vpn

import android.content.Context
import android.os.Build
import java.io.File
import java.math.BigInteger
import java.security.KeyFactory
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.PrivateKey
import java.security.SecureRandom
import java.security.cert.X509Certificate
import java.security.spec.PKCS8EncodedKeySpec
import java.util.Collections
import java.util.Date
import java.util.concurrent.atomic.AtomicLong
import javax.net.ssl.KeyManagerFactory
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLSocketFactory
import javax.net.ssl.TrustManagerFactory
import javax.net.ssl.X509TrustManager

/**
 * Pure-Kotlin X.509 v3 Root CA + on-demand leaf certificate generator and cache.
 * Zero external cryptography dependencies; stores its Root CA under app-private filesDir/ca/.
 */
class LocalCaManager(private val caDir: File) {

    constructor(context: Context) : this(File(context.filesDir, "ca"))

    private val random = SecureRandom()
    private val serialCounter = AtomicLong(System.currentTimeMillis() * 1000L)
    private val lock = Any()

    @Volatile
    private var caCertificate: X509Certificate? = null

    @Volatile
    private var caPrivateKey: PrivateKey? = null

    @Volatile
    private var leafKeyPair: KeyPair? = null

    private val hostSslContextCache: MutableMap<String, SSLContext> = Collections.synchronizedMap(
        object : LinkedHashMap<String, SSLContext>(64, 0.75f, true) {
            override fun removeEldestEntry(eldest: MutableMap.MutableEntry<String, SSLContext>?): Boolean {
                return size > 128
            }
        }
    )

    val upstreamTrustManager: X509TrustManager? by lazy {
        runCatching {
            val tmf = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm()).apply {
                init(null as KeyStore?)
            }
            tmf.trustManagers.filterIsInstance<X509TrustManager>().firstOrNull()
        }.getOrNull()
    }

    val upstreamSslSocketFactory: SSLSocketFactory by lazy {
        SSLContext.getInstance("TLS").apply {
            val tm = upstreamTrustManager?.let { arrayOf(it) }
            init(null, tm, random)
        }.socketFactory
    }

    fun getOrCreateCa(): Pair<X509Certificate, PrivateKey> {
        val existingCert = caCertificate
        val existingKey = caPrivateKey
        if (existingCert != null && existingKey != null) {
            return existingCert to existingKey
        }
        synchronized(lock) {
            val c2 = caCertificate
            val k2 = caPrivateKey
            if (c2 != null && k2 != null) return c2 to k2

            caDir.mkdirs()
            val p12File = File(caDir, CA_P12_NAME)
            val derFile = File(caDir, CA_DER_NAME)
            if (p12File.exists()) {
                val loaded = runCatching { loadCaFromP12(p12File) }.getOrNull()
                if (loaded != null && loaded.first.notAfter.after(Date())) {
                    caCertificate = loaded.first
                    caPrivateKey = loaded.second
                    if (!derFile.exists()) {
                        runCatching { derFile.writeBytes(loaded.first.encoded) }
                    }
                    ensureLeafKeyPair()
                    return loaded
                }
            }

            val kp = generateRsa2048KeyPair()
            val nowMs = System.currentTimeMillis()
            val notBefore = Date(nowMs - 24L * 3600_000L)
            val notAfter = Date(nowMs + 10L * 365L * 24L * 3600_000L)
            val serial = BigInteger(63, random).abs().max(BigInteger.ONE)
            val cert = X509CertBuilder.build(
                issuerCn = CA_COMMON_NAME,
                issuerOrg = CA_ORGANIZATION,
                subjectCn = CA_COMMON_NAME,
                subjectOrg = CA_ORGANIZATION,
                serialNumber = serial,
                notBefore = notBefore,
                notAfter = notAfter,
                subjectPublicKey = kp.public,
                signingKey = kp.private,
                isCa = true,
                sanHost = null,
                authorityKeyIdentifier = null,
                random = random
            )

            saveCaToP12(p12File, cert, kp.private)
            runCatching { derFile.writeBytes(cert.encoded) }
            caCertificate = cert
            caPrivateKey = kp.private
            ensureLeafKeyPair()
            return cert to kp.private
        }
    }

    fun exportCaCertificateDer(): ByteArray = getOrCreateCa().first.encoded

    fun getServerSslContext(hostname: String): SSLContext {
        val cleanHost = hostname.trim().lowercase().ifEmpty { "localhost" }
        hostSslContextCache[cleanHost]?.let { return it }

        synchronized(lock) {
            hostSslContextCache[cleanHost]?.let { return it }

            val (rootCert, rootKey) = getOrCreateCa()
            val leafKp = ensureLeafKeyPair()
            val rootSki = X509CertBuilder.keyIdentifier(rootCert.publicKey)
            val nowMs = System.currentTimeMillis()
            val serial = BigInteger.valueOf(serialCounter.incrementAndGet())

            val leafCert = X509CertBuilder.build(
                issuerCn = CA_COMMON_NAME,
                issuerOrg = CA_ORGANIZATION,
                subjectCn = cleanHost,
                subjectOrg = CA_ORGANIZATION,
                serialNumber = serial,
                notBefore = Date(nowMs - 24L * 3600_000L),
                notAfter = Date(nowMs + 365L * 24L * 3600_000L),
                subjectPublicKey = leafKp.public,
                signingKey = rootKey,
                isCa = false,
                sanHost = cleanHost,
                authorityKeyIdentifier = rootSki,
                random = random
            )

            val ks = KeyStore.getInstance(KeyStore.getDefaultType()).apply {
                load(null, null)
                setKeyEntry(
                    "leaf",
                    leafKp.private,
                    charArrayOf(),
                    arrayOf(leafCert, rootCert)
                )
            }
            val kmf = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm()).apply {
                init(ks, charArrayOf())
            }
            val ctx = SSLContext.getInstance("TLS").apply {
                init(kmf.keyManagers, null, random)
            }
            hostSslContextCache[cleanHost] = ctx
            return ctx
        }
    }

    @Volatile private var caInstalledCache: Boolean = false
    @Volatile private var caInstalledCheckedAtMs: Long = 0L

    /** Cached (60s) – the full AndroidCAStore scan is expensive and was called per handshake/probe. */
    fun isCaInstalledInAndroidStore(): Boolean {
        val now = android.os.SystemClock.elapsedRealtime()
        if (caInstalledCheckedAtMs != 0L && now - caInstalledCheckedAtMs < 60_000L) return caInstalledCache
        val result = scanCaInstalledInAndroidStore()
        caInstalledCache = result
        caInstalledCheckedAtMs = now
        return result
    }

    private fun scanCaInstalledInAndroidStore(): Boolean {
        val caCert = runCatching { getOrCreateCa().first }.getOrNull() ?: return false
        val caBytes = runCatching { caCert.encoded }.getOrNull() ?: return false
        runCatching {
            val ks = KeyStore.getInstance("AndroidCAStore")
            ks.load(null, null)
            return ks.getCertificateAlias(caCert) != null
        }
        return runCatching {
            val ks = KeyStore.getInstance("AndroidCAStore")
            ks.load(null, null)
            val aliases = ks.aliases()
            while (aliases.hasMoreElements()) {
                val alias = aliases.nextElement()
                val cert = ks.getCertificate(alias) as? X509Certificate ?: continue
                if (cert.encoded.contentEquals(caBytes)) {
                    return@runCatching true
                }
            }
            false
        }.getOrDefault(false)
    }

    private fun ensureLeafKeyPair(): KeyPair {
        leafKeyPair?.let { return it }
        val keyFile = File(caDir, LEAF_KEY_NAME)
        val pubFile = File(caDir, LEAF_PUB_NAME)
        if (keyFile.exists() && pubFile.exists()) {
            val loaded = runCatching {
                val kf = KeyFactory.getInstance("RSA")
                val priv = kf.generatePrivate(PKCS8EncodedKeySpec(keyFile.readBytes()))
                val pub = kf.generatePublic(java.security.spec.X509EncodedKeySpec(pubFile.readBytes()))
                KeyPair(pub, priv)
            }.getOrNull()
            if (loaded != null) {
                leafKeyPair = loaded
                return loaded
            }
        }
        val generated = generateRsa2048KeyPair()
        runCatching {
            keyFile.writeBytes(generated.private.encoded)
            pubFile.writeBytes(generated.public.encoded)
        }
        leafKeyPair = generated
        return generated
    }

    private fun loadCaFromP12(file: File): Pair<X509Certificate, PrivateKey>? {
        val ks = KeyStore.getInstance("PKCS12")
        file.inputStream().use { ks.load(it, P12_PASSWORD) }
        val cert = ks.getCertificate(CA_ALIAS) as? X509Certificate ?: return null
        val key = ks.getKey(CA_ALIAS, P12_PASSWORD) as? PrivateKey ?: return null
        return cert to key
    }

    private fun saveCaToP12(file: File, cert: X509Certificate, key: PrivateKey) {
        val ks = KeyStore.getInstance("PKCS12")
        ks.load(null, null)
        ks.setKeyEntry(CA_ALIAS, key, P12_PASSWORD, arrayOf(cert))
        file.outputStream().use { out ->
            ks.store(out, P12_PASSWORD)
            out.flush()
        }
    }

    private fun generateRsa2048KeyPair(): KeyPair {
        val kpg = KeyPairGenerator.getInstance("RSA")
        kpg.initialize(2048, random)
        return kpg.generateKeyPair()
    }

    companion object {
        const val CA_COMMON_NAME = "NetWall Local Path Filter CA"
        const val CA_ORGANIZATION = "NetWall Firewall"
        private const val CA_P12_NAME = "netwall_ca.p12"
        private const val CA_DER_NAME = "netwall_ca.crt"
        private const val LEAF_KEY_NAME = "leaf_rsa.pk8"
        private const val LEAF_PUB_NAME = "leaf_rsa.pub"
        private const val CA_ALIAS = "netwall_ca"
        private val P12_PASSWORD = "netwall_local_ca".toCharArray()

        fun isApi29OrHigher(): Boolean = Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q
    }
}
