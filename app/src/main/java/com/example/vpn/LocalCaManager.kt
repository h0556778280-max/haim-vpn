package com.example.vpn

import android.content.Context
import android.os.Build
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.File
import java.math.BigInteger
import java.net.InetAddress
import java.security.KeyFactory
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.MessageDigest
import java.security.PrivateKey
import java.security.PublicKey
import java.security.SecureRandom
import java.security.Signature
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.security.spec.PKCS8EncodedKeySpec
import java.text.SimpleDateFormat
import java.util.Collections
import java.util.Date
import java.util.Locale
import java.util.TimeZone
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
            val cert = buildX509Certificate(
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
                authorityKeyIdentifier = null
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
            val rootSki = sha1PublicKey(rootCert.publicKey)
            val nowMs = System.currentTimeMillis()
            val serial = BigInteger.valueOf(serialCounter.incrementAndGet())

            val leafCert = buildX509Certificate(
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
                authorityKeyIdentifier = rootSki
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

    private fun sha1PublicKey(publicKey: PublicKey): ByteArray {
        return MessageDigest.getInstance("SHA-1").digest(publicKey.encoded)
    }

    private fun buildX509Certificate(
        issuerCn: String,
        issuerOrg: String,
        subjectCn: String,
        subjectOrg: String,
        serialNumber: BigInteger,
        notBefore: Date,
        notAfter: Date,
        subjectPublicKey: PublicKey,
        signingKey: PrivateKey,
        isCa: Boolean,
        sanHost: String?,
        authorityKeyIdentifier: ByteArray?
    ): X509Certificate {
        val versionExplicit = derTlv(0xA0, derInteger(BigInteger.valueOf(2L))) // v3
        val serial = derInteger(serialNumber.abs())
        val sigAlg = derSequence(derOid(OID_SHA256_WITH_RSA), byteArrayOf(0x05, 0x00))
        val issuer = encodeX500Name(issuerCn, issuerOrg)
        val validity = derSequence(encodeUtcTime(notBefore), encodeUtcTime(notAfter))
        val subject = encodeX500Name(subjectCn, subjectOrg)
        val spki = subjectPublicKey.encoded

        val extensionsList = ArrayList<ByteArray>()
        // BasicConstraints (2.5.29.19) critical
        val bcValue = if (isCa) {
            derSequence(byteArrayOf(0x01, 0x01, 0xFF.toByte()))
        } else {
            derSequence()
        }
        extensionsList.add(encodeExtension(OID_BASIC_CONSTRAINTS, critical = true, value = bcValue))

        // KeyUsage (2.5.29.15) critical
        val kuBits = if (isCa) {
            // keyCertSign (bit 5 -> 0x04) + cRLSign (bit 6 -> 0x02) = 0x06, 1 unused bit
            derBitString(unusedBits = 1, bytes = byteArrayOf(0x06))
        } else {
            // digitalSignature (bit 0 -> 0x80) + keyEncipherment (bit 2 -> 0x20) = 0xA0, 5 unused bits
            derBitString(unusedBits = 5, bytes = byteArrayOf(0xA0.toByte()))
        }
        extensionsList.add(encodeExtension(OID_KEY_USAGE, critical = true, value = kuBits))

        if (isCa) {
            val ski = sha1PublicKey(subjectPublicKey)
            extensionsList.add(encodeExtension(OID_SUBJECT_KEY_ID, critical = false, value = derOctetString(ski)))
        } else {
            // ExtendedKeyUsage serverAuth (1.3.6.1.5.5.7.3.1)
            val eku = derSequence(derOid(OID_EXT_KEY_USAGE_SERVER_AUTH))
            extensionsList.add(encodeExtension(OID_EXT_KEY_USAGE, critical = false, value = eku))

            // SubjectAlternativeName (2.5.29.17)
            if (!sanHost.isNullOrBlank()) {
                val ipBytes = parseLiteralIpBytes(sanHost)
                val sanEntry = if (ipBytes != null) {
                    derTlv(0x87, ipBytes) // [7] iPAddress
                } else {
                    derTlv(0x82, sanHost.toByteArray(Charsets.US_ASCII)) // [2] dNSName
                }
                extensionsList.add(encodeExtension(OID_SUBJECT_ALT_NAME, critical = false, value = derSequence(sanEntry)))
            }

            if (authorityKeyIdentifier != null) {
                val aki = derSequence(derTlv(0x80, authorityKeyIdentifier))
                extensionsList.add(encodeExtension(OID_AUTHORITY_KEY_ID, critical = false, value = aki))
            }
        }

        val extensionsBlock = derTlv(0xA3, derSequence(*extensionsList.toTypedArray()))
        val tbsCert = derSequence(
            versionExplicit,
            serial,
            sigAlg,
            issuer,
            validity,
            subject,
            spki,
            extensionsBlock
        )

        val signatureBytes = Signature.getInstance("SHA256withRSA").apply {
            initSign(signingKey, random)
            update(tbsCert)
        }.sign()

        val fullCertDer = derSequence(
            tbsCert,
            sigAlg,
            derBitString(unusedBits = 0, bytes = signatureBytes)
        )

        val cf = CertificateFactory.getInstance("X.509")
        return cf.generateCertificate(ByteArrayInputStream(fullCertDer)) as X509Certificate
    }

    private fun parseLiteralIpBytes(host: String): ByteArray? {
        val isV4Literal = host.all { it.isDigit() || it == '.' } && '.' in host
        val isV6Literal = ':' in host
        if (!isV4Literal && !isV6Literal) return null
        return runCatching { InetAddress.getByName(host).address }.getOrNull()
    }

    private fun encodeX500Name(commonName: String, organization: String): ByteArray {
        val cnRdn = derSet(derSequence(derOid(OID_COMMON_NAME), derUtf8String(commonName)))
        val orgRdn = derSet(derSequence(derOid(OID_ORGANIZATION), derUtf8String(organization)))
        return derSequence(orgRdn, cnRdn)
    }

    private fun encodeExtension(oid: IntArray, critical: Boolean, value: ByteArray): ByteArray {
        return if (critical) {
            derSequence(derOid(oid), byteArrayOf(0x01, 0x01, 0xFF.toByte()), derOctetString(value))
        } else {
            derSequence(derOid(oid), derOctetString(value))
        }
    }

    private fun encodeUtcTime(date: Date): ByteArray {
        val fmt = SimpleDateFormat("yyMMddHHmmss'Z'", Locale.US).apply {
            timeZone = TimeZone.getTimeZone("UTC")
        }
        return derTlv(0x17, fmt.format(date).toByteArray(Charsets.US_ASCII))
    }

    private fun derSequence(vararg items: ByteArray): ByteArray = derTlv(0x30, concat(*items))
    private fun derSet(vararg items: ByteArray): ByteArray = derTlv(0x31, concat(*items))
    private fun derOctetString(bytes: ByteArray): ByteArray = derTlv(0x04, bytes)
    private fun derUtf8String(text: String): ByteArray = derTlv(0x0C, text.toByteArray(Charsets.UTF_8))

    private fun derBitString(unusedBits: Int, bytes: ByteArray): ByteArray {
        val body = ByteArray(1 + bytes.size)
        body[0] = (unusedBits and 0xFF).toByte()
        System.arraycopy(bytes, 0, body, 1, bytes.size)
        return derTlv(0x03, body)
    }

    private fun derInteger(value: BigInteger): ByteArray = derTlv(0x02, value.toByteArray())

    private fun derOid(arcs: IntArray): ByteArray {
        val out = ByteArrayOutputStream()
        out.write(arcs[0] * 40 + arcs[1])
        for (i in 2 until arcs.size) {
            var v = arcs[i]
            val stack = IntArray(6)
            var idx = 0
            stack[idx++] = v and 0x7F
            v = v ushr 7
            while (v > 0) {
                stack[idx++] = (v and 0x7F) or 0x80
                v = v ushr 7
            }
            for (j in idx - 1 downTo 0) {
                out.write(stack[j])
            }
        }
        return derTlv(0x06, out.toByteArray())
    }

    private fun derTlv(tag: Int, content: ByteArray): ByteArray {
        val out = ByteArrayOutputStream(content.size + 6)
        out.write(tag)
        val len = content.size
        when {
            len < 0x80 -> out.write(len)
            len <= 0xFF -> {
                out.write(0x81)
                out.write(len)
            }
            len <= 0xFFFF -> {
                out.write(0x82)
                out.write((len ushr 8) and 0xFF)
                out.write(len and 0xFF)
            }
            else -> {
                out.write(0x83)
                out.write((len ushr 16) and 0xFF)
                out.write((len ushr 8) and 0xFF)
                out.write(len and 0xFF)
            }
        }
        out.write(content)
        return out.toByteArray()
    }

    private fun concat(vararg arrays: ByteArray): ByteArray {
        var total = 0
        for (a in arrays) total += a.size
        val out = ByteArray(total)
        var pos = 0
        for (a in arrays) {
            System.arraycopy(a, 0, out, pos, a.size)
            pos += a.size
        }
        return out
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

        private val OID_COMMON_NAME = intArrayOf(2, 5, 4, 3)
        private val OID_ORGANIZATION = intArrayOf(2, 5, 4, 10)
        private val OID_SHA256_WITH_RSA = intArrayOf(1, 2, 840, 113549, 1, 1, 11)
        private val OID_SUBJECT_KEY_ID = intArrayOf(2, 5, 29, 14)
        private val OID_KEY_USAGE = intArrayOf(2, 5, 29, 15)
        private val OID_SUBJECT_ALT_NAME = intArrayOf(2, 5, 29, 17)
        private val OID_BASIC_CONSTRAINTS = intArrayOf(2, 5, 29, 19)
        private val OID_AUTHORITY_KEY_ID = intArrayOf(2, 5, 29, 35)
        private val OID_EXT_KEY_USAGE = intArrayOf(2, 5, 29, 37)
        private val OID_EXT_KEY_USAGE_SERVER_AUTH = intArrayOf(1, 3, 6, 1, 5, 5, 7, 3, 1)

        fun isApi29OrHigher(): Boolean = Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q
    }
}
