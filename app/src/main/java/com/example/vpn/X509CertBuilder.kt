package com.example.vpn

import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.math.BigInteger
import java.net.InetAddress
import java.security.MessageDigest
import java.security.PrivateKey
import java.security.PublicKey
import java.security.SecureRandom
import java.security.Signature
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.TimeZone

/** Minimal DER writer that issues X.509 v3 certificates (root CA or TLS leaf) with no crypto dependencies. */
internal object X509CertBuilder {

    fun keyIdentifier(publicKey: PublicKey): ByteArray {
        return MessageDigest.getInstance("SHA-1").digest(publicKey.encoded)
    }

    fun build(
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
        authorityKeyIdentifier: ByteArray?,
        random: SecureRandom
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
            val ski = keyIdentifier(subjectPublicKey)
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
}
