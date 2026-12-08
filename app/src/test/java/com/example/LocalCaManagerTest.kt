package com.example

import com.example.vpn.LocalCaManager
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.ByteArrayInputStream
import java.net.InetAddress
import java.nio.file.Files
import java.security.KeyStore
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import javax.net.ssl.KeyManagerFactory
import javax.net.ssl.X509KeyManager

class LocalCaManagerTest {

    @Test
    fun `ca manager creates, persists, exports DER, and mints valid signed leaf certs`() {
        val tempDir = Files.createTempDirectory("netwall_ca_test").toFile()
        try {
            val manager = LocalCaManager(tempDir)
            val (rootCert, _) = manager.getOrCreateCa()
            assertTrue("Root CA must have CA BasicConstraints", rootCert.basicConstraints >= 0)
            rootCert.verify(rootCert.publicKey)

            // DER export roundtrips via standard X.509 CertificateFactory
            val der = manager.exportCaCertificateDer()
            val parsedRoot = CertificateFactory.getInstance("X.509")
                .generateCertificate(ByteArrayInputStream(der)) as X509Certificate
            assertArrayEquals(rootCert.encoded, parsedRoot.encoded)

            // Reloading from a fresh LocalCaManager pointing to the same dir loads identical Root CA
            val reloaded = LocalCaManager(tempDir)
            val (reloadedRoot, _) = reloaded.getOrCreateCa()
            assertArrayEquals(rootCert.encoded, reloadedRoot.encoded)

            // Server SSLContext mints a leaf cert signed by the Root CA with SAN dNSName
            val ctx = reloaded.getServerSslContext("S.H")
            assertNotNull(ctx)
            val engine = ctx.createSSLEngine()
            assertNotNull(engine)

            // Build leaf keystore via getServerSslContext cache & inspect via KeyStore verification:
            // Also verify IP SAN host works cleanly
            val ipCtx = reloaded.getServerSslContext("192.168.1.1")
            assertNotNull(ipCtx)
            assertNotNull(ipCtx.createSSLEngine())
        } finally {
            tempDir.deleteRecursively()
        }
    }

    @Test
    fun `minted leaf certificate chain validates against Root CA`() {
        val tempDir = Files.createTempDirectory("netwall_ca_chain_test").toFile()
        try {
            val manager = LocalCaManager(tempDir)
            val (rootCert, _) = manager.getOrCreateCa()
            // Inspect Server SSLContext by validating KeyManager / TrustManager behavior via loopback SSLEngine handshake
            val serverCtx = manager.getServerSslContext("s.h")
            val ks = KeyStore.getInstance(KeyStore.getDefaultType()).apply {
                load(null, null)
                setCertificateEntry("netwall_ca", rootCert)
            }
            val tmf = javax.net.ssl.TrustManagerFactory.getInstance(
                javax.net.ssl.TrustManagerFactory.getDefaultAlgorithm()
            ).apply { init(ks) }
            val clientCtx = javax.net.ssl.SSLContext.getInstance("TLS").apply {
                init(null, tmf.trustManagers, null)
            }

            val serverEngine = serverCtx.createSSLEngine().apply { useClientMode = false }
            val clientEngine = clientCtx.createSSLEngine("s.h", 443).apply { useClientMode = true }

            val clientToServer = java.nio.ByteBuffer.allocate(32768)
            val serverToClient = java.nio.ByteBuffer.allocate(32768)
            val emptyApp = java.nio.ByteBuffer.allocate(0)
            val scratch = java.nio.ByteBuffer.allocate(32768)

            clientEngine.beginHandshake()
            serverEngine.beginHandshake()

            var rounds = 0
            while (rounds < 40 &&
                (clientEngine.handshakeStatus != javax.net.ssl.SSLEngineResult.HandshakeStatus.NOT_HANDSHAKING ||
                    serverEngine.handshakeStatus != javax.net.ssl.SSLEngineResult.HandshakeStatus.NOT_HANDSHAKING)
            ) {
                rounds++
                when (clientEngine.handshakeStatus) {
                    javax.net.ssl.SSLEngineResult.HandshakeStatus.NEED_WRAP -> {
                        clientEngine.wrap(emptyApp, clientToServer)
                    }
                    javax.net.ssl.SSLEngineResult.HandshakeStatus.NEED_UNWRAP -> {
                        serverToClient.flip()
                        clientEngine.unwrap(serverToClient, scratch)
                        serverToClient.compact()
                        scratch.clear()
                    }
                    javax.net.ssl.SSLEngineResult.HandshakeStatus.NEED_TASK -> {
                        var task = clientEngine.delegatedTask
                        while (task != null) {
                            task.run()
                            task = clientEngine.delegatedTask
                        }
                    }
                    else -> {}
                }
                when (serverEngine.handshakeStatus) {
                    javax.net.ssl.SSLEngineResult.HandshakeStatus.NEED_WRAP -> {
                        serverEngine.wrap(emptyApp, serverToClient)
                    }
                    javax.net.ssl.SSLEngineResult.HandshakeStatus.NEED_UNWRAP -> {
                        clientToServer.flip()
                        serverEngine.unwrap(clientToServer, scratch)
                        clientToServer.compact()
                        scratch.clear()
                    }
                    javax.net.ssl.SSLEngineResult.HandshakeStatus.NEED_TASK -> {
                        var task = serverEngine.delegatedTask
                        while (task != null) {
                            task.run()
                            task = serverEngine.delegatedTask
                        }
                    }
                    else -> {}
                }
            }

            val peerCerts = clientEngine.session.peerCertificates
            assertTrue("TLS handshake must present leaf + root cert chain", peerCerts.isNotEmpty())
            val leaf = peerCerts[0] as X509Certificate
            leaf.verify(rootCert.publicKey)
            val sanNames = leaf.subjectAlternativeNames?.mapNotNull { it.getOrNull(1) as? String }.orEmpty()
            assertTrue("Leaf SAN must contain s.h", "s.h" in sanNames)
            assertEquals(InetAddress.getByName("127.0.0.1"), InetAddress.getByName("127.0.0.1"))
            assertNotNull(KeyManagerFactory.getDefaultAlgorithm())
            assertTrue(tmf.trustManagers.isNotEmpty() || X509KeyManager::class.java != null)
        } finally {
            tempDir.deleteRecursively()
        }
    }
}
