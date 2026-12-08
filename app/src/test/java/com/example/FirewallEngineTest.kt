package com.example

import com.example.data.db.AppRuleEntity
import com.example.data.db.DomainRuleEntity
import com.example.data.model.AppRuleAction
import com.example.data.model.ConditionScope
import com.example.data.model.DomainFilterMode
import com.example.data.model.DomainListType
import com.example.data.model.DomainMatchMode
import com.example.data.model.FilterProvider
import com.example.data.model.NetworkContext
import com.example.data.model.NetworkTransport
import com.example.data.preferences.FirewallSettings
import com.example.domain.FlowVerdict
import com.example.domain.RuleEvaluator
import com.example.vpn.PacketParser
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Test
import java.net.InetAddress

class FirewallEngineTest {

    @Test
    fun `rule priority prioritizes NetFree and Etrog over Wifi and Cellular`() {
        val evaluator = RuleEvaluator("com.aistudio.netwall.jstarx")
        evaluator.updateSnapshot(
            settings = FirewallSettings(defaultNewAppAction = AppRuleAction.BLOCK),
            appRules = listOf(
                AppRuleEntity(
                    packageName = "com.android.chrome",
                    defaultAction = AppRuleAction.BLOCK,
                    wifiAction = AppRuleAction.DOMAIN_FILTER,
                    cellularAction = AppRuleAction.BLOCK,
                    netfreeAction = AppRuleAction.ALLOW,
                    etrogAction = AppRuleAction.DOMAIN_FILTER
                )
            ),
            domainRules = emptyList()
        )

        // On NetFree over Cellular -> NetFree override wins (ALLOW)
        val netfreeCtx = NetworkContext(
            transport = NetworkTransport.CELLULAR,
            provider = FilterProvider.NETFREE,
            isConnected = true
        )
        val res1 = evaluator.evaluate("com.android.chrome", "example.com", 443, false, netfreeCtx)
        assertEquals(FlowVerdict.ALLOW, res1.verdict)

        // On Standard Wi-Fi -> Wi-Fi override wins (DOMAIN_FILTER -> DEFER_FOR_SNI when domain null on SYN)
        val wifiCtx = NetworkContext(
            transport = NetworkTransport.WIFI,
            provider = FilterProvider.STANDARD,
            isConnected = true
        )
        val res2 = evaluator.evaluate("com.android.chrome", null, 443, true, wifiCtx)
        assertEquals(FlowVerdict.DEFER_FOR_SNI, res2.verdict)

        // On Standard Cellular -> Cellular override wins (BLOCK)
        val simCtx = NetworkContext(
            transport = NetworkTransport.CELLULAR,
            provider = FilterProvider.STANDARD,
            isConnected = true
        )
        val res3 = evaluator.evaluate("com.android.chrome", "example.com", 443, false, simCtx)
        assertEquals(FlowVerdict.BLOCK, res3.verdict)
    }

    @Test
    fun `whitelist and blacklist domain matching respects wildcards and scopes`() {
        val evaluator = RuleEvaluator("com.aistudio.netwall.jstarx")
        evaluator.updateSnapshot(
            settings = FirewallSettings(globalDomainMode = DomainFilterMode.WHITELIST_ONLY),
            appRules = listOf(
                AppRuleEntity(
                    packageName = "org.mozilla.firefox",
                    defaultAction = AppRuleAction.DOMAIN_FILTER,
                    domainFilterMode = DomainFilterMode.WHITELIST_ONLY
                )
            ),
            domainRules = listOf(
                DomainRuleEntity(
                    id = 1,
                    pattern = "*.gov.il",
                    listType = DomainListType.WHITELIST,
                    scope = ConditionScope.ALWAYS
                ),
                DomainRuleEntity(
                    id = 2,
                    pattern = "blocked.gov.il",
                    listType = DomainListType.BLACKLIST,
                    scope = ConditionScope.WIFI_ONLY
                )
            )
        )

        val wifi = NetworkContext(transport = NetworkTransport.WIFI, provider = FilterProvider.STANDARD, isConnected = true)
        val sim = NetworkContext(transport = NetworkTransport.CELLULAR, provider = FilterProvider.STANDARD, isConnected = true)

        assertEquals(FlowVerdict.ALLOW, evaluator.evaluate("org.mozilla.firefox", "my.gov.il", 443, false, wifi).verdict)
        assertEquals(FlowVerdict.BLOCK, evaluator.evaluate("org.mozilla.firefox", "random.com", 443, false, wifi).verdict)
        // Blacklist scoped to WIFI_ONLY blocks on Wi-Fi, allows on SIM
        assertEquals(FlowVerdict.BLOCK, evaluator.evaluate("org.mozilla.firefox", "blocked.gov.il", 443, false, wifi).verdict)
        assertEquals(FlowVerdict.ALLOW, evaluator.evaluate("org.mozilla.firefox", "blocked.gov.il", 443, false, sim).verdict)
    }

    @Test
    fun `packet parser roundtrips IPv4 TCP packet and parses DNS query`() {
        val srcIp = InetAddress.getByName("10.1.10.1").address
        val dstIp = InetAddress.getByName("1.1.1.1").address
        val rawTcp = PacketParser.buildTcpPacket(
            ipVersion = 4,
            srcIp = srcIp,
            dstIp = dstIp,
            srcPort = 54321,
            dstPort = 443,
            seq = 1000L,
            ack = 2000L,
            flags = PacketParser.TCP_SYN or PacketParser.TCP_ACK,
            mssOption = 1440
        )
        val parsed = PacketParser.parse(rawTcp, rawTcp.size)
        assertNotNull(parsed)
        assertEquals(4, parsed!!.ipVersion)
        assertEquals(PacketParser.PROTO_TCP, parsed.protocol)
        assertEquals(54321, parsed.srcPort)
        assertEquals(443, parsed.dstPort)
        assertEquals(1000L, parsed.tcpSeq)
        assertEquals(2000L, parsed.tcpAck)

        // Minimal DNS query for "api.netfree.link"
        val dnsPayload = byteArrayOf(
            0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            3, 'a'.code.toByte(), 'p'.code.toByte(), 'i'.code.toByte(),
            7, 'n'.code.toByte(), 'e'.code.toByte(), 't'.code.toByte(), 'f'.code.toByte(), 'r'.code.toByte(), 'e'.code.toByte(), 'e'.code.toByte(),
            4, 'l'.code.toByte(), 'i'.code.toByte(), 'n'.code.toByte(), 'k'.code.toByte(),
            0,
            0x00, 0x01, 0x00, 0x01
        )
        val domain = PacketParser.extractDnsQueryDomain(dnsPayload, 0, dnsPayload.size)
        assertEquals("api.netfree.link", domain)

        val refused = PacketParser.buildDnsRefusedPayload(dnsPayload, 0, dnsPayload.size, rcode = 5)
        assertNotNull(refused)
        assertEquals(0x85, refused!![3].toInt() and 0x8F)
    }

    @Test
    fun `packet parser extracts HTTP Host header`() {
        val httpBytes = "GET /index.html HTTP/1.1\r\nHost: www.etrog.net.il:80\r\nUser-Agent: Test\r\n\r\n".toByteArray()
        val host = PacketParser.extractHttpHost(httpBytes, 0, httpBytes.size)
        assertEquals("www.etrog.net.il", host)
    }

    @Test
    fun `system apps use defaultSystemAppAction independently of regular apps and support per-app overrides`() {
        val evaluator = RuleEvaluator("com.aistudio.netwall.jstarx")
        evaluator.updateSnapshot(
            settings = FirewallSettings(
                defaultNewAppAction = AppRuleAction.ALLOW,
                defaultSystemAppAction = AppRuleAction.BLOCK
            ),
            appRules = listOf(
                AppRuleEntity(
                    packageName = "com.android.providers.downloads",
                    defaultAction = AppRuleAction.ALLOW
                )
            ),
            domainRules = emptyList(),
            systemPackages = setOf("com.android.providers.downloads", "com.android.vending", "uid:1000")
        )

        val wifi = NetworkContext(transport = NetworkTransport.WIFI, provider = FilterProvider.STANDARD, isConnected = true)
        // Regular app without rule -> ALLOW
        assertEquals(FlowVerdict.ALLOW, evaluator.evaluate("org.telegram.messenger", "t.me", 443, false, wifi).verdict)
        // System app without rule -> defaultSystemAppAction (BLOCK)
        assertEquals(FlowVerdict.BLOCK, evaluator.evaluate("com.android.vending", "play.googleapis.com", 443, false, wifi).verdict)
        // Special system UID without rule -> defaultSystemAppAction (BLOCK)
        assertEquals(FlowVerdict.BLOCK, evaluator.evaluate("uid:1000", "connectivitycheck.gstatic.com", 443, false, wifi).verdict)
        // System app with explicit ALLOW override -> ALLOW
        assertEquals(FlowVerdict.ALLOW, evaluator.evaluate("com.android.providers.downloads", "dl.example.com", 443, false, wifi).verdict)
    }

    @Test
    fun `per-app domain blacklists are isolated so app Z blocks Y and app S blocks H`() {
        val evaluator = RuleEvaluator("com.aistudio.netwall.jstarx")
        evaluator.updateSnapshot(
            settings = FirewallSettings(
                defaultNewAppAction = AppRuleAction.ALLOW,
                globalDomainMode = DomainFilterMode.WHITELIST_ONLY
            ),
            appRules = listOf(
                AppRuleEntity(
                    packageName = "com.example.appz",
                    defaultAction = AppRuleAction.DOMAIN_FILTER,
                    domainFilterMode = DomainFilterMode.BLACKLIST_ONLY
                ),
                AppRuleEntity(
                    packageName = "com.example.apps",
                    defaultAction = AppRuleAction.DOMAIN_FILTER,
                    domainFilterMode = DomainFilterMode.BLACKLIST_ONLY
                )
            ),
            domainRules = listOf(
                DomainRuleEntity(
                    id = 10,
                    pattern = "y.example.com",
                    listType = DomainListType.BLACKLIST,
                    scope = ConditionScope.ALWAYS,
                    packageName = "com.example.appz"
                ),
                DomainRuleEntity(
                    id = 11,
                    pattern = "h.example.com",
                    listType = DomainListType.BLACKLIST,
                    scope = ConditionScope.ALWAYS,
                    packageName = "com.example.apps"
                )
            )
        )

        val wifi = NetworkContext(transport = NetworkTransport.WIFI, provider = FilterProvider.STANDARD, isConnected = true)
        // App Z blocks Y, allows H
        assertEquals(FlowVerdict.BLOCK, evaluator.evaluate("com.example.appz", "y.example.com", 443, false, wifi).verdict)
        assertEquals(FlowVerdict.ALLOW, evaluator.evaluate("com.example.appz", "h.example.com", 443, false, wifi).verdict)
        // App S blocks H, allows Y
        assertEquals(FlowVerdict.BLOCK, evaluator.evaluate("com.example.apps", "h.example.com", 443, false, wifi).verdict)
        assertEquals(FlowVerdict.ALLOW, evaluator.evaluate("com.example.apps", "y.example.com", 443, false, wifi).verdict)
    }

    @Test
    fun `default firewall settings block regular apps, system apps, and unlisted domains`() {
        val evaluator = RuleEvaluator("com.aistudio.netwall.jstarx")
        evaluator.updateSnapshot(
            settings = FirewallSettings(),
            appRules = emptyList(),
            domainRules = emptyList(),
            systemPackages = setOf("com.android.vending", "uid:1000")
        )

        val wifi = NetworkContext(transport = NetworkTransport.WIFI, provider = FilterProvider.STANDARD, isConnected = true)
        assertEquals(FlowVerdict.BLOCK, evaluator.evaluate("org.telegram.messenger", "t.me", 443, false, wifi).verdict)
        assertEquals(FlowVerdict.BLOCK, evaluator.evaluate("com.android.vending", "play.googleapis.com", 443, false, wifi).verdict)
        assertEquals(FlowVerdict.BLOCK, evaluator.evaluate("uid:1000", "connectivitycheck.gstatic.com", 443, false, wifi).verdict)
    }

    @Test
    fun `each domain rule enforces its own flexible or exact match mode independently`() {
        val evaluator = RuleEvaluator("com.aistudio.netwall.jstarx")
        val appRules = listOf(
            AppRuleEntity(
                packageName = "com.example.browser",
                defaultAction = AppRuleAction.DOMAIN_FILTER,
                domainFilterMode = DomainFilterMode.BLACKLIST_ONLY
            )
        )
        val domainRules = listOf(
            DomainRuleEntity(
                id = 50,
                pattern = "h.s",
                listType = DomainListType.BLACKLIST,
                scope = ConditionScope.ALWAYS,
                matchMode = DomainMatchMode.FLEXIBLE
            ),
            DomainRuleEntity(
                id = 51,
                pattern = "exact.s",
                listType = DomainListType.BLACKLIST,
                scope = ConditionScope.ALWAYS,
                matchMode = DomainMatchMode.EXACT
            )
        )
        val wifi = NetworkContext(transport = NetworkTransport.WIFI, provider = FilterProvider.STANDARD, isConnected = true)

        evaluator.updateSnapshot(
            settings = FirewallSettings(),
            appRules = appRules,
            domainRules = domainRules
        )

        // Flexible rule: blocking h.s also blocks a.h.s
        assertEquals(FlowVerdict.BLOCK, evaluator.evaluate("com.example.browser", "h.s", 443, false, wifi).verdict)
        assertEquals(FlowVerdict.BLOCK, evaluator.evaluate("com.example.browser", "a.h.s", 443, false, wifi).verdict)

        // Exact rule in the same snapshot: blocking exact.s blocks exact.s ONLY, allowing sub.exact.s
        assertEquals(FlowVerdict.BLOCK, evaluator.evaluate("com.example.browser", "exact.s", 443, false, wifi).verdict)
        assertEquals(FlowVerdict.ALLOW, evaluator.evaluate("com.example.browser", "sub.exact.s", 443, false, wifi).verdict)
    }

    @Test
    fun `selective HTTPS path inspection triggers only on domains with path rules in blacklist mode`() {
        val evaluator = RuleEvaluator("com.aistudio.netwall.jstarx")
        val appRules = listOf(
            AppRuleEntity(
                packageName = "com.example.browser",
                defaultAction = AppRuleAction.DOMAIN_FILTER,
                domainFilterMode = DomainFilterMode.BLACKLIST_ONLY
            )
        )
        val domainRules = listOf(
            DomainRuleEntity(
                id = 60,
                pattern = "s.h",
                pathPattern = "/gg/rr",
                includeSubpaths = true,
                listType = DomainListType.BLACKLIST,
                scope = ConditionScope.ALWAYS,
                matchMode = DomainMatchMode.EXACT
            ),
            DomainRuleEntity(
                id = 61,
                pattern = "strict.h",
                pathPattern = "/exact/only",
                includeSubpaths = false,
                listType = DomainListType.BLACKLIST,
                scope = ConditionScope.ALWAYS,
                matchMode = DomainMatchMode.EXACT
            )
        )
        val wifi = NetworkContext(transport = NetworkTransport.WIFI, provider = FilterProvider.STANDARD, isConnected = true)
        evaluator.updateSnapshot(FirewallSettings(), appRules, domainRules)

        // Unrelated host NEVER triggers HTTPS inspection — allowed directly at SNI stage
        assertEquals(FlowVerdict.ALLOW, evaluator.evaluate("com.example.browser", "other.com", 443, false, wifi).verdict)

        // DNS query (port 53, path=null) for s.h must resolve cleanly so app can reach HTTPS stage
        assertEquals(FlowVerdict.ALLOW, evaluator.evaluate("com.example.browser", "s.h", 53, false, wifi).verdict)

        // Port 443 SNI for s.h (path=null) triggers selective HTTPS inspection
        assertEquals(FlowVerdict.INSPECT_HTTPS_PATH, evaluator.evaluate("com.example.browser", "s.h", 443, false, wifi).verdict)

        // Once decrypted path is known on s.h (includeSubpaths = true):
        assertEquals(FlowVerdict.BLOCK, evaluator.evaluate("com.example.browser", "s.h", 443, false, wifi, path = "/GG/RR").verdict)
        assertEquals(FlowVerdict.BLOCK, evaluator.evaluate("com.example.browser", "s.h", 443, false, wifi, path = "/gg/rr/child/item?x=1").verdict)
        // Segment boundary: /gg/rr2 must NOT match /gg/rr
        assertEquals(FlowVerdict.ALLOW, evaluator.evaluate("com.example.browser", "s.h", 443, false, wifi, path = "/gg/rr2").verdict)
        assertEquals(FlowVerdict.ALLOW, evaluator.evaluate("com.example.browser", "s.h", 443, false, wifi, path = "/home").verdict)

        // Strict exact path rule (includeSubpaths = false) on strict.h:
        assertEquals(FlowVerdict.INSPECT_HTTPS_PATH, evaluator.evaluate("com.example.browser", "strict.h", 443, false, wifi).verdict)
        assertEquals(FlowVerdict.BLOCK, evaluator.evaluate("com.example.browser", "strict.h", 443, false, wifi, path = "/exact/only/").verdict)
        assertEquals(FlowVerdict.ALLOW, evaluator.evaluate("com.example.browser", "strict.h", 443, false, wifi, path = "/exact/only/under").verdict)
    }

    @Test
    fun `whitelist mode with URL path rule selectively inspects matching host and enforces subpaths`() {
        val evaluator = RuleEvaluator("com.aistudio.netwall.jstarx")
        val appRules = listOf(
            AppRuleEntity(
                packageName = "com.example.browser",
                defaultAction = AppRuleAction.DOMAIN_FILTER,
                domainFilterMode = DomainFilterMode.WHITELIST_ONLY
            )
        )
        val domainRules = listOf(
            DomainRuleEntity(
                id = 70,
                pattern = "s.h",
                pathPattern = "/gg/rr",
                includeSubpaths = false,
                listType = DomainListType.WHITELIST,
                scope = ConditionScope.ALWAYS,
                matchMode = DomainMatchMode.EXACT
            ),
            DomainRuleEntity(
                id = 71,
                pattern = "safe.org",
                pathPattern = null,
                listType = DomainListType.WHITELIST,
                scope = ConditionScope.ALWAYS,
                matchMode = DomainMatchMode.FLEXIBLE
            )
        )
        val wifi = NetworkContext(transport = NetworkTransport.WIFI, provider = FilterProvider.STANDARD, isConnected = true)
        evaluator.updateSnapshot(FirewallSettings(), appRules, domainRules)

        // Host-only whitelist skips decryption completely
        assertEquals(FlowVerdict.ALLOW, evaluator.evaluate("com.example.browser", "safe.org", 443, false, wifi).verdict)
        // Unlisted host blocks at SNI without decryption
        assertEquals(FlowVerdict.BLOCK, evaluator.evaluate("com.example.browser", "evil.com", 443, false, wifi).verdict)

        // Path-whitelisted host triggers selective inspection at SNI on 443
        assertEquals(FlowVerdict.INSPECT_HTTPS_PATH, evaluator.evaluate("com.example.browser", "s.h", 443, false, wifi).verdict)
        assertEquals(FlowVerdict.ALLOW, evaluator.evaluate("com.example.browser", "s.h", 443, false, wifi, path = "/GG/RR").verdict)
        assertEquals(FlowVerdict.BLOCK, evaluator.evaluate("com.example.browser", "s.h", 443, false, wifi, path = "/GG/RR/sub").verdict)
        assertEquals(FlowVerdict.BLOCK, evaluator.evaluate("com.example.browser", "s.h", 443, false, wifi, path = "/other").verdict)
    }

    @Test
    fun `packet parser extracts HTTP Host and request path`() {
        val httpBytes = "GET /GG/RR/page?id=5 HTTP/1.1\r\nHost: S.H:80\r\nConnection: keep-alive\r\n\r\n".toByteArray()
        val parsed = PacketParser.extractHttpHostAndPath(httpBytes, 0, httpBytes.size)
        assertEquals("s.h" to "/GG/RR/page?id=5", parsed)
    }
}
