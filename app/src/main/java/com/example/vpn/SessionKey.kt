package com.example.vpn

/** Identifies one client flow on the TUN (5-tuple). Content-based equality, hash cached for hot-path lookups. */
internal class SessionKey(
    val ipVersion: Int,
    val protocol: Int,
    val srcIp: ByteArray,
    val srcPort: Int,
    val dstIp: ByteArray,
    val dstPort: Int
) {
    private val cachedHash: Int = run {
        var h = ipVersion * 31 + protocol
        h = h * 31 + srcIp.contentHashCode()
        h = h * 31 + srcPort
        h = h * 31 + dstIp.contentHashCode()
        h = h * 31 + dstPort
        h
    }

    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other !is SessionKey) return false
        return ipVersion == other.ipVersion &&
            protocol == other.protocol &&
            srcPort == other.srcPort &&
            dstPort == other.dstPort &&
            srcIp.contentEquals(other.srcIp) &&
            dstIp.contentEquals(other.dstIp)
    }

    override fun hashCode(): Int = cachedHash
}
