package com.example.vpn

import com.example.vpn.PacketParser.IPV6_FRAGMENT
import com.example.vpn.PacketParser.IPV6_HEADER_LEN
import com.example.vpn.PacketParser.MAX_IPV6_EXTENSION_HEADERS
import com.example.vpn.PacketParser.ipv6ExtensionLength
import com.example.vpn.PacketParser.isIpv6ExtensionHeader

/**
 * Reassembles fragmented IPv6 datagrams (RFC 8200 section 4.5), so the transport header is visible.
 *
 * Same safety rules as [Ipv4Reassembler]: bounded memory, short timeout, and overlapping fragments discard the
 * whole datagram. Single-threaded (the TUN reader thread).
 */
internal class Ipv6Reassembler(
    private val clock: () -> Long = System::currentTimeMillis,
    private val timeoutMs: Long = 5_000L,
    private val maxDatagrams: Int = 16
) {
    /** Where the fragment header sits and where the "next header" byte that points at it is. */
    private class Location(val fragmentHeader: Int, val pointerField: Int)

    private class Datagram(val createdAt: Long) {
        /** IPv6 header + unfragmentable extension headers, from the first fragment. */
        var unfragmentable: ByteArray? = null
        var pointerField = 6
        var firstNextHeader = 0
        val payload = ByteArray(MAX_FRAGMENTABLE)
        val ranges = ArrayList<IntArray>()
        var total = -1
    }

    private val pending = LinkedHashMap<String, Datagram>()

    /** The complete packet once the last missing fragment arrives, otherwise null (kept or dropped). */
    fun offer(data: ByteArray, length: Int): ByteArray? {
        val location = locate(data, length) ?: return null
        val field = ByteOps.readU16(data, location.fragmentHeader + 2)
        val offset = (field ushr 3) * 8
        val moreFragments = (field and 1) != 0
        val payloadLen = ByteOps.readU16(data, 4) + IPV6_HEADER_LEN
        val end = minOf(length, payloadLen)
        val start = location.fragmentHeader + 8
        val size = end - start
        if (size <= 0 || (moreFragments && size % 8 != 0) || offset + size > MAX_FRAGMENTABLE) return null

        val now = clock()
        expire(now)
        val key = buildString {
            for (i in 8 until 40) append(data[i].toInt() and 0xFF).append(',')
            append(ByteOps.readU32(data, location.fragmentHeader + 4))
        }
        val datagram = pending.getOrPut(key) {
            if (pending.size >= maxDatagrams) pending.remove(pending.keys.first())
            Datagram(now)
        }
        if (datagram.ranges.any { offset < it[1] && it[0] < offset + size }) {
            pending.remove(key)
            return null
        }
        System.arraycopy(data, start, datagram.payload, offset, size)
        datagram.ranges.add(intArrayOf(offset, offset + size))
        datagram.ranges.sortBy { it[0] }
        if (offset == 0) {
            datagram.unfragmentable = data.copyOf(location.fragmentHeader)
            datagram.pointerField = location.pointerField
            datagram.firstNextHeader = data[location.fragmentHeader].toInt() and 0xFF
        }
        if (!moreFragments) datagram.total = offset + size

        val prefix = datagram.unfragmentable ?: return null
        if (!isComplete(datagram)) return null
        pending.remove(key)

        val out = ByteArray(prefix.size + datagram.total)
        System.arraycopy(prefix, 0, out, 0, prefix.size)
        System.arraycopy(datagram.payload, 0, out, prefix.size, datagram.total)
        out[datagram.pointerField] = datagram.firstNextHeader.toByte()
        ByteOps.writeU16(out, 4, out.size - IPV6_HEADER_LEN)
        return out
    }

    private fun isComplete(datagram: Datagram): Boolean {
        if (datagram.total < 0) return false
        var covered = 0
        for (range in datagram.ranges) {
            if (range[0] != covered) return false
            covered = range[1]
        }
        return covered == datagram.total
    }

    private fun expire(now: Long) {
        val iterator = pending.values.iterator()
        while (iterator.hasNext()) {
            if (now - iterator.next().createdAt > timeoutMs) iterator.remove() else break
        }
    }

    companion object {
        private const val MAX_FRAGMENTABLE = 65_535 - 8

        /** Finds the fragment header of a non-atomic fragment, or null for anything else. */
        private fun locate(data: ByteArray, length: Int): Location? {
            if (length < IPV6_HEADER_LEN || (data[0].toInt() ushr 4) != 6) return null
            var nextHeader = data[6].toInt() and 0xFF
            if (!nextHeader.isIpv6ExtensionHeader()) return null
            var offset = IPV6_HEADER_LEN
            var pointer = 6
            var walked = 0
            while (nextHeader.isIpv6ExtensionHeader()) {
                if (++walked > MAX_IPV6_EXTENSION_HEADERS || offset + 8 > length) return null
                if (nextHeader == IPV6_FRAGMENT) {
                    val field = ByteOps.readU16(data, offset + 2)
                    return if ((field and 0xFFF9) != 0) Location(offset, pointer) else null
                }
                val len = ipv6ExtensionLength(nextHeader, data, offset)
                nextHeader = data[offset].toInt() and 0xFF
                pointer = offset
                offset += len
            }
            return null
        }

        /** True for an IPv6 packet that is one real piece of a fragmented datagram. */
        fun isFragment(data: ByteArray, length: Int): Boolean = locate(data, length) != null
    }
}
