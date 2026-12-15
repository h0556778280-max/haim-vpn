package com.example.vpn

/**
 * Reassembles fragmented IPv4 datagrams so that the transport header (ports) is visible to the firewall.
 *
 * Deliberately conservative: bounded memory (a few datagrams of at most 64KB), a short timeout, and any
 * overlapping fragments discard the whole datagram (the classic evasion trick). Not thread safe; it is used
 * from the single TUN reader thread only.
 */
internal class Ipv4Reassembler(
    private val clock: () -> Long = System::currentTimeMillis,
    private val timeoutMs: Long = 5_000L,
    private val maxDatagrams: Int = 32
) {
    private data class Key(val src: Int, val dst: Int, val id: Int, val protocol: Int)

    private class Datagram(val createdAt: Long) {
        var header: ByteArray? = null
        val payload = ByteArray(MAX_PAYLOAD)
        /** Received byte ranges [start, end), kept sorted and non-overlapping. */
        val ranges = ArrayList<IntArray>()
        var totalPayload = -1
    }

    private val pending = LinkedHashMap<Key, Datagram>()

    /** The complete packet once the last missing fragment arrives, otherwise null (kept or dropped). */
    fun offer(data: ByteArray, length: Int): ByteArray? {
        if (length < 20) return null
        val ihl = (data[0].toInt() and 0x0F) * 4
        val end = minOf(length, ByteOps.readU16(data, 2))
        if (ihl < 20 || end <= ihl) return null
        val fragmentField = ByteOps.readU16(data, 6)
        val moreFragments = (fragmentField and 0x2000) != 0
        val offset = (fragmentField and 0x1FFF) * 8
        val payloadLength = end - ihl
        if (moreFragments && payloadLength % 8 != 0) return null
        if (offset + payloadLength > MAX_PAYLOAD) return null

        val now = clock()
        expire(now)
        val key = Key(
            src = ByteOps.readU32(data, 12).toInt(),
            dst = ByteOps.readU32(data, 16).toInt(),
            id = ByteOps.readU16(data, 4),
            protocol = data[9].toInt() and 0xFF
        )
        val datagram = pending.getOrPut(key) {
            if (pending.size >= maxDatagrams) pending.remove(pending.keys.first())
            Datagram(now)
        }

        val start = offset
        val stop = offset + payloadLength
        if (datagram.ranges.any { start < it[1] && it[0] < stop }) {
            pending.remove(key)
            return null
        }
        System.arraycopy(data, ihl, datagram.payload, start, payloadLength)
        datagram.ranges.add(intArrayOf(start, stop))
        datagram.ranges.sortBy { it[0] }
        if (offset == 0) datagram.header = data.copyOf(ihl)
        if (!moreFragments) datagram.totalPayload = stop

        val header = datagram.header ?: return null
        if (!isComplete(datagram)) return null
        pending.remove(key)

        val out = ByteArray(header.size + datagram.totalPayload)
        System.arraycopy(header, 0, out, 0, header.size)
        System.arraycopy(datagram.payload, 0, out, header.size, datagram.totalPayload)
        ByteOps.writeU16(out, 2, out.size)
        ByteOps.writeU16(out, 6, 0) // no longer a fragment
        return out
    }

    private fun isComplete(datagram: Datagram): Boolean {
        if (datagram.totalPayload < 0) return false
        var covered = 0
        for (range in datagram.ranges) {
            if (range[0] != covered) return false
            covered = range[1]
        }
        return covered == datagram.totalPayload
    }

    private fun expire(now: Long) {
        val iterator = pending.values.iterator()
        while (iterator.hasNext()) {
            if (now - iterator.next().createdAt > timeoutMs) iterator.remove() else break
        }
    }

    companion object {
        private const val MAX_PAYLOAD = 65_515

        /** True for an IPv4 packet that is one piece of a fragmented datagram. */
        fun isFragment(data: ByteArray, length: Int): Boolean =
            length >= 20 && (data[0].toInt() ushr 4) == 4 && (ByteOps.readU16(data, 6) and 0x3FFF) != 0
    }
}
