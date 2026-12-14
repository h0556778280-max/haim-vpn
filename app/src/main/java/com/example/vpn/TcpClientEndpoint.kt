package com.example.vpn

/**
 * Pure model of the TCP peer we impersonate towards the app on the TUN (no sockets, no Android APIs).
 *
 * It owns the sequence/ack bookkeeping, flow-control numbers and packet construction, so that the
 * error-prone TCP rules live in one place that can be unit tested. The engine only decides *when*
 * things happen (connect finished, upstream data arrived, upstream closed).
 *
 * Naming: "client" = the app on this device, "server" = the remote host we pretend to be.
 */
internal class TcpClientEndpoint(
    private val ipVersion: Int,
    private val clientIp: ByteArray,
    private val clientPort: Int,
    private val serverIp: ByteArray,
    private val serverPort: Int,
    clientIsn: Long,
    serverIsn: Long,
    initialClientWindow: Int,
    /** Window-scale shift from the client's SYN, or [PacketParser.NO_WINDOW_SCALE] if it offered none. */
    clientWindowScale: Int = PacketParser.NO_WINDOW_SCALE
) {
    /** Scaling is used only when both sides offered it (RFC 7323), so we answer in kind exactly when asked. */
    val windowScaleNegotiated: Boolean = clientWindowScale >= 0
    private val clientWindowShift: Int = clientWindowScale.coerceIn(0, 14)

    /** Next sequence number expected from the client (what we ACK). */
    var clientNextSeq: Long = TcpSeq.add(clientIsn, 1)

    /** Next sequence number we will use for data sent to the client. */
    var serverSeq: Long = serverIsn

    /** Highest ACK received from the client for our data. */
    var lastAckedByClient: Long = serverIsn

    /** Last receive window advertised by the client, in bytes (already multiplied by its scale). */
    var clientWindow: Int = initialClientWindow

    /** Client bytes ACKed by us but not yet written upstream; shrinks the window we advertise. */
    var queuedBytes: Int = 0

    /** The client's FIN was received in order. */
    var clientFinReceived: Boolean = false

    /** We advertised a small window and owe the client a window update when space frees up. */
    var windowClosedHint: Boolean = false

    val mss: Int = if (ipVersion == 4) 1440 else 1420

    // ---- Receive side (client -> us) -------------------------------------------------------

    /**
     * Applies the ACK/window of an incoming (non-SYN) segment; [window] is the raw 16-bit header field.
     * Returns true if the ACK pointer advanced.
     */
    fun onClientAck(ack: Long, window: Int): Boolean {
        clientWindow = window shl clientWindowShift
        if (TcpSeq.isAfter(ack, lastAckedByClient)) {
            lastAckedByClient = ack
            return true
        }
        return false
    }

    /** Accepts payload only if it is exactly in order; retransmissions/out-of-order are rejected. */
    fun acceptPayload(seq: Long, length: Int): Boolean {
        if (length <= 0 || seq != clientNextSeq) return false
        clientNextSeq = TcpSeq.add(clientNextSeq, length.toLong())
        queuedBytes += length
        return true
    }

    enum class FinResult { ACCEPTED, DUPLICATE, IGNORED }

    /**
     * Handles a FIN flag. The FIN sits right after the segment's payload, so [payloadLength] must
     * already have been consumed by [acceptPayload] for an in-order FIN to line up.
     */
    fun onClientFin(seq: Long, payloadLength: Int): FinResult {
        val finSeq = TcpSeq.add(seq, payloadLength.toLong())
        if (!clientFinReceived && finSeq == clientNextSeq) {
            clientNextSeq = TcpSeq.add(clientNextSeq, 1)
            clientFinReceived = true
            return FinResult.ACCEPTED
        }
        return if (clientFinReceived) FinResult.DUPLICATE else FinResult.IGNORED
    }

    /** Called when queued upload bytes were written upstream. */
    fun onUpstreamWritten(bytes: Int) {
        queuedBytes = (queuedBytes - bytes).coerceAtLeast(0)
    }

    // ---- Flow control ---------------------------------------------------------------------

    fun advertisedWindow(): Int = (MAX_RECV_WINDOW - queuedBytes).coerceIn(0, MAX_RECV_WINDOW)

    /** Bytes sent to the client that it has not acknowledged yet. */
    fun inFlight(): Long = TcpSeq.distance(lastAckedByClient, serverSeq)

    /** How many more bytes the client's window lets us send right now. */
    fun sendRoom(): Long = clientWindow.toLong() - inFlight()

    fun isClientWindowFull(): Boolean = sendRoom() <= 0L

    /** True once a previously closed window has reopened enough to deserve a window-update ACK. */
    fun needsWindowUpdate(): Boolean = windowClosedHint && advertisedWindow() >= MAX_RECV_WINDOW / 2

    // ---- Packet builders (each advances state where the TCP rules say so) -------------------

    fun synAck(): ByteArray {
        val pkt = build(
            PacketParser.TCP_SYN or PacketParser.TCP_ACK,
            window = MAX_RECV_WINDOW,
            mssOption = mss,
            // Shift 0: our own window stays 16-bit; the option only lets the client scale ITS window.
            windowScaleOption = if (windowScaleNegotiated) 0 else null
        )
        serverSeq = TcpSeq.add(serverSeq, 1)
        lastAckedByClient = serverSeq
        return pkt
    }

    fun ack(): ByteArray {
        val window = advertisedWindow()
        windowClosedHint = window < MAX_RECV_WINDOW / 2
        return build(PacketParser.TCP_ACK, window = window)
    }

    fun fin(): ByteArray {
        val pkt = build(PacketParser.TCP_FIN or PacketParser.TCP_ACK, window = advertisedWindow())
        serverSeq = TcpSeq.add(serverSeq, 1)
        return pkt
    }

    fun rst(): ByteArray = build(PacketParser.TCP_RST or PacketParser.TCP_ACK, window = 0)

    /** Splits [length] payload bytes into MSS-sized data segments and advances [serverSeq] accordingly. */
    fun dataSegments(payload: ByteArray, offset: Int, length: Int): List<ByteArray> {
        val out = ArrayList<ByteArray>((length + mss - 1) / mss)
        var done = 0
        while (done < length) {
            val len = minOf(mss, length - done)
            out.add(
                build(
                    PacketParser.TCP_PSH or PacketParser.TCP_ACK,
                    window = advertisedWindow(),
                    payload = payload,
                    payloadOffset = offset + done,
                    payloadLength = len
                )
            )
            serverSeq = TcpSeq.add(serverSeq, len.toLong())
            done += len
        }
        return out
    }

    private fun build(
        flags: Int,
        window: Int,
        payload: ByteArray? = null,
        payloadOffset: Int = 0,
        payloadLength: Int = 0,
        mssOption: Int? = null,
        windowScaleOption: Int? = null
    ): ByteArray = PacketParser.buildTcpPacket(
        ipVersion = ipVersion,
        srcIp = serverIp,
        dstIp = clientIp,
        srcPort = serverPort,
        dstPort = clientPort,
        seq = serverSeq,
        ack = clientNextSeq,
        flags = flags,
        window = window,
        payload = payload,
        payloadOffset = payloadOffset,
        payloadLength = payloadLength,
        mssOption = mssOption,
        windowScaleOption = windowScaleOption
    )

    companion object {
        // Our own receive window is never scaled (we always advertise shift 0), so 16 bits is the cap.
        const val MAX_RECV_WINDOW = 65535

        /** RFC 793 reset for a segment that belongs to no known flow. */
        fun resetFor(pkt: PacketParser.ParsedPacket): ByteArray {
            val ackNum = if ((pkt.tcpFlags and PacketParser.TCP_SYN) != 0) {
                TcpSeq.add(pkt.tcpSeq, 1)
            } else {
                TcpSeq.add(pkt.tcpSeq, pkt.payloadLength.toLong())
            }
            return PacketParser.buildTcpPacket(
                ipVersion = pkt.ipVersion,
                srcIp = pkt.dstIp,
                dstIp = pkt.srcIp,
                srcPort = pkt.dstPort,
                dstPort = pkt.srcPort,
                seq = if ((pkt.tcpFlags and PacketParser.TCP_ACK) != 0) pkt.tcpAck else 0L,
                ack = ackNum,
                flags = PacketParser.TCP_RST or PacketParser.TCP_ACK
            )
        }
    }
}
