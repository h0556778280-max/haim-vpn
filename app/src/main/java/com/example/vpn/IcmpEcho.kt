package com.example.vpn

/** Pure helpers for the ping relay: building the messages exchanged with the TUN and the ping socket. */
internal object IcmpEcho {

    /** The ICMP echo request message to send on the ping socket: same sequence number and data, checksum left to the kernel. */
    fun requestMessage(request: PacketParser.ParsedPacket, raw: ByteArray): ByteArray =
        raw.copyOfRange(request.payloadOffset, request.payloadOffset + request.payloadLength).also {
            it[2] = 0
            it[3] = 0
        }

    /**
     * The IP packet that answers [request] towards the app. The kernel's ping socket uses its own identifier, so
     * the original identifier and sequence number are restored: the app matches the reply by those.
     * [reply] is the ICMP message received from the network ([replyLength] bytes), or null if it is unusable.
     */
    fun replyPacket(
        request: PacketParser.ParsedPacket,
        raw: ByteArray,
        reply: ByteArray,
        replyLength: Int
    ): ByteArray? {
        val isV4 = request.ipVersion == 4
        if (replyLength < PacketParser.ICMP_ECHO_HEADER_LEN) return null
        val expectedType = if (isV4) PacketParser.ICMP4_ECHO_REPLY else PacketParser.ICMP6_ECHO_REPLY
        if ((reply[0].toInt() and 0xFF) != expectedType) return null

        val message = reply.copyOf(replyLength)
        message[1] = 0
        // identifier and sequence number come from the app's own request
        message[4] = raw[request.payloadOffset + 4]
        message[5] = raw[request.payloadOffset + 5]
        message[6] = raw[request.payloadOffset + 6]
        message[7] = raw[request.payloadOffset + 7]
        message[2] = 0
        message[3] = 0
        return PacketBuilder.buildIcmpPacket(request.ipVersion, request.dstIp, request.srcIp, message)
    }
}
