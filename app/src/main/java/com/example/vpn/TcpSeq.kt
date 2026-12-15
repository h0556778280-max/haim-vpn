package com.example.vpn

/** 32-bit modular TCP sequence-number arithmetic (all values are kept in 0..0xFFFFFFFF as Long). */
internal object TcpSeq {
    const val MASK = 0xFFFFFFFFL

    fun add(seq: Long, delta: Long): Long = (seq + delta) and MASK

    /** Forward distance from [from] to [to] modulo 2^32. */
    fun distance(from: Long, to: Long): Long = (to - from) and MASK

    /** True if [seq] is strictly after [reference] within half the sequence space. */
    fun isAfter(seq: Long, reference: Long): Boolean = distance(reference, seq) in 1L..0x7FFFFFFFL
}
