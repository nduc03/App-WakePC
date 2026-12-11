package com.wakepc.client.totp

import java.math.BigInteger
import java.nio.ByteBuffer

/**
 * "WPC-TOTP v1" — must stay byte-for-byte identical to server/internal/totp.
 * See docs/PROTOCOL.md §2.
 */
data class TotpParams(
    val alg: String,    // SHA1 | SHA256 | SHA512
    val len: Int,
    val period: Int,    // seconds
    val enc: String,    // C32 | DEC | RFC
) {
    /** JCA / Android Keystore algorithm name for the HMAC key. */
    val macAlgorithm: String
        get() = when (alg) {
            "SHA1" -> "HmacSHA1"
            "SHA512" -> "HmacSHA512"
            else -> "HmacSHA256"
        }

    fun validate() {
        require(alg in setOf("SHA1", "SHA256", "SHA512")) { "Thuật toán $alg không hỗ trợ" }
        require(period in 15..120) { "Chu kỳ $period ngoài khoảng 15..120" }
        when (enc) {
            "RFC" -> require(len in 6..8) { "Độ dài $len ngoài khoảng 6..8 cho RFC" }
            "C32", "DEC" -> require(len in 6..24) { "Độ dài $len ngoài khoảng 6..24" }
            else -> throw IllegalArgumentException("Bảng mã $enc không hỗ trợ")
        }
    }

    fun describe(): String = "$alg · $len ký tự · $enc · ${period}s"
}

object Totp {
    const val ALPHABET_C32 = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"
    const val ALPHABET_DEC = "0123456789"

    fun step(epochMillis: Long, period: Int): Long = Math.floorDiv(Math.floorDiv(epochMillis, 1000L), period.toLong())

    fun message(step: Long): ByteArray = ByteBuffer.allocate(8).putLong(step).array()

    /** Turns the raw HMAC output into the code string. */
    fun encode(mac: ByteArray, p: TotpParams): String {
        if (p.enc == "RFC") {
            val off = mac[mac.size - 1].toInt() and 0x0f
            val bin = ((mac[off].toInt() and 0x7f) shl 24) or
                ((mac[off + 1].toInt() and 0xff) shl 16) or
                ((mac[off + 2].toInt() and 0xff) shl 8) or
                (mac[off + 3].toInt() and 0xff)
            var mod = 1
            repeat(p.len) { mod *= 10 }
            return (bin % mod).toString().padStart(p.len, '0')
        }
        val alphabet = if (p.enc == "DEC") ALPHABET_DEC else ALPHABET_C32
        var n = BigInteger(1, mac)
        val base = BigInteger.valueOf(alphabet.length.toLong())
        val out = StringBuilder(p.len)
        repeat(p.len) {
            val qr = n.divideAndRemainder(base)
            n = qr[0]
            out.append(alphabet[qr[1].toInt()])
        }
        return out.toString()
    }
}
