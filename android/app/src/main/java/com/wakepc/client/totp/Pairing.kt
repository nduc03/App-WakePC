package com.wakepc.client.totp

import java.net.URI
import java.net.URLDecoder
import java.nio.charset.StandardCharsets

/** Decoded `wakepc://pair?...` string (QR or manual entry). */
class PairingInfo(
    val kid: String,
    val secret: ByteArray,
    val params: TotpParams,
    val name: String,
    val baseUrl: String?,
)

object Pairing {
    const val VERSION = "1"

    /** @throws IllegalArgumentException with a user-facing message. */
    fun parse(text: String): PairingInfo {
        val trimmed = text.trim()
        require(trimmed.isNotEmpty()) { "Chuỗi token đang trống" }
        val uri = try {
            URI(trimmed)
        } catch (e: Exception) {
            throw IllegalArgumentException("Chuỗi token không hợp lệ")
        }
        require(uri.scheme.equals("wakepc", true) && uri.host.equals("pair", true)) {
            "Không phải mã WakePC (phải bắt đầu bằng wakepc://pair)"
        }
        val q = parseQuery(uri.rawQuery ?: "")
        require(q["v"] == VERSION) { "Phiên bản token \"${q["v"]}\" không hỗ trợ — cập nhật app" }
        val kid = q["kid"].orEmpty()
        require(kid.isNotEmpty()) { "Thiếu kid" }
        val params = TotpParams(
            alg = q["alg"].orEmpty().uppercase(),
            len = q["len"]?.toIntOrNull() ?: throw IllegalArgumentException("len không hợp lệ"),
            period = q["period"]?.toIntOrNull() ?: throw IllegalArgumentException("period không hợp lệ"),
            enc = q["enc"].orEmpty().uppercase(),
        )
        params.validate()
        val secret = Base32.decode(q["secret"].orEmpty())
        require(secret.size >= 10) { "Secret quá ngắn" }
        return PairingInfo(
            kid = kid,
            secret = secret,
            params = params,
            name = q["name"].orEmpty().ifBlank { "PC" },
            baseUrl = q["url"]?.takeIf { it.isNotBlank() },
        )
    }

    private fun parseQuery(raw: String): Map<String, String> =
        raw.split('&').filter { it.isNotEmpty() }.associate { part ->
            val i = part.indexOf('=')
            val k = if (i < 0) part else part.substring(0, i)
            val v = if (i < 0) "" else part.substring(i + 1)
            URLDecoder.decode(k, StandardCharsets.UTF_8) to URLDecoder.decode(v, StandardCharsets.UTF_8)
        }
}

/** RFC 4648 base32 decoder (no padding required, case-insensitive). */
object Base32 {
    private const val ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"

    fun decode(input: String): ByteArray {
        val s = input.uppercase().filterNot { it == '=' || it == ' ' || it == '-' }
        val out = java.io.ByteArrayOutputStream(s.length * 5 / 8)
        var buffer = 0
        var bits = 0
        for (c in s) {
            val v = ALPHABET.indexOf(c)
            require(v >= 0) { "Secret base32 chứa ký tự không hợp lệ '$c'" }
            buffer = (buffer shl 5) or v
            bits += 5
            if (bits >= 8) {
                out.write((buffer shr (bits - 8)) and 0xff)
                bits -= 8
            }
        }
        return out.toByteArray()
    }
}
