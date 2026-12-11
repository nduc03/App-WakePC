package com.wakepc.client.totp

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Test
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec

/** Same vectors as server/internal/totp/totp_test.go and docs/PROTOCOL.md. */
class TotpTest {
    private fun code(secret: ByteArray, p: TotpParams, step: Long): String {
        val mac = Mac.getInstance(p.macAlgorithm).apply { init(SecretKeySpec(secret, p.macAlgorithm)) }
        return Totp.encode(mac.doFinal(Totp.message(step)), p)
    }

    @Test
    fun crossVectorsMatchServer() {
        val s32 = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZA"
        val s20 = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
        assertEquals("W916A5V4BW", code(Base32.decode(s32), TotpParams("SHA256", 10, 30, "C32"), 1))
        assertEquals("9TCEFCCN6B", code(Base32.decode(s32), TotpParams("SHA256", 10, 30, "C32"), 58823529))
        assertEquals("55277073", code(Base32.decode(s20), TotpParams("SHA1", 8, 30, "DEC"), 58823529))
        assertEquals("7D0EVASQWAV9ZRZE", code(Base32.decode(s32), TotpParams("SHA512", 16, 60, "C32"), 29411764))
    }

    @Test
    fun rfc6238AppendixB() {
        val sha1 = "12345678901234567890".toByteArray()
        val sha256 = "12345678901234567890123456789012".toByteArray()
        val p1 = TotpParams("SHA1", 8, 30, "RFC")
        val p256 = TotpParams("SHA256", 8, 30, "RFC")
        assertEquals("94287082", code(sha1, p1, Totp.step(59_000, 30)))
        assertEquals("07081804", code(sha1, p1, Totp.step(1_111_111_109_000, 30)))
        assertEquals("46119246", code(sha256, p256, Totp.step(59_000, 30)))
        assertEquals("90698825", code(sha256, p256, Totp.step(2_000_000_000_000, 30)))
    }

    @Test
    fun parsesPairingUri() {
        val info = Pairing.parse(
            " wakepc://pair?v=1&kid=K7F3Q2MA&alg=SHA256&len=10&period=30&enc=C32" +
                "&secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZA" +
                "&name=Ducpn%20PC%20%26%20co&url=https%3A%2F%2Fwake.example.com%2Fsub%3Fx%3D1 "
        )
        assertEquals("K7F3Q2MA", info.kid)
        assertEquals(TotpParams("SHA256", 10, 30, "C32"), info.params)
        assertEquals("Ducpn PC & co", info.name)
        assertEquals("https://wake.example.com/sub?x=1", info.baseUrl)
        assertEquals(32, info.secret.size)

        val noUrl = Pairing.parse("wakepc://pair?v=1&kid=A&alg=SHA1&len=8&period=30&enc=RFC&secret=GEZDGNBVGY3TQOJQ")
        assertNull(noUrl.baseUrl)
    }

    @Test
    fun rejectsBadPairing() {
        listOf(
            "otpauth://totp/x?secret=ABC",
            "wakepc://pair?v=2&kid=A&alg=SHA256&len=10&period=30&enc=C32&secret=GEZDGNBVGY3TQOJQ",
            "wakepc://pair?v=1&alg=SHA256&len=10&period=30&enc=C32&secret=GEZDGNBVGY3TQOJQ",
            "wakepc://pair?v=1&kid=A&alg=MD5&len=10&period=30&enc=C32&secret=GEZDGNBVGY3TQOJQ",
            "wakepc://pair?v=1&kid=A&alg=SHA256&len=10&period=30&enc=C32&secret=1111",
            "",
        ).forEach { s -> assertThrows(s, IllegalArgumentException::class.java) { Pairing.parse(s) } }
    }
}
