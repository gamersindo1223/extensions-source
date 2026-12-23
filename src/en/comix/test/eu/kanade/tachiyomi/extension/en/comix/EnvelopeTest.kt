package eu.kanade.tachiyomi.extension.en.comix

import java.io.ByteArrayOutputStream
import java.util.zip.Deflater
import java.util.zip.DeflaterOutputStream
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Test

/**
 * Round-trips the `X-Enc: 3` format through [ComixEnvelope].
 *
 * A wrong offset, key or inflate mode all produce the same symptom on device
 * ("envelope failed to decode"), so the encoder side is written here independently and
 * the decoder must recover the JSON exactly.
 */
class EnvelopeTest {

    private val key = ByteArray(1024) { i -> (i * 31 + 7).toByte() }

    private fun envelope(offset: Int, payload: String, k: ByteArray = key): ByteArray {
        val raw = payload.toByteArray()
        val out = ByteArrayOutputStream()
        val deflater = Deflater(Deflater.DEFAULT_COMPRESSION, true) // raw deflate, no zlib header
        DeflaterOutputStream(out, deflater).use { it.write(raw) }
        val deflated = out.toByteArray()
        val body = ByteArrayOutputStream()
        body.write((offset shr 8) and 0xff)
        body.write(offset and 0xff)
        for (i in deflated.indices) {
            body.write(deflated[i].toInt() xor (k[(offset + i) % k.size].toInt() and 0xff))
        }
        return body.toByteArray()
    }

    @Test
    fun `round trip at offset zero`() {
        val body = envelope(0, """{"hello":"world"}""")
        val decoded = ComixEnvelope.decodeWith(body, key)
        assertNotNull(decoded)
        assertEquals("""{"hello":"world"}""", decoded!!.json)
    }

    @Test
    fun `round trip at a non-zero offset`() {
        val body = envelope(700, """{"items":[1,2,3]}""")
        val decoded = ComixEnvelope.decodeWith(body, key)
        assertNotNull(decoded)
        assertEquals("""{"items":[1,2,3]}""", decoded!!.json)
    }

    @Test
    fun `offset wraps around the keystream cycle`() {
        val body = envelope(1000, """{"a":"${"x".repeat(200)}"}""")
        val decoded = ComixEnvelope.decodeWith(body, key)
        assertNotNull(decoded)
        assertEquals(200, decoded!!.json.length - 8)
    }

    @Test
    fun `result wrapper is unwrapped`() {
        val body = envelope(0, """{"status":"ok","result":{"items":[]}}""")
        val decoded = ComixEnvelope.decodeWith(body, key)
        assertNotNull(decoded)
        assertEquals("""{"items":[]}""", decoded!!.json)
    }

    @Test
    fun `wrong key returns null instead of garbage`() {
        val body = envelope(0, """{"hello":"world"}""")
        val otherKey = ByteArray(1024) { (it + 1).toByte() }
        assertNull(ComixEnvelope.decodeWith(body, otherKey))
    }

    @Test
    fun `truncated body returns null`() {
        val body = envelope(0, """{"hello":"world"}""")
        assertNull(ComixEnvelope.decodeWith(body.copyOfRange(0, 3), key))
    }

    @Test
    fun `non-json inflated payload is rejected`() {
        val body = envelope(0, "not json at all")
        assertNull(ComixEnvelope.decodeWith(body, key))
    }

    @Test
    fun `looksEncrypted follows the header and the first byte`() {
        assertEquals(true, ComixEnvelope.looksEncrypted("3", byteArrayOf(1, 2, 3)))
        assertEquals(true, ComixEnvelope.looksEncrypted(null, byteArrayOf(1, 2, 3)))
        // A plain JSON body must be passed through untouched.
        assertEquals(false, ComixEnvelope.looksEncrypted(null, """{"a":1}""".toByteArray()))
    }
}
