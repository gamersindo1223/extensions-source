package eu.kanade.tachiyomi.extension.en.comix

import kotlinx.serialization.json.Json
import kotlinx.serialization.json.jsonObject
import java.io.ByteArrayOutputStream
import java.util.zip.Inflater

/**
 * Decodes the site's `X-Enc: 3` response envelopes.
 *
 * The format is not a standard construction. Reverse-engineered from the live client by
 * capturing matched ciphertext/plaintext pairs out of the page:
 *
 *     body = [offset: 2 bytes big-endian][payload]
 *     payload[i] XOR KEY[(offset + i) mod 1024]  ->  deflate-raw stream
 *     inflate(deflate-raw)                      ->  JSON
 *
 * `KEY` is a fixed 1024-byte repeating XOR key, recovered in full (all 1024 positions,
 * zero conflicts across 11 independent samples) and verified against responses it was
 * never derived from. The offset is what makes each response look different; it is not
 * a nonce in the cryptographic sense — it is a position into one shared keystream.
 *
 * Two consequences worth knowing before changing anything here:
 *
 *  - The key is server-side state. If the site rotates it, every decode starts returning
 *    garbage. `looksInjured` is the cheap tripwire: a valid envelope inflates to JSON, so
 *    anything else means the key is stale rather than the data being bad.
 *  - This is a XOR cipher, so it provides no integrity whatsoever. A truncated body will
 *    inflate to truncated JSON and fail at the parse, not here.
 */
internal object ComixEnvelope {

    /** True when the decrypted bytes inflated to something that parses as JSON. */
    class Result(val json: String, val raw: ByteArray)

    /**
     * Decodes an encrypted body.
     *
     * Returns null when the body is not an envelope of this shape, or when the key no
     * longer applies (the site rotated it). Callers then fall back to whatever else they
     * have rather than surfacing corrupt JSON into the DTO layer.
     */
    fun decode(body: ByteArray): Result? = decodeWith(body, activeKey ?: KEY)

    /** Decodes with an explicit key, without installing it (used to self-check a harvest). */
    fun decodeWith(body: ByteArray, key: ByteArray): Result? {
        if (body.size < 4 || key.size != 1024) return null
        val offset = ((body[0].toInt() and 0xff) shl 8) or (body[1].toInt() and 0xff)
        val payload = body.copyOfRange(2, body.size)

        val plain = ByteArray(payload.size)
        for (i in payload.indices) {
            // The keystream is addressed modulo the cycle length, and the offset advances
            // one position per byte rather than per block — 1024 is not a block size here.
            val k = key[((offset + i) % key.size + key.size) % key.size]
            plain[i] = (payload[i].toInt() xor (k.toInt() and 0xff)).toByte()
        }

        return runCatching {
            // The stream is deflate-raw (no zlib or gzip header), which is why the JDK
            // Inflater needs nowrap = true. Without it every envelope throws on the first
            // byte, which reads as "the key is wrong" when it is not.
            val inflated = inflate(plain) ?: return null
            if (!inflated.trimStart().startsWith("{") && !inflated.trimStart().startsWith("[")) return null
            // Every envelope inflates to the whole body: {status:"ok", result:{…}}. The
            // site's own interceptor unwraps `.result` before its callers see it, and the
            // DTOs expect the unwrapped shape — so do the same. Skipping this made the
            // payload parse "successfully" against the wrong shape and return null, which
            // surfaced as "page list shape not recognised" even though decoding had worked.
            Result(unwrapResult(inflated), plain)
        }.getOrNull()
    }

    /** Returns `result` when the payload is a `{status, result}` wrapper, else the input. */
    private fun unwrapResult(json: String): String = runCatching {
        val obj = Json.parseToJsonElement(json).jsonObject
        val result = obj["result"]
        if (obj["status"] != null && result != null) result.toString() else json
    }.getOrDefault(json)

    /** True when the bytes inflate to plausible JSON; used to spot a rotated key. */
    fun looksValid(body: ByteArray): Boolean = decode(body) != null

    /**
     * Replaces the keystream at runtime.
     *
     * The site rotates this key without notice, and shipping a new APK every time is not a
     * fix — the source recovers the new key in its own WebView (see `recoverKeystream`) and
     * installs it here, remembering it across restarts.
     */
    fun installKey(key: ByteArray): Boolean {
        if (key.size != 1024) return false
        // Copy so a caller's later mutation cannot silently corrupt the active key.
        activeKey = key.copyOf()
        return true
    }

    /** Installs a hex-encoded key. Returns false when it is not exactly 1024 bytes. */
    fun installKeyHex(hex: String): Boolean = runCatching {
        installKey(hexToBytes(hex))
    }.getOrDefault(false)

    /** The first bytes of the key currently in use, for log lines. */
    fun keyHead(): String = head(activeKey ?: KEY)

    private fun head(k: ByteArray): String = k.take(8).joinToString("") { "%02x".format(it) }

    /** A copy of the active key, so a caller can roll back a candidate that fails to verify. */
    fun snapshotKey(): ByteArray? = activeKey?.copyOf()

    fun restoreKey(key: ByteArray?) {
        activeKey = key?.copyOf()
    }

    /**
     * Tries every possible keystream offset for [body].
     *
     * Called only when the header offset fails to inflate: it distinguishes "the key is
     * right but the offset is encoded differently" (a hit at a non-header offset) from "the
     * key itself does not belong to this body" (no hit at all). Only offsets that inflate to
     * JSON count, so a random XOR output cannot produce a false positive.
     */
    fun probeOffsets(body: ByteArray, keyBytes: ByteArray? = null): String {
        if (body.size < 3) return "no body"
        val key = keyBytes ?: activeKey ?: KEY
        val payload = body.copyOfRange(2, body.size)
        val hits = mutableListOf<Int>()
        for (offset in key.indices) {
            val plain = ByteArray(payload.size)
            for (i in payload.indices) {
                plain[i] = (payload[i].toInt() xor (key[(offset + i) % key.size].toInt() and 0xff)).toByte()
            }
            val inflated = inflate(plain) ?: continue
            val text = inflated.trimStart()
            if (text.startsWith("{") || text.startsWith("[")) {
                hits += offset
                if (hits.size >= 4) break
            }
        }
        return if (hits.isEmpty()) {
            "no offset inflates (key=${head(key)})"
        } else {
            "inflates at offsets $hits"
        }
    }

    /**
     * Describes why a decode failed, without revealing payload contents.
     *
     * Called only on the failure path: the API log used to say "the keystream has probably
     * rotated" for every kind of failure, which made a truncated body, an HTML page and a
     * real key rotation indistinguishable in logcat.
     */
    fun diagnose(body: ByteArray): String {
        if (body.size < 4) return "body=${body.size}B too small"
        val key = activeKey ?: KEY
        val offset = ((body[0].toInt() and 0xff) shl 8) or (body[1].toInt() and 0xff)
        val payload = body.copyOfRange(2, body.size)
        val plain = ByteArray(payload.size)
        for (i in payload.indices) {
            val k = key[((offset + i) % key.size + key.size) % key.size]
            plain[i] = (payload[i].toInt() xor (k.toInt() and 0xff)).toByte()
        }
        val head = plain.take(8).joinToString("") { "%02x".format(it) }
        val inflated = inflate(plain)
        return "body=${body.size}B offset=$offset key=${keyHead()} plainHead=$head " +
            if (inflated == null) {
                // The header offset failed; ask whether any offset would work with this key.
                "inflate=failed probe=[${probeOffsets(body)}]"
            } else {
                "inflate=${inflated.length}c json=${inflated.trimStart().take(1) == "{" || inflated.trimStart().take(1) == "["}"
            }
    }

    private fun inflate(data: ByteArray): String? = runCatching {
        val inflater = Inflater(true) // nowrap: raw deflate, no zlib header
        try {
            inflater.setInput(data)
            val out = ByteArrayOutputStream(maxOf(data.size * 8, 8192))
            val buf = ByteArray(16 * 1024)
            // A deflate stream is not always terminated cleanly when the server streams it,
            // so drive the loop off `needsInput` rather than expecting finished() to trip.
            while (!inflater.finished()) {
                val n = inflater.inflate(buf)
                if (n > 0) {
                    out.write(buf, 0, n)
                    continue
                }
                if (inflater.needsInput() || inflater.needsDictionary()) break
            }
            val bytes = out.toByteArray()
            if (bytes.isEmpty()) null else String(bytes, Charsets.UTF_8)
        } finally {
            inflater.end()
        }
    }.getOrNull()

    /**
     * True when the site answered with an encrypted envelope rather than plain JSON.
     *
     * The server signals it with an `X-Enc` header, but the extension also sees bodies
     * without one, so the caller can pass the header value in when it has it.
     */
    fun looksEncrypted(encHeader: String?, body: ByteArray): Boolean {
        if (!encHeader.isNullOrBlank()) return true
        // A JSON body always starts with '{'. Anything else with a plausible 2-byte offset
        // header is an envelope; plain text/HTML responses are left alone.
        if (body.isEmpty()) return false
        val first = body[0].toInt() and 0xff
        return first != '{'.code && first != '['.code && first != '<'.code
    }

    /**
     * The recovered keystream.
     *
     * 1024 bytes, all positions observed directly. Kept as one literal because it is data,
     * not code: it is the server's shared keystream, and reconstructing it from a formula
     * would be guesswork when the exact bytes are known.
     */
    private val KEY: ByteArray by lazy { hexToBytes(KEY_HEX) }

    /**
     * The key recovered at runtime, when one has been installed.
     *
     * Null until the source either loads a remembered key or recovers a fresh one, in which
     * case the embedded [KEY] is the fallback. Volatile because the WebView thread can
     * install a key while API threads are decoding.
     */
    @Volatile
    private var activeKey: ByteArray? = null

    private fun hexToBytes(hex: String): ByteArray {
        val clean = hex.filterNot { it.isWhitespace() }
        require(clean.length % 2 == 0) { "odd hex length" }
        return ByteArray(clean.length / 2) { i ->
            clean.substring(i * 2, i * 2 + 2).toInt(16).toByte()
        }
    }

    private const val KEY_HEX =
        "7d4f026792f83bd46f8693b27d169c789fe636107ad00a6dd93f35b2eb1500ad" +
            "c7abef45213d10d6300c8b372087a2822e1f26b9692035f16630a840827c7ee1" +
            "08331c39927eb26938f556d566de23158f5fd6a81095607bb863fd2bdb779916" +
            "415eca62f3a0f8681e8cd082139a985eda854516dcbade76b6d23187c06b8eea" +
            "835903aaf2bfbb849087387d7208781083985e9bec49fff83c6dfa9a7fff1d80" +
            "7ee7085bec8440bb921d5d299025da392eeaa78747d4d39c04bab296377debc0" +
            "9e910913cc13e75ca42e8f0797b61e0ae2ea9a02ac82dc053245af67eb148bd9" +
            "aba20765be1e1c12418b59a8e13e7799ac31bd6cada9d4fe98c79f8c6d254243" +
            "d8d9d4f771949a764f88919f49ebce5998b8f3cae6b90a4f17b62fc02ec66e02" +
            "6c39ba7a3da1dc9b00e28c0d1e2aa6a9bc0de7f2a1f8a85228de39cd23257e85" +
            "4216bc2f6b67311258f69786fb8c40409a11788db08deb3ffc0f148623264ede" +
            "6060d818da3a2f2798aa8e93bbbe6ce7697f0097a6faa260b29b6d15b241d8de" +
            "4ce372d243097d8edd5f6dfa5be0c6eed4430d27d2f24cef089cec8fc9581081" +
            "125795ebbb65b2b2a5685b446390ab68c99ea13cb13a9c25cb13fcd05df56eb5" +
            "447173d8f23f2cffd6f4e850b13c648acc62f0c8543144424ebf0e3bdad7b014" +
            "78120726b70030daae75f9ef5279c42b89b15370d796cc0acf46b2635ea9f191" +
            "0341b636189339b2593e7889ebdb04e44a620245ae6a9f0a9a7d0985d559771b" +
            "40b826f22e2d8f1fce7bfcbe1ab5b456020b6bc6fa26d5b2001090b6feabf373" +
            "2be1904039e2bddcfd1f6d2225f3a1728d4991d6772cbdb0f259f579a959e811" +
            "8fe2c416755d4b7dcdd78bcdfcafb2d702fc7bc323a09b49f35f78efaa130879" +
            "9765b063b5bda89373665bb4d875a0e6372ca8bc57c72766497f1a2484c61d70" +
            "8a213920f06992084935a40060c66c799d2a7ad8fb44f9b837c4d9d1208a4546" +
            "0d7d7e272d3886e29a5b20e7db30041e5b84200b1a7b003cdf394da70db288f1" +
            "b6d8965b6a27439a56172161ca664922bae455bf2e03a38b98e67e53cbae3900" +
            "90823044f1c5dcf40e701317384e0c4ad4986150d8a871655fa17348ef8ee498" +
            "d4291d54e2ac01757144fe00bed1fd8de2da66821c09ad3c74d406e898a4eff8" +
            "15fd3b975d769cae1830ae62a8d4659cebbcc16f220976ca7395610d5b0f0f3f" +
            "23a45486f8485d3946c1342a1724c1dc8948ce1db0f27b36e62da4d6ceac67db" +
            "1d1336810455acb9a452a6d79fd75dfa7f5e4740049acd39849bde9884666eb8" +
            "282b837314d57003cab7c54c9d0da78c81a87c795bae22717596a72488b9aa0a" +
            "ab125cf48cff644850750a6519ce89873b22d8ee3eb23a60125603eec8cbbfcc" +
            "b660f4434215958d6b197e7d84fcb633e29121b372d8a55e9fb201e9ebbcf677"
}
