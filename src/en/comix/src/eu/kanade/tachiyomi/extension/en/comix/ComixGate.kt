package eu.kanade.tachiyomi.extension.en.comix

import android.util.Log
import keiyoushi.network.post
import keiyoushi.utils.parseAs
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import okhttp3.Dns
import okhttp3.Headers
import okhttp3.HttpUrl
import okhttp3.HttpUrl.Companion.toHttpUrlOrNull
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody
import okhttp3.Response
import java.io.IOException
import java.net.Inet4Address
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Proxy
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong
import kotlin.random.Random

/**
 * What the site actually answered, as far as the extension can tell.
 *
 * The site has three distinct refusals and they need different handling:
 *
 *  - [CloudflareChallenge]: Cloudflare's own interstitial. Only this is a real challenge.
 *  - [ThirdPartyApp]: the site's application-level block for non-browser clients. It is a
 *    deliberate "we don't support extensions" answer, not a bot check, and retrying it
 *    with a different fingerprint does not help. The only fix is a session the site still
 *    trusts (a fresh cookie jar) or the sidecar.
 *  - [RateLimited]: Cloudflare's origin failure / retry-after that a spent session starts
 *    returning. Back off and recycle the session.
 */
internal sealed class ComixBlock {
    data object None : ComixBlock()

    /** A real Cloudflare challenge: cf-mitigated, or the interstitial's own markers. */
    data class CloudflareChallenge(val ray: String?, val status: Int) : ComixBlock()

    /** The site's "Third-party apps are not supported" answer. */
    data class ThirdPartyApp(val status: Int, val json: Boolean) : ComixBlock()

    /** The origin is refusing a spent session; a fresh one may work. */
    data class RateLimited(val status: Int, val retryAfterSeconds: Long?) : ComixBlock()
}

/**
 * Detects the site's refusals from a response.
 *
 * Deliberately conservative: a 403 alone is NOT a Cloudflare challenge. Cloudflare marks
 * its interstitials with `cf-mitigated: challenge` and serves a page titled
 * "Just a moment...", while the site's own block is a 503 whose body says
 * `third_party_app`. Treating the latter as a challenge is what produced the old
 * "Cloudflare needs a human" message when no challenge existed.
 */
internal object ComixBlockDetector {
    private const val LOG_TAG = "ComixExt"
    private const val BODY_SNIFF_BYTES = 8192

    private val CHALLENGE_STATUSES = setOf(403, 503)
    private val ORIGIN_FAILURE_STATUSES = setOf(502, 503, 520, 521, 522, 523, 524)
    private val SNIFF_STATUSES = setOf(403, 429, 502, 503, 520, 521, 522, 523, 524)

    fun detect(
        status: Int,
        headers: Headers,
        bodyPrefix: String,
    ): ComixBlock {
        val mitigated = headers["cf-mitigated"]?.lowercase()
        val isCloudflare = headers["server"]?.contains("cloudflare", ignoreCase = true) == true
        val ray = headers["cf-ray"]
        val body = bodyPrefix.take(BODY_SNIFF_BYTES)

        if (mitigated == "challenge") {
            Log.i(LOG_TAG, "block: cf-mitigated=challenge status=$status ray=$ray")
            return ComixBlock.CloudflareChallenge(ray, status)
        }

        // The interstitial's own markers. The title alone is not enough: the site could
        // reuse the phrase, and a false positive here is exactly the bug being fixed.
        val challengeMarkers = body.contains("_cf_chl_opt") ||
            body.contains("cf-chl-widget") ||
            body.contains("cdn-cgi/challenge-platform")
        if (status in CHALLENGE_STATUSES && isCloudflare && challengeMarkers) {
            Log.i(LOG_TAG, "block: challenge markers status=$status ray=$ray")
            return ComixBlock.CloudflareChallenge(ray, status)
        }

        // The site's own refusal, in both shapes it ships.
        if (body.contains("third_party_app") || body.contains("Third-party apps are not supported")) {
            val json = body.trimStart().startsWith("{")
            Log.i(LOG_TAG, "block: third_party_app status=$status json=$json ray=$ray")
            return ComixBlock.ThirdPartyApp(status, json)
        }

        if (status == 429 || status in ORIGIN_FAILURE_STATUSES) {
            val retryAfter = headers["retry-after"]?.toLongOrNull()
            Log.i(LOG_TAG, "block: rate-limited status=$status retry-after=$retryAfter ray=$ray")
            return ComixBlock.RateLimited(status, retryAfter)
        }

        return ComixBlock.None
    }

    fun detect(response: Response): ComixBlock = try {
        // Only sniff bodies for statuses that can be a refusal: reading a healthy response
        // here would consume the stream the caller needs.
        if (response.code !in SNIFF_STATUSES) {
            detect(response.code, response.headers, "")
        } else {
            val peeked = response.peekBody(BODY_SNIFF_BYTES.toLong()).string()
            detect(response.code, response.headers, peeked)
        }
    } catch (e: IOException) {
        detect(response.code, response.headers, "")
    }

    /** True when [document] is Cloudflare's interstitial rather than the site's page. */
    fun isChallengeDocument(title: String, hasCfScript: Boolean): Boolean = hasCfScript && title.contains("Just a moment", ignoreCase = true)

    /** True when [document] is the site's application-level refusal page. */
    fun isThirdPartyDocument(title: String, bodyText: String): Boolean = title.contains("Third-party apps are not supported", ignoreCase = true) ||
        bodyText.contains("We don't support third-party apps", ignoreCase = true)
}

/**
 * Resolves hostnames to IPv4 addresses only.
 *
 * Some networks advertise an AAAA record for Cloudflare's edge but silently drop the
 * packets. OkHttp tries addresses in resolution order, which puts IPv6 first, so every
 * request pays a connect timeout before (or instead of) falling back to IPv4. On this
 * tablet that surfaced as `Failed to connect to /[2606:4700:...]:443` and pushed every
 * API read onto the 20-second WebView path.
 *
 * Falls back to the wrapped resolver's full answer when a name has no A record at all, so
 * an IPv6-only host still works.
 */
internal class IPv4OnlyDns(private val delegate: Dns) : Dns {
    override fun lookup(hostname: String): List<InetAddress> {
        val all = delegate.lookup(hostname)
        val v4 = all.filterIsInstance<Inet4Address>()
        return if (v4.isNotEmpty()) v4 else all
    }
}

/**
 * Paces requests so bulk downloads do not trip the site's per-session budget.
 *
 * The site charges a session for API calls, not for HTML pages, and the budget is not a
 * fixed number. What it meters is the rate over time, so this is a token bucket rather
 * than a strict minimum gap.
 *
 * A strict gap was tried first and was wrong in the common case: reading one title costs
 * two calls (detail, then the first chapter page), and a min-gap charged both of them a
 * full 600–1200 ms of sleep before they could leave. Measured cost for an 831-chapter
 * series was 24.8 s over 9 requests, most of it asleep. The bucket lets a short burst
 * through immediately and then paces, so the average rate — the thing the site actually
 * measures — is unchanged while small reads stop paying for a queue that is not there.
 *
 *   capacity    tokens that may be spent back-to-back from idle
 *   refillMs    one token per this many milliseconds, once the burst is gone
 *
 * The long-run rate (1 request per [apiRefillMs]) was set to the pipeline's proven-safe
 * floor from signer-pipeline/lib/fetch.mjs. A 900 ms refill measured 1.25 s per request,
 * which is most of a library refresh on a 700-title library, so it is now 350 ms — still
 * below the old rate by a wide margin, and a real captcha answer is observable within one
 * response (the bucket is refilled by success, not pre-emptively charged). Jitter is
 * applied to the refill interval so sustained traffic does not look like a metronome.
 */
internal class RequestThrottle(
    private val apiCapacity: Int = 3,
    private val apiRefillMs: Long = 350,
    private val imageCapacity: Int = 24,
    private val imageRefillMs: Long = 90,
) {
    private class Bucket(val capacity: Int, val refillMs: Long) {
        var tokens: Double = capacity.toDouble()
        var lastRefillNanos: Long = System.nanoTime()
    }

    private val api = Bucket(apiCapacity, apiRefillMs)
    private val image = Bucket(imageCapacity, imageRefillMs)

    fun awaitApiSlot() = await(api)

    fun awaitImageSlot() = await(image)

    private fun await(bucket: Bucket) {
        var waitMs: Long
        do {
            waitMs = synchronized(bucket) {
                val now = System.nanoTime()
                val elapsedMs = (now - bucket.lastRefillNanos) / 1_000_000.0
                if (elapsedMs > 0) {
                    // ±20% on the refill interval: a fixed cadence is itself a fingerprint.
                    val jitter = 0.8 + Random.nextDouble() * 0.4
                    bucket.tokens = minOf(
                        bucket.capacity.toDouble(),
                        bucket.tokens + elapsedMs * jitter / bucket.refillMs,
                    )
                    bucket.lastRefillNanos = now
                }
                if (bucket.tokens >= 1.0) {
                    bucket.tokens -= 1.0
                    0L
                } else {
                    // How long until one whole token exists, rounded up.
                    (((1.0 - bucket.tokens) * bucket.refillMs).toLong() + 1L)
                }
            }
            // Outside the lock: sleeping while holding it would serialise every caller behind
            // the slowest one, turning a per-request delay into a queue.
            if (waitMs > 0) Thread.sleep(waitMs)
        } while (waitMs > 0)
    }
}

/**
 * Rotating proxy pool, configured as a newline-separated list in preferences.
 *
 * A proxy that fails is marked bad for [cooldownMs] and skipped; when every proxy is bad
 * the request falls back to a direct connection rather than failing. The pool is only used
 * for OkHttp traffic: the WebView path must stay direct because `cf_clearance` is bound to
 * the address that solved it.
 */
internal class ProxyPool(
    proxies: List<String>,
    private val cooldownMs: Long = 5 * 60_000,
) {
    private class Entry(val proxy: Proxy, val label: String, val badUntil: AtomicLong)

    private val entries: List<Entry> = proxies.mapNotNull(::parse)
    private val cursor = AtomicInteger()

    val isEmpty: Boolean get() = entries.isEmpty()

    /** The next healthy proxy, or null when none is configured or all are cooling down. */
    fun next(): Proxy? {
        if (entries.isEmpty()) return null
        val now = System.currentTimeMillis()
        val start = cursor.getAndIncrement()
        for (offset in entries.indices) {
            val entry = entries[(start + offset) % entries.size]
            if (entry.badUntil.get() <= now) return entry.proxy
        }
        return null
    }

    fun markBad(proxy: Proxy) {
        val entry = entries.firstOrNull { it.proxy == proxy } ?: return
        entry.badUntil.set(System.currentTimeMillis() + cooldownMs)
        Log.i("ComixExt", "proxy: marked bad ${entry.label} for ${cooldownMs / 1000}s")
    }

    fun markGood(proxy: Proxy) {
        entries.firstOrNull { it.proxy == proxy }?.badUntil?.set(0)
    }

    fun describe(proxy: Proxy?): String = entries.firstOrNull { it.proxy == proxy }?.label ?: "direct"

    private fun parse(raw: String): Entry? {
        val line = raw.trim()
        if (line.isEmpty() || line.startsWith("#")) return null
        // host:port, scheme://host:port, or scheme://user:pass@host:port
        val withScheme = if ("://" in line) line else "http://$line"
        val url = withScheme.toHttpUrlOrNull() ?: run {
            Log.w("ComixExt", "proxy: ignoring unparsable entry")
            return null
        }
        val type = when (url.scheme) {
            "socks5", "socks" -> Proxy.Type.SOCKS
            else -> Proxy.Type.HTTP
        }
        val address = InetSocketAddress(url.host, url.port)
        val label = "${url.scheme}://${url.host}:${url.port}"
        return Entry(Proxy(type, address), label, AtomicLong(0))
    }
}

/**
 * Calls the comix.to JSON API directly from the device.
 *
 * Every `/api/v1/...` request needs a signed `_` token, and most endpoints answer with an
 * encrypted `{"e":"..."}` envelope. Both are handled on-device by [ComixSigner], which runs
 * the site's own JavaScript in QuickJS — so there is no sidecar, no cookie and no WebView
 * involved in reading a chapter.
 *
 * The signature matches [SidecarClient] so call sites are unchanged.
 */
internal class ApiClient(
    private val client: OkHttpClient,
    private val signer: ComixSigner,
    initialBaseUrl: String,
) {
    /**
     * The host every request goes to.
     *
     * A variable because the site moves domains and the source switches mirrors. Writing
     * through to the signer keeps one source of truth: the signer pulls its bundle from the
     * same host the API calls use, so a mirror change cannot leave them pointing at
     * different sites.
     */
    @Volatile
    var baseUrl: String = initialBaseUrl.trimEnd('/')
        set(value) {
            field = value.trimEnd('/')
            signer.baseUrl = field
        }

    /** Fetches an API path and returns its plaintext body, or null when it could not be read. */
    fun request(path: String, canonicalQuery: String, browserLike: Boolean = false): String? {
        // One retry, because a rotation is discovered mid-request: the first call mints a
        // token with the retired key, the server answers key_retired, and the bundle is
        // dropped. Without retrying here the *current* call still fails, which is fatal for
        // a download (it does not get a second chance the way a UI refresh does).
        // fetchBody already decodes the envelope (it is the only place that still holds the
        // raw bytes), so this is a pass-through. Kept as a distinct call so the retry logic
        // above stays about tokens and the decoding stays about payloads.
        return fetchBody(path, canonicalQuery, browserLike)
    }

    /**
     * Set by the source: runs one WebView pass over the site's WAF challenge so the session
     * cookie it sets lands in the shared jar. Returns true when the challenge was cleared.
     *
     * The API path cannot solve a Cloudflare Turnstile on its own, and the site answers
     * `403 captcha_required` on the manga and chapter endpoints once it decides a client
     * needs one. The WebView already knows how to solve it; this lets the API borrow that.
     */
    var onCaptchaRequired: (suspend () -> Boolean)? = null

    /**
     * Set by the source: returns the WAF cookies the WebView currently holds.
     *
     * The WebView writes `waf_pass` into `android.webkit.CookieManager`, but this client
     * sends requests through OkHttp, which reads SY's own cookie store — two separate
     * jars. Without this bridge the solve succeeds and the retry still 403s, which is
     * exactly what the logs showed: `payload 6 chars` then `captcha_required` again.
     */
    var wafCookieProvider: (() -> String?)? = null
        set(value) {
            field = value
            // The signer fetches the home page and the bundle chunks through the same WAF, so
            // it needs the cookie too. Forwarding from one place keeps the wiring honest: the
            // source sets this once and both clients see it.
            signer.wafCookieProvider = value
        }

    /**
     * Set by the source: the user agent the WebView is actually running.
     *
     * The WAF cookie is bound to the UA that earned it — sending it with a different UA is
     * answered with `captcha_required` again, which is why a valid cookie still failed.
     */
    var userAgentProvider: (() -> String?)? = null

    /** True when the last failed request was a captcha challenge, not a bad token. */
    @Volatile
    var lastWasCaptcha: Boolean = false
        private set

    /**
     * True when the last response was an envelope this build's keystream could not open.
     *
     * Distinct from [lastWasCaptcha]: the site answered fine but the XOR key rotated. The
     * source uses this to trigger an on-device key recovery and retry, instead of silently
     * dropping to the WebView.
     */
    @Volatile
    var lastWasKeyFailure: Boolean = false
        private set

    /** Clears the failure marker so a retry starts from a known state. */
    fun resetKeyFailure() {
        lastWasKeyFailure = false
    }

    /**
     * Pulls the signer bundle and builds its engine before the first real request.
     *
     * Called from the source's init so the three-chunk fetch and the ~167 KB QuickJS parse
     * happen while the library is still loading rather than while the user waits on a title.
     */
    fun warmUp() = signer.warmUp()

    /** Mints a token for a path/query without sending a request. Used by the health check. */
    fun sign(path: String, canonicalQuery: String): String? = signer.sign(path, canonicalQuery)

    /**
     * Drops the cached signer bundle and pulls the live one.
     *
     * Called when the signing kid in the minted token looks stale: the server keeps accepting
     * a retired kid but answers with a body the current keystream cannot open, which reads as
     * a key rotation. Re-pulling is much cheaper than a WebView harvest and usually the fix.
     */
    fun refreshSigner() {
        Log.i(LOG_TAG, "api: refreshing the signer bundle")
        // Keep the current bundle if the re-pull fails: a Cloudflare 403 on the home page
        // used to delete the last working bundle, leaving the signer dead until a restart.
        signer.refresh()
    }

    /** Performs the signed GET, retrying once after a key rotation. */
    private fun fetchBody(path: String, canonicalQuery: String, browserLike: Boolean = false): String? {
        repeat(2) { attempt ->
            val token = signer.sign(path, canonicalQuery) ?: run {
                // No token almost always means the signer's bundle is unavailable, and the
                // most common reason is the WAF: the home page came back as the Turnstile
                // challenge, so there was no build hash to pull chunks with. Reporting that
                // as a captcha is what lets the caller run one solve and retry — otherwise
                // the null is silent and the reader drops to the WebView.
                if (signer.lastFetchBlockedByChallenge) lastWasCaptcha = true
                Log.w(
                    LOG_TAG,
                    "api: could not mint a token for $path" +
                        if (signer.lastFetchBlockedByChallenge) " (WAF challenge on the bundle)" else "",
                )
                return null
            }

            val url = buildString {
                append(baseUrl).append(path).append('?')
                if (canonicalQuery.isNotEmpty()) append(canonicalQuery).append('&')
                append("_=").append(token)
            }

            val result = runCatching {
                val builder = Request.Builder()
                    .url(url)
                    .header("User-Agent", userAgentProvider?.invoke() ?: USER_AGENT)

                if (browserLike) {
                    // The site can serve a different envelope key per client identity. These
                    // are the headers its own same-origin fetch sends; presenting them is the
                    // cheapest way to ask for the browser's key when the plain client one does
                    // not match the browser harvest.
                    builder.header("Accept", "*/*")
                    builder.header("Referer", "$baseUrl/")
                    builder.header("Sec-Fetch-Site", "same-origin")
                    builder.header("Sec-Fetch-Mode", "cors")
                    builder.header("Sec-Fetch-Dest", "empty")
                    builder.header("Accept-Language", "en-US,en;q=0.9")
                } else {
                    builder.header("Accept", "application/json")
                }

                // Carry the WebView's cookies: OkHttp cannot see CookieManager's jar, and
                // without them every manga/chapter call is answered captcha_required. The
                // full jar is sent (not just waf_pass/cf_clearance) because the envelope key
                // may be bound to the site session the browser established.
                val wafCookie = wafCookieProvider?.invoke()
                if (wafCookie.isNullOrBlank()) {
                    Log.d(LOG_TAG, "api: no WAF cookie available for $path")
                } else {
                    builder.header("Cookie", wafCookie)
                }

                client.newCall(builder.build()).execute().use { response ->
                    if (response.isSuccessful) {
                        // Read bytes, not a String. The encrypted envelope is binary and
                        // `body.string()` decodes it as UTF-8, which is lossy — the bytes
                        // cannot be recovered afterwards, so decoding it later always failed.
                        val bytes = response.body.bytes()
                        Log.i(
                            LOG_TAG,
                            "api: $path -> ${response.code} ${bytes.size}B " +
                                "ct=${response.header("Content-Type") ?: "?"} " +
                                "enc=${response.header("X-Enc") ?: "none"} " +
                                "token=${token.length}c kid=${token.substringBefore('~').take(16)}",
                        )
                        return@use Result.success(decodeBody(bytes, response.header("X-Enc"), response.headers))
                    }

                    val text = response.body.string().take(200)
                    Log.w(LOG_TAG, "api: $path -> ${response.code} $text")
                    // A 403 can be a Cloudflare interstitial ("Just a moment...") rather than
                    // the site's JSON captcha_required. Treat both as "solve a captcha, retry"
                    // so the WebView pass clears it instead of giving up.
                    val block = ComixBlockDetector.detect(response.code, response.headers, text)
                    Result.failure(TokenRejected(text, challenge = block is ComixBlock.CloudflareChallenge))
                }
            }.onFailure { Log.w(LOG_TAG, "api: $path failed: ${it.message}") }.getOrNull()

            when {
                result == null -> return null
                result.isSuccess -> {
                    lastWasCaptcha = false
                    return result.getOrNull()
                }
                else -> {
                    val rejected = result.exceptionOrNull() as? TokenRejected ?: return null
                    if (rejected.captcha) {
                        lastWasCaptcha = true
                        Log.w(LOG_TAG, "api: $path needs a WAF captcha")
                        return null
                    }
                    if (!rejected.retired || attempt == 1) return null
                    // The key rotated. Drop the cached bundle so sign() re-pulls, then retry.
                    Log.i(LOG_TAG, "api: key retired, re-pulling the signer and retrying $path")
                    signer.invalidate()
                }
            }
        }
        return null
    }

    /**
     * Turns a response body into JSON text.
     *
     * Two envelope formats exist and both are still live:
     *
     *  1. `X-Enc: 3` — raw binary, 2-byte offset + XOR-keystream + deflate-raw. Handled by
     *     [ComixEnvelope] on the bytes directly, because the payload cannot survive a trip
     *     through String.
     *  2. `{"e":"..."}` — the older base64 JSON envelope, decrypted by the site's own JS.
     *
     * Plaintext responses (browse/search, and anything the site has not wrapped) fall
     * through unchanged, so this is safe to apply to every endpoint.
     */
    private fun decodeBody(body: ByteArray, encHeader: String?, headers: Headers? = null): String? {
        if (ComixEnvelope.looksEncrypted(encHeader, body)) {
            val decoded = ComixEnvelope.decode(body)
            if (decoded != null) {
                lastWasKeyFailure = false
                Log.d(
                    LOG_TAG,
                    "api: envelope ok (${body.size}B, key=${ComixEnvelope.keyHead()}, json=${decoded.json.length}c)",
                )
                return decoded.json
            }

            // The header says encrypted but the key did not apply. If the bytes still parse
            // as JSON, the site has started answering this endpoint in plaintext while
            // leaving the header set; otherwise the key rotated.
            val asText = runCatching { String(body, Charsets.UTF_8) }.getOrNull()
            if (asText != null && asText.trimStart().startsWith("{")) {
                Log.w(LOG_TAG, "api: X-Enc envelope did not decode, but body is JSON; using it as-is")
                lastWasKeyFailure = false
                return decodeLegacyEnvelope(asText)
            }

            lastWasKeyFailure = true
            Log.w(
                LOG_TAG,
                "api: X-Enc envelope failed to decode; the keystream has probably rotated " +
                    "(${ComixEnvelope.diagnose(body)}, enc=${encHeader ?: "none"})",
            )
            // Response headers on the failure path: if the server keys the envelope by
            // client identity it may say so here (or set a session cookie that was missing).
            headers?.let { h ->
                val rendered = h.names().joinToString(" ") { name ->
                    val value = h[name].orEmpty()
                    if (name.equals("Set-Cookie", ignoreCase = true)) {
                        "$name=<${value.length}c>"
                    } else {
                        "$name=$value"
                    }
                }
                Log.w(LOG_TAG, "api: response headers: ${rendered.take(600)}")
            }
            return null
        }

        val text = runCatching { String(body, Charsets.UTF_8) }.getOrNull() ?: return null
        // A 200 that is not JSON is almost always a WAF/notice page served instead of the API
        // answer. Without this line the caller only saw "no page list" and blamed the key.
        if (!text.trimStart().startsWith("{")) {
            Log.w(
                LOG_TAG,
                "api: plaintext body is not JSON (${body.size}B) " +
                    "first=${text.take(60).replace('\n', ' ')}",
            )
        }
        return decodeLegacyEnvelope(text)
    }

    /** The pre-`X-Enc` shape: `{"e":"<base64>"}`, decrypted by the signer's JS. */
    private fun decodeLegacyEnvelope(text: String): String? {
        if (!text.startsWith("{\"e\":")) return text

        val envelope = runCatching {
            Json.parseToJsonElement(text).jsonObject.getValue("e").jsonPrimitive.content
        }.getOrNull() ?: return null

        return signer.decode(envelope)
    }

    /** Marker so a key rotation or a captcha can be told apart from a network failure. */
    private class TokenRejected(text: String, challenge: Boolean = false) : Exception(text) {
        val retired: Boolean = text.contains("key_retired")
        val captcha: Boolean = challenge || text.contains("captcha_required")
    }

    companion object {
        private const val LOG_TAG = "ComixExt"
        private const val USER_AGENT =
            "Mozilla/5.0 (Linux; Android 10; K) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/155.0.0.0 Safari/537.36"
    }
}

/**
 * Client for the optional comix-proxy sidecar.
 *
 * The sidecar keeps the site's own bundle alive in a headless browser, so it can mint the
 * signed `_` token and unwrap the protected body. The extension posts `{path, qs}` and gets
 * plain JSON back. This is the escalation path when the on-device WebView cannot keep a
 * session alive; it is entirely optional.
 */
internal class SidecarClient(
    baseUrl: String,
    private val client: OkHttpClient,
) {
    private val endpoint = baseUrl.trimEnd('/')

    @Serializable
    private class RequestResponse(val json: String = "")

    @Serializable
    private class CookiesResponse(
        val cookie: String? = null,
        @kotlinx.serialization.SerialName("cf_clearance") val cfClearance: String = "",
        @kotlinx.serialization.SerialName("user_agent") val userAgent: String = "",
    )

    /** Fetches an API path through the sidecar. Returns null when the sidecar is unreachable. */
    fun request(path: String, canonicalQuery: String): String? = runCatching {
        val body = """{"path":"${path.escapeJson()}","qs":"${canonicalQuery.escapeJson()}"}"""
            .toRequestBody(JSON_MEDIA_TYPE)
        val request = Request.Builder()
            .url("$endpoint/request")
            .post(body)
            .build()
        client.newCall(request).execute().use { response ->
            if (!response.isSuccessful) {
                Log.w(LOG_TAG, "sidecar: /request -> ${response.code}")
                return null
            }
            response.body.string().parseAs<RequestResponse>().json.takeIf { it.isNotEmpty() }
        }
    }.onFailure { Log.w(LOG_TAG, "sidecar: ${it.message}") }.getOrNull()

    private fun String.escapeJson(): String = buildString(length) {
        for (c in this@escapeJson) {
            when (c) {
                '\\' -> append("\\\\")
                '"' -> append("\\\"")
                '\n' -> append("\\n")
                '\r' -> append("\\r")
                '\t' -> append("\\t")
                else -> if (c < ' ') append("\\u%04x".format(c.code)) else append(c)
            }
        }
    }

    /** The jar the sidecar is currently using, so HTML pages can be fetched with it. */
    data class Session(val cookie: String?, val cfClearance: String, val userAgent: String)

    fun cookies(): Session? = runCatching {
        val request = Request.Builder().url("$endpoint/cookies").build()
        client.newCall(request).execute().use { response ->
            if (!response.isSuccessful) return null
            val parsed = response.body.string().parseAs<CookiesResponse>()
            if (parsed.cfClearance.isEmpty() || parsed.userAgent.isEmpty()) return null
            Session(parsed.cookie, parsed.cfClearance, parsed.userAgent)
        }
    }.onFailure { Log.w(LOG_TAG, "sidecar: /cookies ${it.message}") }.getOrNull()

    fun health(): Boolean = runCatching {
        client.newCall(Request.Builder().url("$endpoint/health").build()).execute().use { it.isSuccessful }
    }.getOrDefault(false)

    companion object {
        private const val LOG_TAG = "ComixExt"
        private val JSON_MEDIA_TYPE = "application/json; charset=utf-8".toMediaType()
    }
}

/**
 * Builds the canonical, sorted, indexed query string the site's serializer produces:
 * keys sorted, `key[]` arrays expanded to `key[i]=value`, single values emitted as
 * `key=value`, values raw. The site mints tokens over the decoded params, so values are
 * used verbatim here.
 */
internal fun canonicalQuery(params: Map<String, List<String>>): String = buildList {
    params.toSortedMap().forEach { (rawName, values) ->
        val name = rawName.removeSuffix("[]")
        if (values.size == 1 && !rawName.endsWith("[]")) {
            add(name to values.single())
        } else {
            values.forEachIndexed { index, value -> add("$name[$index]" to value) }
        }
    }
}.joinToString("&") { (name, value) -> "$name=$value" }

/** Converts an [HttpUrl]'s query into the map shape [canonicalQuery] expects. */
internal fun HttpUrl.toParamMap(): Map<String, List<String>> = buildMap {
    queryParameterNames.forEach { name ->
        val values = queryParameterValues(name).filterNotNull()
        if (values.isNotEmpty()) {
            put(name, if (name == "content_rating") values.flatMap { it.split(',') } else values)
        }
    }
}
