package eu.kanade.tachiyomi.extension.en.comix

import android.app.Dialog
import android.content.SharedPreferences
import android.graphics.Color
import android.graphics.drawable.ColorDrawable
import android.os.Handler
import android.os.Looper
import android.util.Base64
import android.util.Log
import android.view.ViewGroup.LayoutParams.MATCH_PARENT
import android.view.WindowManager
import android.webkit.CookieManager
import android.webkit.WebResourceResponse
import android.webkit.WebSettings
import androidx.preference.EditTextPreference
import androidx.preference.ListPreference
import androidx.preference.MultiSelectListPreference
import androidx.preference.PreferenceScreen
import androidx.preference.SwitchPreferenceCompat
import eu.kanade.tachiyomi.network.GET
import eu.kanade.tachiyomi.source.ConfigurableSource
import eu.kanade.tachiyomi.source.model.FilterList
import eu.kanade.tachiyomi.source.model.MangasPage
import eu.kanade.tachiyomi.source.model.Page
import eu.kanade.tachiyomi.source.model.SChapter
import eu.kanade.tachiyomi.source.model.SManga
import eu.kanade.tachiyomi.source.model.SMangaUpdate
import keiyoushi.annotation.Source
import keiyoushi.network.get
import keiyoushi.network.rateLimit
import keiyoushi.source.KeiSource
import keiyoushi.utils.NativeWebViewApi
import keiyoushi.utils.applicationContext
import keiyoushi.utils.booleanOrNull
import keiyoushi.utils.firstInstanceOrNull
import keiyoushi.utils.getPreferencesLazy
import keiyoushi.utils.int
import keiyoushi.utils.long
import keiyoushi.utils.parseAs
import keiyoushi.utils.runWebView
import keiyoushi.utils.string
import keiyoushi.utils.ui.topActivity
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put
import okhttp3.Headers
import okhttp3.HttpUrl
import okhttp3.HttpUrl.Companion.toHttpUrl
import okhttp3.HttpUrl.Companion.toHttpUrlOrNull
import okhttp3.Interceptor
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.Response
import okio.Buffer
import org.json.JSONObject
import org.jsoup.Jsoup
import org.jsoup.nodes.Document
import java.io.File
import java.io.IOException
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong
import java.util.concurrent.atomic.AtomicReference
import kotlin.random.Random
import kotlin.time.Duration
import kotlin.time.Duration.Companion.milliseconds
import kotlin.time.Duration.Companion.seconds

@Source
abstract class Comix :
    KeiSource(),
    ConfigurableSource {

    /** The page state a WebView run last reported, used to explain a timeout accurately. */
    @kotlinx.serialization.Serializable
    private data class PageState(
        val challenge: Boolean = false,
        val thirdParty: Boolean = false,
        val title: String = "",
        val url: String = "",
        val reveal: Boolean = false,
    )

    private val apiUrl get() = "$baseUrl/api/v1"
    private val preferences: SharedPreferences by getPreferencesLazy()

    /**
     * A clearance is bound to the user agent that earned it. Changing the UA therefore has to
     * drop the old cookie: keeping it makes every request carry a clearance the site rejects,
     * which is indistinguishable from a fresh challenge and loops forever.
     */
    private val uaMigrationDone: Boolean by lazy {
        val applied = preferences.getString(PREF_UA_MIGRATED, null)
        if (applied != "2") {
            runCatching {
                // Scoped to this site's hosts: removeAllCookies would sign the user out of
                // every other source in the app. getCookie() hides HttpOnly entries, and
                // cf_clearance is HttpOnly, so expire the names the site is known to set.
                val manager = CookieManager.getInstance()
                val names = listOf("cf_clearance", "cf_chl_rc_ni", "cf_chl_rc_m", "session", "__cf_bm")
                for (host in MIRROR_HOSTS) {
                    for (name in names) {
                        manager.setCookie("https://$host", "$name=; Max-Age=0; Path=/")
                    }
                }
                manager.flush()
                Log.i(LOG_TAG, "cookies: expired stale clearances for the user-agent change")
            }.onFailure { Log.w(LOG_TAG, "cookies: clear failed ${it.message}") }
            preferences.edit().putString(PREF_UA_MIGRATED, "2").apply()
        }
        true
    }

    // Paces API and image traffic so a bulk download does not burn the session budget.
    private val throttle = RequestThrottle()

    // Set while a keystream recovery owns the WebView, so the seed request it makes cannot
    // re-enter recovery through apiRequest.
    @Volatile
    private var recoveringKeystream = false

    // When the last recovery attempt started. The site rotates the key rarely; without a
    // cooldown every API call during a failed recovery would start another WebView pass.
    @Volatile
    private var lastKeystreamAttemptAt = 0L

    // When the startup health check last ran. The init block runs on a fresh process, so
    // this only guards against a second call within the same process (re-created source).
    @Volatile
    private var lastSelfCheckAt = 0L

    // Builds the signer while the library is still loading.
    //
    // The first API read otherwise pays for three chunk downloads plus a ~167 KB QuickJS
    // parse, which is most of the delay on a cold start. This runs on its own thread so a
    // slow network can never delay the source itself; ApiClient.warmUp is idempotent, so
    // racing the first real request is harmless.
    init {
        runCatching {
            // A keystream recovered on a previous run outlives the APK: the site rotates it
            // on their schedule, not ours, so the newest recovered key wins over the one
            // baked into the build.
            preferences.getString(PREF_KEY_HEX, null)?.let { remembered ->
                if (ComixEnvelope.installKeyHex(remembered)) {
                    Log.i(LOG_TAG, "keystream: loaded remembered key ${ComixEnvelope.keyHead()}")
                } else {
                    Log.w(LOG_TAG, "keystream: remembered key is not 1024 bytes, ignoring")
                }
            }
            // Must happen before any API call: waf_pass is UA-bound, and the fallback UA in
            // ApiClient is a different Chrome version than the installed WebView, so sending
            // it with a real waf_pass cookie is an automatic 403 -> captcha.
            rememberedWebViewUa = resolveUserAgent()
            Log.i(LOG_TAG, "ua: seeded ${rememberedWebViewUa ?: "<unavailable>"}")
            Thread({
                runCatching { api?.warmUp() }
                // Startup self-check: a rotation on the server should heal before the user
                // notices, not on the first chapter tap. Its own thread keeps the library
                // responsive and a slow network cannot delay the source.
                runCatching { selfCheckHealth() }
            }, "comix-signer-warmup").apply { isDaemon = true }.start()
        }
    }

    // Rotating proxy pool, only used for OkHttp traffic. The WebView path stays direct:
    // cf_clearance is bound to the address that solved it.
    private val proxyPool by lazy { ProxyPool(preferences.proxyList()) }

    // The host app installs its own CloudflareInterceptor on the default client. It tries a
    // headless solve before every request and, when that fails, throws
    // "Failed to bypass Cloudflare" — which killed every API call even though the request
    // needed no clearance at all (the API path sends a signed token, not a cookie).
    //
    // API traffic therefore uses a copy of the client with that interceptor removed. This is
    // the same workaround other sources in this repo use (see fr/scanmanga). Everything else
    // — cache, gzip, DoH, cookie jar, our own interceptors — is kept.
    //
    // IPv4 is forced via IPv4OnlyDns. Some networks (this tablet's included) advertise an
    // IPv6 route to Cloudflare that silently drops packets. OkHttp prefers the AAAA record,
    // the connect then fails, and every API read falls back to the 20 s WebView scrape —
    // which looks exactly like "the extension is slow" rather than "IPv6 is broken here".
    private val apiClient: OkHttpClient by lazy {
        client.newBuilder()
            .apply { interceptors().removeAll { it.javaClass.simpleName == "CloudflareInterceptor" } }
            .dns(IPv4OnlyDns(client.dns))
            .build()
    }

    // The UA the last WebView ran with. The site's WAF cookie is bound to it, so the API
    // client has to echo the same string; it outlives the WebView itself.
    //
    // Seeded from WebSettings/User-Agent *before* the WebView is used. Leaving it null until
    // the first solve meant every cold start sent the stale hardcoded fallback (Chrome/155)
    // while waf_pass was earned by the real WebView (Chrome/157.x) — a guaranteed 403 on the
    // first request of every session, which is why a captcha appeared at the start of each
    // library refresh and never again afterwards.
    @Volatile
    private var rememberedWebViewUa: String? = null

    /**
     * The UA to present, in order of trust: the live WebView string, then the last one that
     * worked (a WebView update can move the version under us), then the hardcoded fallback.
     */
    private fun resolveUserAgent(): String? {
        val live = probeWebViewUserAgent()
        if (live != null) {
            runCatching { preferences.edit().putString(PREF_LAST_WEBVIEW_UA, live).apply() }
            return live
        }
        return runCatching { preferences.getString(PREF_LAST_WEBVIEW_UA, null) }.getOrNull()
    }

    /**
     * The UA the solve actually presents.
     *
     * The WebView strips the `; wv` token before it navigates (see the stripWebViewUa branch),
     * because Cloudflare scores a `wv` UA as an embedded browser. waf_pass is bound to whatever
     * the solver sent, so the seeded value has to include that same transformation — otherwise
     * the API client looks like a different browser than the one that earned the cookie.
     */
    private fun probeWebViewUserAgent(): String? = runCatching {
        WebSettings.getDefaultUserAgent(applicationContext)
    }.getOrNull()?.takeUnless { it.isBlank() }?.let { ua ->
        if (preferences.stripWebViewUa()) ua.replace("; wv", "") else ua
    }

    // The on-device API client: mints the signed `_` token and decodes the envelope by
    // running the site's own JavaScript in QuickJS. This is the primary path — no sidecar,
    // no cookie, no WebView. Built lazily because it needs a cache directory.
    private val api: ApiClient? by lazy {
        runCatching {
            val dir = File(applicationContext.cacheDir, "comix-signer")
            // Pass the WebView UA so the chunk downloads that build the signer present the
            // same identity that earned waf_pass.
            // Both clients follow the source's active mirror rather than a baked-in host:
            // the site retires domains, and a hardcoded host is what broke the bundle fetch.
            ApiClient(
                apiClient,
                ComixSigner(apiClient, dir, rememberedWebViewUa, baseUrl, preferences.signerManifestUrl()),
                baseUrl,
            )
        }.onFailure { Log.w(LOG_TAG, "api: signer unavailable: ${it.message}", it) }
            .onSuccess {
                Log.i(LOG_TAG, "api: on-device signer ready")
                it.onCaptchaRequired = { solveWafCaptcha() }
                // The WebView stores the site's cookies in CookieManager; OkHttp cannot see
                // that jar, so hand them over explicitly on every request. The full jar goes
                // out, not just waf_pass/cf_clearance: the envelope key may be bound to the
                // site session (a missing session cookie is one reason the API could be
                // served a different key than the browser).
                it.wafCookieProvider = {
                    runCatching {
                        CookieManager.getInstance().getCookie(baseUrl)
                            ?.trim()
                            ?.takeIf { c -> c.isNotEmpty() }
                    }.getOrNull()
                }
                // The cookie is bound to the UA that earned it, so send the WebView's own.
                it.userAgentProvider = { rememberedWebViewUa }
            }
            .getOrNull()
    }

    /**
     * Clears the site's WAF captcha for the API path.
     *
     * The API answers `403 captcha_required` on the manga and chapter endpoints once the
     * site decides a client needs a challenge. That challenge is a Cloudflare Turnstile,
     * which only a browser can answer — so this runs one WebView pass over the challenge
     * URL. The solver script posts the token, the server sets its session cookie in the
     * shared jar, and the next API call carries it.
     *
     * Returns true when a pass ran, so the caller can retry.
     */
    private suspend fun solveWafCaptcha(): Boolean {
        if (!preferences.solveCaptchas()) {
            Log.w(LOG_TAG, "waf: captcha needed but \"Solve captchas\" is off")
            return false
        }
        return runCatching {
            Log.i(LOG_TAG, "waf: running one WebView pass over $WAF_CHALLENGE_PATH")
            runInWebView(
                url = "$baseUrl$WAF_CHALLENGE_PATH".toHttpUrl(),
                isDataRequest = { false },
                pageScript = { passPayloadName, rejectName, touchName ->
                    """
                    (function () {
                        if (window.__comixWafDone) return;
                        if (location.protocol !== 'https:') return;
                        var title = document.title || '';
                        var text = (document.body && document.body.innerText) || '';
                        if (title.indexOf('Third-party apps are not supported') >= 0 ||
                            text.indexOf("We don't support third-party apps") >= 0) {
                            window.__comixWafDone = true;
                            window.$rejectName('third_party_app');
                            return;
                        }
                        // The solver (and the site's own page it may swap in) signals success
                        // with a postMessage, not visible text. Listen once, from the parent.
                        if (!window.__comixWafHooked) {
                            window.__comixWafHooked = true;
                            window.addEventListener('message', function (e) {
                                if (e && e.data && e.data.type === 'waf-captcha-solved') {
                                    if (window.__comixWafDone) return;
                                    window.__comixWafDone = true;
                                    window.$passPayloadName('waf-ok');
                                }
                            }, false);
                        }
                        // The site's own Turnstile page needs a human checkbox tap; nobody is
                        // watching a hidden pass, so tap it. Without this the widget sits
                        // unclicked until TURNSTILE_WAIT_MS (20s) expires and every solve pays
                        // the full wait.
                        ${turnstileTap(touchName)}
                        // Fallback for the site's own page, which shows "Success" in its body.
                        if (document.readyState === 'complete' && text.indexOf('Success') >= 0) {
                            window.__comixWafDone = true;
                            window.$passPayloadName('waf-ok');
                        }
                    })();
                    """.trimIndent()
                },
            )
            true
        }.onFailure { Log.w(LOG_TAG, "waf: pass failed: ${it.message}") }.getOrDefault(false)
    }

    // Optional comix-proxy sidecar, kept as a fallback when the on-device signer cannot run.
    // Re-read on every access: the URL is a preference the user can set after the source was
    // instantiated, and a `by lazy` would cache the initial null forever.
    @Volatile
    private var sidecarClient: SidecarClient? = null

    @Volatile
    private var sidecarClientUrl: String? = null

    private val sidecar: SidecarClient?
        get() {
            val url = preferences.sidecarUrl() ?: return null
            val cached = sidecarClient
            if (cached != null && sidecarClientUrl == url) return cached
            return SidecarClient(url, client).also {
                sidecarClient = it
                sidecarClientUrl = url
            }
        }

    // The sidecar's cleared jar, echoed on HTML fetches so pages load with the same session.
    @Volatile
    private var sidecarSession: SidecarClient.Session? = null

    private val tagIdCache = object : LinkedHashMap<String, List<String>>(
        TAG_ID_CACHE_SIZE,
        0.75f,
        true,
    ) {
        override fun removeEldestEntry(eldest: MutableMap.MutableEntry<String, List<String>>?) = size > TAG_ID_CACHE_SIZE
    }

    override fun OkHttpClient.Builder.configureClient() = addInterceptor(Descrambler.interceptor)
        .addInterceptor(::altHostFallback)
        .addInterceptor { chain ->
            val request = chain.request()
            if (request.url.fragment?.startsWith(ALT_HOSTS_FRAGMENT) == true || request.url.host == baseUrlHost) {
                return@addInterceptor chain.proceed(request)
            }

            var response = proceedWithRetry(chain, request)
            if (response.isSuccessful) return@addInterceptor response

            val url = request.url.toString()
            val fallbacks = listOf("/hi/", "/fcf/", "/i5/", "/si/", "/i/", "/sii/", "/ii/")
                .map { url.replaceFirst(SCRAMBLE_PATH_FALLBACK_REGEX, it) }
                .filter { it != url }

            if (fallbacks.isEmpty()) return@addInterceptor response

            for (fallbackUrl in fallbacks) {
                response.close()
                response = proceedWithRetry(chain, request.newBuilder().url(fallbackUrl).build())
                if (response.isSuccessful) break
            }
            response
        }
        .rateLimit(2) { it.host == baseUrlHost }
        .rateLimit(5)

    private val baseUrlHost get() = baseUrl.toHttpUrl().host

    // Comix blocks chapter-list paging that is too fast or evenly spaced
    private class RequestPacer(private val minGapMs: Long, private val maxGapMs: Long) {
        private var nextNanos = 0L

        fun waitForSlot() {
            val waitNanos = synchronized(this) {
                val now = System.nanoTime()
                val start = maxOf(now, nextNanos)
                nextNanos = start + Random.nextLong(minGapMs, maxGapMs) * 1_000_000
                start - now
            }
            if (waitNanos > 0) Thread.sleep(waitNanos / 1_000_000)
        }
    }

    // Retry failed images on alt hosts, like the site's reader
    private fun altHostFallback(chain: Interceptor.Chain): Response {
        val request = chain.request()
        val altHosts = request.url.altHosts()
        if (altHosts.isEmpty()) return chain.proceed(request)

        val urls = listOf(request.url) + altHosts.mapIndexed { i, host ->
            request.url.newBuilder()
                .host(host)
                .setQueryParameter("r", (i + 1).toString())
                .build()
        }
        var failed: Response? = null
        var error: IOException? = null
        for (url in urls) {
            if (failed != null) {
                failed.close()
                failed = null
                runCatching { Thread.sleep(2000) }
            }
            try {
                val response = chain.proceed(request.newBuilder().url(url).build())
                if (response.isSuccessful) return response
                failed = response
            } catch (e: IOException) {
                if (chain.call().isCanceled()) throw e
                error = e
            }
        }
        return failed ?: throw error!!
    }

    /**
     * Hosts the reader may load images from.
     *
     * The CDN follows the site's domain (`static.<mirror>` and arbitrary labels under it), so
     * authorization is derived from the live [baseUrl] rather than naming a host. The
     * per-page hosts are the exception: their first label is the page's own prefix and the
     * rest is a rotating domain (e.g. `447.calmwave44.site`), so only the stable suffix can
     * be matched. Everything else is still refused so the page cannot pull in unrelated
     * third-party traffic.
     */
    private fun isImageHost(host: String): Boolean {
        val site = baseUrlHost.removePrefix("www.")
        return host == site ||
            host.endsWith(".$site") ||
            IMAGE_HOST_SUFFIXES.any(host::endsWith)
    }

    private fun HttpUrl.altHosts(): List<String> = fragment
        ?.takeIf { it.startsWith(ALT_HOSTS_FRAGMENT) }
        ?.removePrefix(ALT_HOSTS_FRAGMENT)
        ?.split(',')
        .orEmpty()

    private fun proceedWithRetry(chain: Interceptor.Chain, request: Request): Response {
        var response = chain.proceed(request)
        if (response.isSuccessful) return response

        for (attempt in 1..10) {
            if (response.code !in SERVER_ERROR_CODES && response.code != 404) break

            response.close()
            runCatching { Thread.sleep(1500) }

            val urlBuilder = request.url.newBuilder()
                .setQueryParameter("r", attempt.toString())

            val retryUrl = urlBuilder.build()
            response = chain.proceed(request.newBuilder().url(retryUrl).build())
            if (response.isSuccessful) break
        }

        return response
    }

    override fun Headers.Builder.configureHeaders() = add("Accept", "*/*")

    override suspend fun getPopularManga(page: Int): MangasPage {
        val url = baseUrl.toHttpUrl().newBuilder().apply {
            addPathSegment("browse")
            addQueryParameter("order[score]", "desc")
            addQueryParameter("page", page.toString())
            applyPreferenceFilters()
        }.build()
        return getMangaListFromBrowse(url)
    }

    private suspend fun getMangaListFromBrowse(url: HttpUrl): MangasPage {
        // Preferred path: read the list straight from the API on-device. The signer mints the
        // site's token locally, so this needs no WebView and no sidecar.
        mangaListFromApi(url)?.let { return it }

        // The browse page renders its list from an XHR the SPA issues after hydration, so a
        // captured document replay would never see it. Navigate live and hook the request as
        // the page's own client makes it.
        val expectedKeyword = JSONObject.quote(
            url.queryParameter("q") ?: url.queryParameter("keyword").orEmpty(),
        )
        val payload = runInWebView(
            url = url,
            isDataRequest = { it.isBrowseListRequest() },
            pageScript = { passPayloadName, rejectName, touchName ->
                """
                (function () {
                    if (window.__comixBrowseSent) return;
                    if (location.protocol !== 'https:') return;
                    if (window._cf_chl_opt) {
                        ${turnstileTap(touchName)}
                        return;
                    }
                    var title = document.title || '';
                    var text = (document.body && document.body.innerText) || '';
                    if (title.indexOf('Third-party apps are not supported') >= 0 ||
                        text.indexOf("We don't support third-party apps") >= 0) {
                        window.__comixBrowseSent = true;
                        window.$rejectName('third_party_app');
                        return;
                    }
                    // The list arrives after hydration; the capture hook installed below
                    // posts it as soon as the site's own client receives it.
                    window.__comixBrowseSent = true;
                })();
                """.trimIndent()
            },
            buildScript = { passPayloadName ->
                """
                    (function () {
                        const payloadKey = '__comixBrowsePayload';
                        const expectedKeyword = $expectedKeyword;
                        const capture = (parsed, allowEmpty = false) => {
                            try {
                                if (parsed && Array.isArray(parsed.items)) {
                                    parsed = { result: parsed };
                                }
                                if (
                                    parsed &&
                                    parsed.result &&
                                    Array.isArray(parsed.result.items) &&
                                    (allowEmpty || parsed.result.items.length > 0)
                                ) {
                                    window[payloadKey] = JSON.stringify(parsed);
                                    window.$passPayloadName(window[payloadKey]);
                                    return true;
                                }
                            } catch (e) {}
                            return false;
                        };

                        if (window[payloadKey]) return window[payloadKey];

                        try {
                            const raw = document.querySelector('script#initial-data')?.textContent;
                            const queries = raw && JSON.parse(raw).queries;
                            if (queries) Object.values(queries).some(capture);
                        } catch (e) {}

                        if (window[payloadKey]) return window[payloadKey];
                        if (window.__comixBrowseCaptureInstalled) return null;
                        window.__comixBrowseCaptureInstalled = true;

                        const captureText = text => {
                            try {
                                if (text) capture(JSON.parse(text), true);
                            } catch (e) {}
                        };

                        const shouldCaptureUrl = rawUrl => {
                            try {
                                const url = new URL(rawUrl || '', window.location.origin);
                                if (!url.pathname.includes('/api/v1/manga')) return false;
                                if (!expectedKeyword) return true;
                                return url.searchParams.get('keyword') === expectedKeyword;
                            } catch (e) {
                                return false;
                            }
                        };

                        const originalFetch = window.fetch;
                        if (typeof originalFetch === 'function') {
                            window.fetch = function () {
                                return originalFetch.apply(this, arguments).then(response => {
                                    try {
                                        const url = response && response.url || '';
                                        if (shouldCaptureUrl(url)) {
                                            response.clone().text().then(captureText).catch(() => {});
                                        }
                                    } catch (e) {}
                                    return response;
                                });
                            };
                        }

                        const originalOpen = XMLHttpRequest.prototype.open;
                        const originalSend = XMLHttpRequest.prototype.send;
                        XMLHttpRequest.prototype.open = function (method, url) {
                            this.__comixBrowseUrl = String(url || '');
                            return originalOpen.apply(this, arguments);
                        };
                        XMLHttpRequest.prototype.send = function () {
                            this.addEventListener('load', function () {
                                try {
                                    if (shouldCaptureUrl(this.__comixBrowseUrl)) {
                                        captureText(this.responseText);
                                    }
                                } catch (e) {}
                            });
                            return originalSend.apply(this, arguments);
                        };

                        const originalParse = JSON.parse;
                        const proxiedParse = new Proxy(originalParse, {
                            apply(target, thisArg, args) {
                                const parsed = Reflect.apply(target, thisArg, args);
                                if (!expectedKeyword) capture(parsed);
                                return parsed;
                            }
                        });
                        JSON.parse = proxiedParse;
                        return window[payloadKey] || null;
                    })();
                """.trimIndent()
            },
        ).parseAs<SearchResponse>()

        val mangaList = payload.result.items.map {
            it.toBasicSManga(preferences.posterQuality(), baseUrl)
        }
        return MangasPage(mangaList, payload.result.hasNextPage())
    }

    /**
     * Calls the API, and if the site demands a WAF captcha, clears it once and retries.
     *
     * Every API-backed read goes through here so the captcha is handled in one place. The
     * challenge is a Cloudflare Turnstile, which the API path cannot answer on its own, so
     * [solveWafCaptcha] borrows the WebView for one pass and the retry carries the cookie.
     */
    private suspend fun apiRequest(path: String, query: String): String? {
        val reader = api ?: return null
        // The user can switch mirrors while the source is alive, and the site itself moves
        // domains. Re-pointing both clients here means a running app follows the change
        // without a restart.
        if (reader.baseUrl != baseUrl) Log.i(LOG_TAG, "api: base -> $baseUrl")
        reader.baseUrl = baseUrl
        var body = reader.request(path, query)
        if (body != null) return body

        // An unreadable envelope means the XOR keystream rotated. Recover a candidate from
        // the site's own page in the WebView — the only place the post-decrypt bytes are
        // visible — then prove it against this very API request before saving. A candidate
        // that only opens browser bodies (the site can serve different keys per client) is
        // rolled back instead of being persisted, so a bad harvest cannot poison later runs.
        if (reader.lastWasKeyFailure) {
            val previousKey = ComixEnvelope.snapshotKey()
            // Cheapest hypothesis first: the site may key the envelope by client identity.
            // A request shaped like its own fetch can then be served a body the browser key
            // (the one already active) opens, with no WebView pass at all.
            Log.i(LOG_TAG, "api: key failure on $path; trying browser-like headers with the active key")
            body = reader.request(path, query, browserLike = true)
            if (body != null) {
                previousKey?.let { preferences.edit().putString(PREF_KEY_HEX, it.toHex()).apply() }
                Log.i(
                    LOG_TAG,
                    "api: browser-like headers unlocked $path with key ${ComixEnvelope.keyHead()}",
                )
                return body
            }

            // A stale bundle signs with a retired kid, and the server then answers with a
            // body the active keystream cannot open — the same symptom as a rotation. Re-pull
            // the bundle and retry before paying for a WebView harvest.
            Log.i(LOG_TAG, "api: refreshing the signer bundle before retrying $path")
            reader.refreshSigner()
            body = reader.request(path, query)
            if (body != null) {
                previousKey?.let { preferences.edit().putString(PREF_KEY_HEX, it.toHex()).apply() }
                Log.i(
                    LOG_TAG,
                    "api: fresh signer unlocked $path with key ${ComixEnvelope.keyHead()}",
                )
                return body
            }

            val candidate = recoverKeystream(path)
            if (candidate != null) {
                reader.resetKeyFailure()
                body = reader.request(path, query)
                if (body == null) {
                    // The plain client got a body the browser key cannot open. Ask a second
                    // time with the site's own fetch headers: if the envelope key is chosen
                    // by client identity, the browser profile should get the browser key.
                    Log.i(LOG_TAG, "api: retrying $path with browser-like headers")
                    body = reader.request(path, query, browserLike = true)
                }
                if (body != null) {
                    preferences.edit().putString(PREF_KEY_HEX, candidate.toHex()).apply()
                    Log.i(
                        LOG_TAG,
                        "api: keystream verified by a live response (${ComixEnvelope.keyHead()}); " +
                            "saved and $path succeeded",
                    )
                    return body
                }
                // A 403 captcha on the retry is NOT evidence the candidate is wrong: the body
                // was never decoded at all. Rolling back here threw away a correct key (the
                // self-check had already opened a captured body) and made the next cold start
                // re-harvest. Keep it and let the captcha path below run.
                if (reader.lastWasCaptcha) {
                    preferences.edit().putString(PREF_KEY_HEX, candidate.toHex()).apply()
                    Log.i(
                        LOG_TAG,
                        "keystream: saved ${ComixEnvelope.keyHead()} (verification blocked by captcha, " +
                            "self-check had already passed)",
                    )
                } else {
                    Log.w(
                        LOG_TAG,
                        "keystream: candidate rejected by a live API response; rolling back, not saved",
                    )
                    ComixEnvelope.restoreKey(previousKey)
                }
            }
        }
        if (!reader.lastWasCaptcha) {
            Log.w(
                LOG_TAG,
                "api: $path gave up (captcha=false keyFail=${reader.lastWasKeyFailure})",
            )
            return null
        }

        // The solve runs a network round-trip inside a synthetic page and fails transiently
        // ("Failed to fetch"). A single failure used to drop the caller into the 20 s WebView
        // scrape, which is what made a cold chapter list feel broken; retry it first.
        repeat(CAPTCHA_ATTEMPTS) { attempt ->
            Log.i(LOG_TAG, "api: $path needs a captcha; solving (attempt ${attempt + 1}/$CAPTCHA_ATTEMPTS)")
            if (!solveWafCaptcha()) return@repeat
            body = reader.request(path, query)
            if (body != null) {
                Log.i(LOG_TAG, "api: captcha cleared, $path succeeded")
                return body
            }
            // A non-captcha refusal will not improve by solving again.
            if (!reader.lastWasCaptcha) return null
        }
        Log.w(LOG_TAG, "api: still refused after $CAPTCHA_ATTEMPTS captcha passes ($path)")
        return null
    }

    /**
     * Startup self-check that heals a rotation before the first user tap.
     *
     * It asks the API for a small encrypted page and repairs on failure. The repair is the
     * same path a real read uses: refresh the signer bundle, harvest a keystream candidate,
     * verify it against a live response, then persist. If the site needs a captcha at this
     * point the check does nothing: an unsolicited WebView pass on startup would be worse
     * than a single failed tap, and the captcha solver still runs on a real read.
     *
     * At most once per process and throttled to one attempt per [SELF_CHECK_COOLDOWN_MS].
     */
    private fun selfCheckHealth() {
        val reader = api ?: return
        val now = System.currentTimeMillis()
        if (now - lastSelfCheckAt < SELF_CHECK_COOLDOWN_MS) return
        lastSelfCheckAt = now
        // Use the same canonical query shape the real reads use: the signer signs the exact
        // string it is given, and the server only accepts the sorted form. A hand-written
        // "page=1&limit=20" here minted a token the API rejected, which made a healthy
        // signer look broken.
        val query = canonicalQuery(
            mapOf(
                "limit" to listOf("20"),
                "order[number]" to listOf("desc"),
                "page" to listOf("1"),
            ),
        )
        val body = runCatching {
            runBlocking { apiRequest("/api/v1/manga/6glz/chapters", query) }
        }.getOrNull()
        if (body != null) {
            Log.i(LOG_TAG, "health: encrypted API read ok (key=${ComixEnvelope.keyHead()})")
            return
        }
        Log.w(LOG_TAG, "health: encrypted API read failed; attempting repair once")
        if (reader.lastWasCaptcha) {
            Log.i(LOG_TAG, "health: blocked by captcha; leaving repair to the first real read")
            return
        }
        // Same order as apiRequest: a fresh bundle first (retired kid), then harvest.
        runCatching { reader.refreshSigner() }
        val retry = runCatching {
            runBlocking { apiRequest("/api/v1/manga/6glz/chapters", query) }
        }.getOrNull()
        if (retry != null) {
            Log.i(LOG_TAG, "health: repaired by a fresh signer; key=${ComixEnvelope.keyHead()}")
            return
        }
        Log.w(LOG_TAG, "health: still failing; the next read will harvest a keystream")
    }

    /**
     * Recovers the rotating `X-Enc` keystream from the site's own page.
     *
     * The site decrypts its own API responses in JavaScript, so at the moment it calls
     * `pipeThrough(new DecompressionStream(...))` both sides of the XOR are in the page's
     * memory: the raw body it fetched and the post-decrypt deflate stream it is about to
     * inflate. [KEYSTREAM_CAPTURE_HOOK] records both, and `keystream[i] = ct[2+i] xor df[i]`
     * gives the key byte at `(offset + i) mod 1024`.
     *
     * One page only ever exercises one offset, so several titles are walked until every
     * position is covered. A sample that disagrees with an already-seen position is a
     * mispaired capture, not proof the model is wrong — the key is accepted only at
     * 1024/1024 coverage with zero conflicts, exactly the bar the manual recovery used.
     *
     * The result is persisted ([PREF_KEY_HEX]) because the rotation is server-side: the
     * next cold start must not pay for this again.
     */
    private suspend fun recoverKeystream(reason: String): ByteArray? {
        if (recoveringKeystream) return null
        val now = System.currentTimeMillis()
        if (now - lastKeystreamAttemptAt < KEYSTREAM_RETRY_COOLDOWN_MS) {
            Log.d(
                LOG_TAG,
                "keystream: recovery already tried ${(now - lastKeystreamAttemptAt) / 1000}s ago, skipping",
            )
            return null
        }
        recoveringKeystream = true
        lastKeystreamAttemptAt = now
        try {
            val reader = api ?: return null
            Log.w(LOG_TAG, "keystream: recovering after $reason")

            // Browse answers plaintext, so it can still list candidate titles while every
            // encrypted endpoint is unreadable. The home page is the fallback: it fires the
            // same encrypted list requests the titles do.
            // Adjacent titles share adjacent ids, and the response offset is deterministic
            // per request URL, so one browse page only ever exercises one band of the
            // keystream (measured: 8 titles from page 1 -> 822/1024 on 12-14). Walking
            // several pages widens the bands until the cycle is covered.
            val titles = buildList {
                // Persisted so a retry after a restart still explores new titles instead of
                // repeating the same keystream bands.
                val basePage = preferences.getInt(PREF_KEY_SEED_PAGE, 1)
                for (i in 0 until KEYSTREAM_SEED_PAGES) {
                    val page = basePage + i
                    val seed = runCatching {
                        reader.request("/api/v1/manga", "limit=8&page=$page")
                    }.getOrNull() ?: continue
                    runCatching {
                        seed.parseAs<SearchResponse>()?.result?.items.orEmpty()
                            .map { it.toBasicSManga(preferences.posterQuality(), baseUrl).url }
                    }.getOrDefault(emptyList()).let { addAll(it) }
                }
                preferences.edit().putInt(PREF_KEY_SEED_PAGE, basePage + KEYSTREAM_SEED_PAGES).apply()
            }.distinct()
            val targets = titles.ifEmpty {
                Log.w(LOG_TAG, "keystream: no titles from browse, falling back to the home page")
                listOf("/")
            }
            Log.i(LOG_TAG, "keystream: walking ${targets.size} page(s) for ciphertext/plaintext pairs")

            val key = ByteArray(KEYSTREAM_SIZE)
            val seen = BooleanArray(KEYSTREAM_SIZE)
            var conflicts = 0
            var usedPairs = 0
            var firstCt: ByteArray? = null

            fun fold(payloadJson: String) {
                val payload = runCatching { payloadJson.parseAs<KeystreamPayload>() }.getOrNull()
                if (payload == null) {
                    Log.w(LOG_TAG, "keystream: unparsable payload (${payloadJson.take(80)})")
                    return
                }
                for (pair in payload.pairs) {
                    val ct = runCatching { Base64.decode(pair.ct, Base64.DEFAULT) }.getOrNull() ?: continue
                    val df = runCatching { Base64.decode(pair.df, Base64.DEFAULT) }.getOrNull() ?: continue
                    if (ct.size < 4 || ct.size - 2 != df.size) {
                        Log.d(LOG_TAG, "keystream: pair skipped (ct=${ct.size}B df=${df.size}B)")
                        continue
                    }
                    if (firstCt == null) firstCt = ct
                    usedPairs++
                    val offset = ((ct[0].toInt() and 0xff) shl 8) or (ct[1].toInt() and 0xff)
                    for (i in df.indices) {
                        val pos = (offset + i) % KEYSTREAM_SIZE
                        val value = (ct[2 + i].toInt() xor df[i].toInt()).toByte()
                        if (!seen[pos]) {
                            seen[pos] = true
                            key[pos] = value
                        } else if (key[pos] != value) {
                            conflicts++
                        }
                    }
                    Log.d(
                        LOG_TAG,
                        "keystream: pair offset=$offset ct=${ct.size}B df=${df.size}B url=${pair.u.take(110)}",
                    )
                }
            }

            for ((index, path) in targets.withIndex()) {
                // SManga.url is the bare slug ("/abc123-title"); the rendered title page lives
                // under /title/. The home-page fallback is already a full path.
                val fullUrl = when {
                    path == "/" -> baseUrl
                    path.startsWith("http") -> path
                    path.startsWith("/") -> "$baseUrl/title$path"
                    else -> "$baseUrl/title/$path"
                }
                val httpUrl = fullUrl.toHttpUrlOrNull() ?: continue
                val payload = runCatching {
                    runInWebView(
                        url = httpUrl,
                        captureEarly = KEYSTREAM_CAPTURE_HOOK,
                        pageScript = { passPayloadName, _, _ -> keystreamPageScript(passPayloadName) },
                    )
                }.onFailure {
                    Log.w(LOG_TAG, "keystream: page ${index + 1}/${targets.size} failed: ${it.message}")
                }.getOrNull()
                if (payload != null) fold(payload)
                val coverage = seen.count { it }
                Log.i(
                    LOG_TAG,
                    "keystream: after page ${index + 1}/${targets.size} -> $usedPairs pairs, " +
                        "coverage $coverage/$KEYSTREAM_SIZE, conflicts $conflicts",
                )
                if (coverage == KEYSTREAM_SIZE && conflicts == 0) break
            }

            val coverage = seen.count { it }
            // Prove the folded bytes against the very bodies they came from. This works on a
            // partial key too (the first pair's range is always covered), so it separates "the
            // harvest is sound" from "coverage is still incomplete" in one log line.
            val selfCheck = firstCt?.let { ComixEnvelope.decodeWith(it, key) }
            Log.i(
                LOG_TAG,
                "keystream: self-check ${if (selfCheck != null) "ok (${selfCheck.json.length}c)" else "FAILED"} " +
                    "with coverage $coverage/$KEYSTREAM_SIZE, conflicts $conflicts",
            )
            if (coverage != KEYSTREAM_SIZE || conflicts != 0) {
                Log.w(
                    LOG_TAG,
                    "keystream: incomplete (coverage $coverage/$KEYSTREAM_SIZE, conflicts $conflicts), " +
                        "keeping the current key",
                )
                return null
            }
            if (!ComixEnvelope.installKey(key)) return null
            // Deliberately NOT persisted here. The caller verifies the candidate against a
            // live API response first; only a body the reader actually receives can prove
            // that this key belongs to the API traffic.
            Log.i(
                LOG_TAG,
                "keystream: candidate $KEYSTREAM_SIZE bytes from $usedPairs pairs, " +
                    "head=${ComixEnvelope.keyHead()} (awaiting API verification)",
            )
            return key
        } finally {
            recoveringKeystream = false
        }
    }

    private suspend fun mangaListFromApi(url: HttpUrl): MangasPage? {
        val params = url.toParamMap().toMutableMap()
        params.putIfAbsent("limit", listOf("28"))
        val json = apiRequest("/api/v1/manga", canonicalQuery(params)) ?: return null
        val response = runCatching { json.parseAs<SearchResponse>() }.getOrNull() ?: return null
        return MangasPage(
            response.result.items.map { it.toBasicSManga(preferences.posterQuality(), baseUrl) },
            response.result.hasNextPage(),
        )
    }

    private fun Document.extractInitialQueries(): JsonObject {
        val initialData = selectFirst("script#initial-data")?.data()
            ?: throw Exception("Could not find initial data in page")
        return initialData.parseAs<JsonObject>()["queries"] as? JsonObject
            ?: throw Exception("Could not find queries in initial data")
    }

    override suspend fun getLatestUpdates(page: Int): MangasPage {
        val url = baseUrl.toHttpUrl().newBuilder().apply {
            addPathSegment("browse")
            addQueryParameter("order[chapter_updated_at]", "desc")
            addQueryParameter("page", page.toString())
            applyPreferenceFilters()
        }.build()
        return getMangaListFromBrowse(url)
    }

    override suspend fun getSearchMangaList(page: Int, query: String, filters: FilterList): MangasPage {
        val authorIds = filters.firstInstanceOrNull<Filters.AuthorFilter>()?.state
            ?.let { resolveTagIdsForNames("author", it) }
            .orEmpty()
        val artistIds = filters.firstInstanceOrNull<Filters.ArtistFilter>()?.state
            ?.let { resolveTagIdsForNames("artist", it) }
            .orEmpty()
        val tagIds = filters.firstInstanceOrNull<Filters.TagsFilter>()?.state
            ?.let { resolveTagIdsForNames("tag", it) }
            .orEmpty()
        val hasTermSelection = filters.filterIsInstance<Filters.TermFilter>()
            .any { it.hasSelection } || tagIds.isNotEmpty()
        val url = baseUrl.toHttpUrl().newBuilder()
            .addPathSegment("browse")
            .apply {
                filters.filterIsInstance<Filters.UriFilter>()
                    .filterNot { it is Filters.RequiresTermSelection && !hasTermSelection }
                    .forEach {
                        if (it is Filters.QueryAwareFilter) {
                            it.addToUri(this, query)
                        } else {
                            it.addToUri(this)
                        }
                    }

                authorIds.forEach { addQueryParameter("authors[]", it) }
                artistIds.forEach { addQueryParameter("artists[]", it) }
                tagIds.forEach { addQueryParameter("genres_in[]", it) }

                if (query.isNotBlank()) {
                    addQueryParameter("keyword", query)
                }

                addQueryParameter("page", page.toString())
            }.build()

        return getMangaListFromBrowse(url)
    }

    override suspend fun getMangaByUrl(url: HttpUrl): SManga? {
        // A shared link can name any live mirror, not only the one currently selected; the
        // path is what identifies the title. Refusing other mirrors broke old links and
        // deep links every time the site moved domain.
        val host = url.host.removePrefix("www.")
        if (host != baseUrlHost.removePrefix("www.") && host !in MIRROR_HOSTS) return null
        if (url.pathSegments.size < 2 || url.pathSegments[0] != "title") return null

        val mangaSlug = url.pathSegments[1]
        val mangaId = mangaSlug.substringBefore("-").takeIf { it.isNotEmpty() } ?: return null
        val manga = SManga.create().apply {
            this.url = "/$mangaSlug"
            memo = buildJsonObject { put(MANGA_ID_MEMO, mangaId) }
        }
        return fetchMangaUpdate(manga, emptyList(), fetchDetails = true, fetchChapters = false).manga.apply {
            this.url = manga.url
        }
    }

    private fun sourceFilters() = Filters(
        contentRating = preferences.contentRating(),
        selectedTypes = preferences.defaultTypes(),
        selectedDemographics = preferences.defaultDemographics(),
        blockedGenres = preferences.blockedGenres(),
    )

    private fun HttpUrl.Builder.applyPreferenceFilters() {
        sourceFilters().getFilterList()
            .filterIsInstance<Filters.PreferenceFilter>()
            .forEach { it.addToUri(this) }
    }

    private suspend fun resolveTagIdsForNames(type: String, raw: String): List<String> {
        val names = raw.split(',').map { it.trim() }.filter { it.isNotEmpty() }
        return buildList {
            names.forEach { addAll(resolveTagIds(type, it)) }
        }
    }

    private suspend fun resolveTagIds(type: String, name: String): List<String> {
        val cacheKey = "$type\u0000${name.lowercase()}"
        synchronized(tagIdCache) { tagIdCache[cacheKey] }?.let { return it }

        val url = apiUrl.toHttpUrl().newBuilder()
            .addPathSegment("tags")
            .addPathSegment("search")
            .addQueryParameter("type", type)
            .addQueryParameter("q", name)
            .build()

        val ids = runCatching {
            client.get(url).parseAs<TagSearchResponse>().result.map { it.id.toString() }
        }.getOrNull() ?: return emptyList()
        synchronized(tagIdCache) { tagIdCache[cacheKey] = ids }
        return ids
    }

    override suspend fun fetchMangaUpdate(
        manga: SManga,
        chapters: List<SChapter>,
        fetchDetails: Boolean,
        fetchChapters: Boolean,
    ): SMangaUpdate {
        var cachedDocument: Document? = null
        suspend fun getDocument(): Document {
            cachedDocument?.let { return it }
            // WebView navigation instead of OkHttp: the site TLS-fingerprint blocks non-browser clients
            return fetchDocument(getMangaUrl(manga).toHttpUrl()).also { cachedDocument = it }
        }

        // The detail page is also available as JSON, which avoids the WebView entirely. The
        // API object carries every field the Manga DTO reads, so the rendered page is only
        // needed when the API cannot be reached.
        val mangaId = manga.url.removePrefix("/").substringBefore('-')
        var cachedDetail: Manga? = null
        suspend fun getDetail(): Manga? {
            cachedDetail?.let { return it }
            val fromApi = mangaDetailFromApi(mangaId)
            if (fromApi != null) return fromApi.also { cachedDetail = it }
            return getDocument().mangaDetail()
        }

        val deduplicateChapters = preferences.deduplicateChapters()
        val scanlatorBlacklist = preferences.scanlatorBlacklist()
        val blacklistSignature = scanlatorBlacklist.sorted().joinToString(",")
        // List settings live on the newest chapter; browse and search results replace a non-library entry's memo
        val listMemo = chapters.firstOrNull()?.memo?.takeIf { CHAPTER_LIST_DEDUPLICATED_MEMO in it } ?: manga.memo
        val fetchUntilKnown = fetchChapters &&
            preferences.fetchChaptersUntilKnown() &&
            listMemo[CHAPTER_LIST_DEDUPLICATED_MEMO]?.booleanOrNull == deduplicateChapters &&
            listMemo[CHAPTER_LIST_BLACKLIST_MEMO]?.string == blacklistSignature &&
            listMemo[CHAPTER_LIST_COMPLETE_MEMO]?.booleanOrNull != false
        // Always pass the ids we already have: the API is ordered newest-first, so the first
        // page that contains a known id ends the walk. Without this a 500-chapter series
        // re-reads every page on each refresh even when only one page has new chapters.
        val knownIds = if (chapters.isNotEmpty()) chapters.mapNotNull { it.chapterId() } else emptyList()

        val detail = if (fetchDetails || fetchUntilKnown) getDetail() else null
        val updatedManga = detail?.takeIf { fetchDetails }?.let(::parseMangaDetails) ?: manga
        // Skip the chapter list when the site's last chapter upload is older than the last full read of it
        val unchanged = fetchUntilKnown && run {
            val fetchedAt = listMemo[CHAPTER_LIST_FETCHED_AT_MEMO]?.long ?: return@run false
            val uploadedBy = detail?.chapterUpdatedAtFormatted?.let { parseRelativeDate(it, latest = true) } ?: 0L
            uploadedBy in 1..fetchedAt
        }
        val updatedChapters = if (fetchChapters && !unchanged) {
            // Site dates are relative ("2w ago"), so keep the date a chapter was first stored with
            val knownDates = chapters.mapNotNull { chapter ->
                chapter.chapterId()?.let { it to chapter.date_upload }?.takeIf { it.second > 0 }
            }.toMap()
            val mangaSlug = manga.url.removePrefix("/")
            val fetchStartedAt = System.currentTimeMillis()
            val chapterList = getWebViewChapterList(manga, knownIds)
            if (!chapterList.complete && chapters.isEmpty()) {
                throw Exception(chapterList.error ?: "Chapter list is incomplete")
            }
            val fetched = chapterList.chapters.map { it.toSChapter(mangaSlug) }.onEach { chapter ->
                chapter.chapterId()?.let(knownDates::get)?.let { chapter.date_upload = it }
            }
            // An incomplete list keeps the stored chapters, and the next refresh walks the whole list again
            val candidates = if (fetchUntilKnown || !chapterList.complete) fetched + chapters else fetched
            val selected = selectChapters(candidates, deduplicateChapters, scanlatorBlacklist).also {
                // A list can fetch fine and still store nothing — a blacklist or an aggressive
                // dedupe can collapse 100+ rows to zero, and the UI then just says "0 chapters"
                // with no error. Log the funnel so that is diagnosable from logcat.
                Log.i(
                    LOG_TAG,
                    "chapter list funnel: fetched=${fetched.size} known=${chapters.size} " +
                        "candidates=${candidates.size} selected=${it.size} " +
                        "dedupe=$deduplicateChapters blacklist=${scanlatorBlacklist.size}",
                )
                // A returned list that the host stores as zero chapters means the rows share a
                // key the host treats as unique (same url) or carry an unusable number. Print
                // the first rows so that is visible instead of guessed at.
                Log.i(
                    LOG_TAG,
                    "chapter list rows: " + it.take(3).joinToString(" | ") { c ->
                        "n=${c.chapter_number} url=${c.url.takeLast(34)}"
                    },
                )
                if (it.isEmpty() && candidates.isNotEmpty()) {
                    val sample = candidates.take(5).map { c ->
                        "n=${c.chapter_number} scan=${c.scanlator} url=${c.url.takeLast(28)}"
                    }
                    Log.w(LOG_TAG, "chapter list funnel emptied the list; first rows: $sample")
                }
            }.also { selected ->
                selected.firstOrNull()?.apply {
                    memo = buildJsonObject {
                        memo.forEach { (key, value) -> if (key != CHAPTER_LIST_FETCHED_AT_MEMO) put(key, value) }
                        put(CHAPTER_LIST_DEDUPLICATED_MEMO, deduplicateChapters)
                        put(CHAPTER_LIST_BLACKLIST_MEMO, blacklistSignature)
                        put(CHAPTER_LIST_COMPLETE_MEMO, chapterList.complete)
                        if (chapterList.complete) put(CHAPTER_LIST_FETCHED_AT_MEMO, fetchStartedAt)
                    }
                }
            }
            selected
        } else {
            chapters
        }
        return SMangaUpdate(updatedManga, updatedChapters)
    }

    private fun Document.mangaDetail(): Manga = extractInitialQueries()
        .entries.firstOrNull { (key, _) -> key.contains("\"detail\"") }
        ?.value
        ?.parseAs<Manga>()
        ?: throw Exception("Could not find manga detail in queries")

    /**
     * Cover (poster) requests.
     *
     * Covers do not go through [imageRequest] — the library and browse grids fetch
     * `thumbnail_url` with the host app's own image loader, which applies neither our
     * header stripping nor the browser UA. A 403 from the image host therefore showed up
     * as a silent blank tile rather than an error, which is why "missing covers" had no
     * log trail. The resolved URL is logged here instead, at the one point the extension
     * writes it.
     */
    private fun parseMangaDetails(detail: Manga): SManga = detail.toSManga(
        preferences.posterQuality(),
        baseUrl,
        preferences.alternativeNamesInDescription(),
        preferences.scorePosition(),
        preferences.showExtraInfo(),
        preferences.showTagsInGenres(),
    ).also {
        Log.d(LOG_TAG, "poster: ${it.thumbnail_url?.take(100) ?: "<none>"}")
    }

    override fun getMangaUrl(manga: SManga): String = "$baseUrl/title${manga.url}"

    override val supportsRelatedMangas = true

    override suspend fun fetchRelatedMangaList(manga: SManga): List<SManga> {
        val document = fetchDocument(getMangaUrl(manga).toHttpUrl())
        val related = document.extractInitialQueries()
            .entries.firstOrNull { (key, _) -> key.contains("\"recommended\"") }
            ?.value
            ?: return emptyList()

        return related.parseAs<SearchResponse.Items>().items.map {
            it.toBasicSManga(preferences.posterQuality(), baseUrl)
        }
    }

    override fun getChapterUrl(chapter: SChapter) = "$baseUrl/${chapter.url}"

    private fun SChapter.chapterId(): Int? = memo[CHAPTER_ID_MEMO]?.int
        ?: getChapterUrl(this).toHttpUrlOrNull()
            ?.pathSegments
            ?.lastOrNull()
            ?.substringBefore("-chapter-")
            ?.toIntOrNull()

    private suspend fun getWebViewChapterList(
        manga: SManga,
        knownIds: List<Int>,
    ): ChapterList {
        val startedAt = System.currentTimeMillis()
        val mangaId = manga.url.removePrefix("/").substringBefore('-')

        // The API can be paged directly on-device, which is both faster and immune to the
        // session budget. Fall back to driving the site's UI when it cannot be read.
        chapterListFromApi(mangaId, knownIds)?.let { list ->
            // The request count makes the paging efficiency visible: at CHAPTER_PAGE_SIZE
            // a 950-chapter series costs 10 calls, and a regression to a smaller page size
            // shows up here as a proportional jump.
            Log.i(
                LOG_TAG,
                "chapter list: api -> ${list.chapters.size} chapters in ${System.currentTimeMillis() - startedAt}ms" +
                    " (${list.requests} request${if (list.requests == 1) "" else "s"})",
            )
            return list
        }

        Log.i(LOG_TAG, "chapter list: start for $mangaId, ${knownIds.size} known ids")
        // Navigate live and read the rendered rows. Paging is driven by the site's own URL
        // parameter (`?page=N`), which is faster and far more reliable than tapping a pager
        // button that a sticky header can cover. Each page is a fresh document, so the run
        // stops as soon as a known chapter appears or the last page is reached.
        val known = knownIds.toSet()
        val chapters = mutableListOf<Chapter>()
        var complete = false
        var error: String? = null
        var lastPage: Int? = null
        var page = 1
        while (page <= MAX_CHAPTER_PAGES) {
            val url = getMangaUrl(manga).toHttpUrl().newBuilder()
                .setQueryParameter("page", page.toString())
                .build()
            val payload = runInWebView(
                url = url,
                captureEarly = CHAPTER_CAPTURE_HOOK,
                pageScript = { passPayloadName, rejectName, touchName ->
                    """
                    (function () {
                        if (window.__comixChaptersSent) return;
                        if (location.protocol !== 'https:') return;
                        if (window._cf_chl_opt) {
                            ${turnstileTap(touchName)}
                            return;
                        }
                        var title = document.title || '';
                        var text = (document.body && document.body.innerText) || '';
                        if (title.indexOf('Third-party apps are not supported') >= 0 ||
                            text.indexOf("We don't support third-party apps") >= 0) {
                            window.__comixChaptersSent = true;
                            window.$rejectName('third_party_app');
                            return;
                        }
                        if (document.readyState !== 'complete') return;
                        window.__comixChaptersSent = true;
                        (${asset("chapter_list.js")})(window.$passPayloadName);
                    })();
                    """.trimIndent()
                },
            )
            val list = payload.parseAs<ChapterList>()
            chapters += list.chapters
            lastPage = list.lastPage ?: lastPage
            if (list.chapters.any { it.id in known }) {
                complete = true
                break
            }
            if (list.complete || list.chapters.isEmpty()) {
                complete = list.complete
                error = list.error
                break
            }
            if (lastPage != null && page >= lastPage) {
                complete = true
                break
            }
            page++
        }
        val list = ChapterList(chapters, complete, error)
        Log.i(
            LOG_TAG,
            "chapter list: ${list.chapters.size} chapters, complete=${list.complete} in " +
                "${System.currentTimeMillis() - startedAt}ms${list.error?.let { ", error=$it" } ?: ""}",
        )
        return list
    }

    /**
     * Reads a title's detail object from the API on-device. The response carries every field
     * the [Manga] DTO reads (title, alt titles, synopsis, poster, status, authors, artists,
     * genres, tags, demographics, rating, rank, year, links), so the WebView is not needed.
     * Returns null when the API cannot be read, so the caller falls back to the page.
     */
    private suspend fun mangaDetailFromApi(mangaId: String): Manga? {
        if (api == null) {
            Log.w(LOG_TAG, "detail: api client unavailable, using the WebView")
            return null
        }
        throttle.awaitApiSlot()
        val json = apiRequest("/api/v1/manga/$mangaId", "") ?: run {
            Log.w(LOG_TAG, "detail: no response for $mangaId, using the WebView")
            return null
        }
        return runCatching { json.parseAs<Manga>() }
            .onFailure { Log.w(LOG_TAG, "detail: parse failed for $mangaId: ${it.message}") }
            .getOrNull()
    }

    /**
     * Pages the chapter API on-device, stopping at the first known chapter id. Returns null
     * when the API cannot be read, so the caller falls back to the rendered page.
     */
    private suspend fun chapterListFromApi(mangaId: String, knownIds: List<Int>): ChapterList? {
        if (api == null) {
            Log.w(LOG_TAG, "chapter list: api client unavailable, falling back to the WebView")
            return null
        }
        val known = knownIds.toSet()
        val chapters = mutableListOf<Chapter>()
        var complete = true
        var error: String? = null
        var requests = 0
        for (page in 1..MAX_CHAPTER_PAGES) {
            throttle.awaitApiSlot()
            val json = apiRequest(
                "/api/v1/manga/$mangaId/chapters",
                canonicalQuery(
                    mapOf(
                        // 100 is the largest page the endpoint serves. At 20 a 500-chapter
                        // series needed 25 throttled round-trips; at 100 it needs 5.
                        "limit" to listOf(CHAPTER_PAGE_SIZE.toString()),
                        "order[number]" to listOf("desc"),
                        "page" to listOf(page.toString()),
                    ),
                ),
            ) ?: return null
            requests++
            val response = runCatching { json.parseAs<ChapterDetailsResponse>() }.getOrNull()
            if (response == null) {
                complete = false
                error = "Chapter page $page came back in an unknown shape"
                break
            }
            chapters += response.items
            if (response.items.any { it.id in known } || !response.hasNextPage() || response.items.isEmpty()) break
            if (page == MAX_CHAPTER_PAGES) complete = false
        }
        return ChapterList(chapters, complete, error, requests = requests)
    }

    private fun selectChapters(
        allChapters: List<SChapter>,
        shouldDeduplicate: Boolean,
        scanlatorBlacklist: Set<String>,
    ): List<SChapter> {
        val uniqueChapters = allChapters.distinctBy(SChapter::url)
        val filteredChapters = if (scanlatorBlacklist.isEmpty()) {
            uniqueChapters
        } else {
            uniqueChapters.filter { chapter ->
                chapter.scanlator.orEmpty().trim().lowercase() !in scanlatorBlacklist &&
                    chapter.groupId()?.toString() !in scanlatorBlacklist
            }
        }

        val finalChapters = if (shouldDeduplicate) {
            val chapterMap = LinkedHashMap<Float, SChapter>()
            deduplicateChapters(chapterMap, filteredChapters)
            chapterMap.values.toList()
        } else {
            filteredChapters
        }

        return finalChapters.sortedByDescending(SChapter::chapter_number)
    }

    private fun deduplicateChapters(
        chapterMap: LinkedHashMap<Float, SChapter>,
        items: List<SChapter>,
    ) {
        for (ch in items) {
            val key = ch.chapter_number
            val current = chapterMap[key]
            if (current == null) {
                chapterMap[key] = ch
            } else {
                val newIsOfficial = ch.isOfficial()
                val currentIsOfficial = current.isOfficial()
                val newIsOfficialGroup = ch.groupId() == OFFICIAL_GROUP_ID
                val currentIsOfficialGroup = current.groupId() == OFFICIAL_GROUP_ID

                val better = when {
                    newIsOfficial && !currentIsOfficial -> true
                    !newIsOfficial && currentIsOfficial -> false
                    newIsOfficialGroup && !currentIsOfficialGroup -> true
                    !newIsOfficialGroup && currentIsOfficialGroup -> false
                    else -> when {
                        ch.votes() > current.votes() -> true
                        ch.votes() < current.votes() -> false
                        else -> (ch.chapterId() ?: 0) > (current.chapterId() ?: 0)
                    }
                }
                if (better) chapterMap[key] = ch
            }
        }
    }

    private fun SChapter.votes(): Int = memo[CHAPTER_VOTES_MEMO]?.int ?: 0

    private fun SChapter.isOfficial(): Boolean = memo[CHAPTER_OFFICIAL_MEMO]?.booleanOrNull == true

    private fun SChapter.groupId(): Int? = memo[CHAPTER_GROUP_ID_MEMO]?.int

    // Comix image domains block any image requests with Referer/Origin
    override fun imageRequest(page: Page): Request {
        val imageUrl = page.imageUrl ?: return super.imageRequest(page)
        throttle.awaitImageSlot()
        val requestHeaders = headersBuilder()
            .removeAll("Origin")
            .removeAll("Referer")
            .build()
        Log.i(LOG_TAG, "image: page ${page.index} -> ${imageUrl.take(90)}")
        return GET(imageUrl, requestHeaders)
    }

    override suspend fun getPageList(chapter: SChapter): List<Page> {
        val chapterId = chapter.chapterId() ?: throw Exception("Could not find the chapter id")
        val startedAt = System.currentTimeMillis()

        // The page list is read from the API on-device: the signer mints the token and the
        // envelope is decoded by the site's own JavaScript. No WebView, no scrolling, and no
        // page images are fetched to discover the list.
        pageListFromApi(chapterId)?.let { pages ->
            Log.i(LOG_TAG, "reader: api chapter $chapterId -> ${pages.size} pages in ${System.currentTimeMillis() - startedAt}ms")
            return pages
        }

        // Experimental mode never opens a WebView. Without a working signer there is nothing to
        // read, because /api/v1/chapters/{id} always answers with an encrypted envelope and the
        // reader's DOM needs the strip scrolled to expose any image URL.
        if (preferences.experimentalReader()) {
            throw Exception(
                "Experimental reader mode could not read the page list from the comix API. " +
                    "Check the network connection, or switch the reader to Stable to use the WebView.",
            )
        }

        // The pages come from the site's own client, on a live reader page: the same chunk
        // bootstrapping a real browser does, so the site's API routes are always available.
        // The reader renders each page as an <img class="rpage-page__img">, which is what this
        // reads; the underlying API answer is an encrypted envelope only the bundle can open.
        val payload = runInWebView(
            url = getChapterUrl(chapter).toHttpUrl(),
            // The walk below discovers URLs from the images the lazy-loader requests, so this
            // path must never block them.
            blockPageImages = false,
            pageScript = { passPayloadName, rejectName, touchName ->
                """
                (function () {
                    if (window.__comixPagesSent) return;
                    if (location.protocol !== 'https:') return;        // about:blank before the navigation commits
                    if (window._cf_chl_opt) {                          // Cloudflare interstitial still running
                        ${turnstileTap(touchName)}
                        return;
                    }
                    var title = document.title || '';
                    var text = (document.body && document.body.innerText) || '';
                    if (title.indexOf('Third-party apps are not supported') >= 0 ||
                        text.indexOf("We don't support third-party apps") >= 0) {
                        window.__comixPagesSent = true;
                        window.$rejectName('third_party_app');
                        return;
                    }
                    if (document.readyState !== 'complete') return;    // wait for the page to finish loading
                    var images = document.querySelectorAll('img.rpage-page__img');
                    var segments = document.querySelectorAll('.rpage-progress__seg');
                    if (images.length === 0 && segments.length === 0) return;  // the reader is still building its list
                    var total = Math.max(segments.length, document.querySelectorAll('.rpage-page').length);
                    // The reader lazy-loads: it only requests an image once its wrapper has been
                    // near the viewport. Walk the whole strip in viewport-sized steps so every
                    // wrapper is visited, then wait for the list to stop growing.
                    if (!window.__comixPagesScrolled) {
                        window.__comixPagesScrolled = true;
                        window.__comixPagesScrollDone = false;
                        (function () {
                            var doc = document.scrollingElement || document.documentElement;
                            var step = Math.round(innerHeight * 0.8);
                            var pos = 0;
                            var timer = setInterval(function () {
                                pos += step;
                                window.scrollTo(0, pos);
                                doc.scrollTop = pos;
                                if (pos >= doc.scrollHeight) {
                                    clearInterval(timer);
                                    // One more pass: the document grows as images decode
                                    setTimeout(function () {
                                        var end = doc.scrollHeight;
                                        var p = 0;
                                        var again = setInterval(function () {
                                            p += step;
                                            window.scrollTo(0, p);
                                            doc.scrollTop = p;
                                            if (p >= end) {
                                                clearInterval(again);
                                                window.__comixPagesScrollDone = true;
                                            }
                                        }, 110);
                                    }, 800);
                                }
                            }, 110);
                        })();
                        return;
                    }
                    if (!window.__comixPagesScrollDone) return;
                    // Give the last images a moment to decode, then report.
                    if (!window.__comixPagesSettledAt) {
                        window.__comixPagesSettledAt = Date.now();
                        return;
                    }
                    if (Date.now() - window.__comixPagesSettledAt < 2000) return;
                    window.__comixPagesSent = true;
                    var items = [];
                    var wrappers = document.querySelectorAll('.rpage-page');
                    for (var i = 0; i < wrappers.length; i++) {
                        var img = wrappers[i].querySelector('img.rpage-page__img');
                        var src = img && (img.currentSrc || img.src || '');
                        if (!src) continue;
                        var url = new URL(src, location.origin);
                        var isV3 = url.searchParams.has('v3');
                        items.push({ url: src, s: isV3 ? 1 : 0 });
                    }
                    window.$passPayloadName(JSON.stringify({
                        baseUrl: '',
                        items: items,
                        total: total
                    }));
                })();
                """.trimIndent()
            },
        )

        val pages = buildPages(payload.parseAs())
        Log.i(LOG_TAG, "reader: chapter $chapterId -> ${pages.size} pages in ${System.currentTimeMillis() - startedAt}ms")
        return pages
    }

    /**
     * Reads a chapter's page list from the API on-device. The endpoint answers with the whole
     * chapter object, and the page list is its `pages` field — the same shape the site's own
     * mapper reads (`Ls()` in the reader chunk). A bare `{items:[...]}` is also accepted.
     */
    private suspend fun pageListFromApi(chapterId: Int): List<Page>? {
        if (api == null) {
            Log.w(LOG_TAG, "reader: api client is null")
            return null
        }
        throttle.awaitApiSlot()
        val json = apiRequest("/api/v1/chapters/$chapterId", "") ?: run {
            Log.w(
                LOG_TAG,
                "reader: no page list for chapter $chapterId " +
                    "(captcha=${api?.lastWasCaptcha} keyFail=${api?.lastWasKeyFailure})",
            )
            return null
        }
        val response = runCatching { json.parseAs<SidecarChapterResponse>() }
            .onFailure {
                Log.w(
                    LOG_TAG,
                    "reader: page list parse failed chapter=$chapterId (${json.length}c " +
                        "first=${json.take(60).replace('\n', ' ')}): ${it.message}",
                )
            }
            .getOrNull() ?: return null
        val list = response.pageList() ?: run {
            Log.w(
                LOG_TAG,
                "reader: page list shape not recognised (${json.length}c " +
                    "first=${json.take(60).replace('\n', ' ')})",
            )
            return null
        }
        if (list.items.isEmpty()) {
            Log.w(LOG_TAG, "reader: page list is empty for chapter $chapterId")
            return null
        }
        val pages = buildPages(list)
        Log.i(
            LOG_TAG,
            "reader: chapter $chapterId -> ${pages.size} pages (json=${json.length}c, base=${list.baseUrl})",
        )
        Log.d(LOG_TAG, "reader: first page ${pages.firstOrNull()?.imageUrl?.take(140)}")
        return pages
    }

    private fun buildPages(pages: ChapterPages): List<Page> {
        val base = pages.baseUrl.trimEnd('/')
        return pages.items.mapIndexed { index, img ->
            val full = (if (img.url.startsWith("http")) img.url else "$base/${img.url.trimStart('/')}").toHttpUrl()
            // V3 pages need the query flag so the server returns grid-scramble headers.
            val isV3 = img.s == 1 || "v3" in full.queryParameterNames
            val url = full.newBuilder().apply {
                if (isV3 && "v3" !in full.queryParameterNames) {
                    addQueryParameter("v3", null)
                }
                val altHosts = pages.altHosts(full.host, index)
                if (altHosts.isNotEmpty()) fragment(ALT_HOSTS_FRAGMENT + altHosts.joinToString(","))
            }.build().toString()
            Page(index, imageUrl = url)
        }
    }

    override fun getFilterList(data: JsonElement?) = sourceFilters().getFilterList()

    /**
     * Cloudflare wants a human checkbox click when it serves the interactive Turnstile widget;
     * inside a WebView nobody is there to click, so the challenge sits forever. Finds the widget
     * (it can live in the page's shadow DOM) and taps the checkbox with the same touch pipeline
     * the site's own flows use.
     */
    private fun turnstileTap(touchName: String) = """
        (function () {
            function find(root, depth) {
                if (depth > 6) return null;
                var frames = root.querySelectorAll('iframe');
                for (var i = 0; i < frames.length; i++) {
                    var src = frames[i].src || '';
                    if (src.indexOf('challenges.cloudflare.com') >= 0 || src.indexOf('turnstile') >= 0) return frames[i];
                }
                var all = root.querySelectorAll('*');
                for (var j = 0; j < all.length; j++) {
                    if (all[j].shadowRoot) {
                        var nested = find(all[j].shadowRoot, depth + 1);
                        if (nested) return nested;
                    }
                }
                return null;
            }
            var frame = find(document, 0);
            var sig = 'iframes=' + document.querySelectorAll('iframe').length +
                ' widget=' + (frame ? Math.round(frame.getBoundingClientRect().width) + 'x' + Math.round(frame.getBoundingClientRect().height) : 'none');
            if (window.__comixTapSig !== sig) {
                window.__comixTapSig = sig;
                window.__comixLog('[cfTap] ' + sig);
            }
            if (!frame) return;
            var rect = frame.getBoundingClientRect();
            if (rect.width < 50 || rect.height < 24) return;    // widget hidden or still loading
            window.__comixCfClicks = (window.__comixCfClicks || 0) + 1;
            if (window.__comixCfClicks > 8) return;             // give up after a few tries
            var x = Math.round(rect.left + Math.min(32, rect.width / 2));
            var y = Math.round(rect.top + rect.height / 2);
            window.__comixLog('[cfTap] try ' + window.__comixCfClicks + ' at ' + x + ',' + y);
            setTimeout(function () { window.$touchName([x, y]); }, 600 * window.__comixCfClicks);
        })();
    """.trimIndent()

    /**
     * Fetches a page by navigating the WebView to [url] — the device's real browser fingerprint
     * (TLS, client hints, cookies), which the site's WAF expects — and returns the DOM once the
     * server-rendered `initial-data` script is present.
     */
    private suspend fun fetchDocument(url: HttpUrl): Document {
        val html = runInWebView(
            url = url,
            pageScript = { passPayloadName, rejectName, touchName ->
                """
                (function () {
                    if (window.__comixDocSent) return;
                    if (location.protocol !== 'https:') return;        // about:blank before the navigation commits
                    if (window._cf_chl_opt) {                          // Cloudflare interstitial still running
                        ${turnstileTap(touchName)}
                        return;
                    }
                    if (document.readyState !== 'complete') return;    // wait for the page to finish loading
                    // The site's own refusal page is a final answer, not a slow load: report it
                    // now instead of waiting out the idle timeout.
                    var title = document.title || '';
                    var text = (document.body && document.body.innerText) || '';
                    if (title.indexOf('Third-party apps are not supported') >= 0 ||
                        text.indexOf("We don't support third-party apps") >= 0) {
                        window.__comixDocSent = true;
                        window.$rejectName('third_party_app');
                        return;
                    }
                    window.__comixDocSent = true;
                    window.$passPayloadName(document.documentElement.outerHTML);
                })();
                """.trimIndent()
            },
        )
        val document = Jsoup.parse(html, url.toString())
        Log.i(
            LOG_TAG,
            "document: ${url.encodedPath} -> ${html.length} chars, " +
                "initial-data=${document.selectFirst("script#initial-data") != null}, title=${document.title().take(80)}",
        )
        if (ComixBlockDetector.isThirdPartyDocument(document.title(), document.body().text())) {
            throw Exception(THIRD_PARTY_APP_MESSAGE)
        }
        return document
    }

    @OptIn(NativeWebViewApi::class)
    private suspend fun runInWebView(
        document: Document? = null,
        url: HttpUrl? = null,
        isDataRequest: ((HttpUrl) -> Boolean)? = null,
        buildScript: ((passPayloadName: String) -> String)? = null,
        captureEarly: String? = null,
        blockPageImages: Boolean = false,
        pageScript: (passPayloadName: String, rejectName: String, touchName: String) -> String = { _, _, _ -> "" },
    ): String = webViewMutex.withLock {
        runInWebViewLocked(document, url, isDataRequest, buildScript, captureEarly, blockPageImages, pageScript)
    }

    /**
     * One WebView run at a time.
     *
     * Latest and Popular are fetched together, and two concurrent runs from one address each
     * start their own Cloudflare challenge. The second one invalidates the first's clearance,
     * so both fail — which looks like "the site is broken" rather than "two runs collided".
     * Serialising also keeps the visible challenge window from stacking two dialogs.
     */
    private val webViewMutex = Mutex()

    // Whether the challenge window is currently revealed. Runs are serialised by the mutex
    // above, so one field is enough; the state bridge reads and writes it from a WebView
    // background thread, hence volatile.
    @Volatile
    private var lastChallengeVisible = false

    @OptIn(NativeWebViewApi::class)
    private suspend fun runInWebViewLocked(
        document: Document? = null,
        url: HttpUrl? = null,
        isDataRequest: ((HttpUrl) -> Boolean)? = null,
        buildScript: ((passPayloadName: String) -> String)? = null,
        captureEarly: String? = null,
        blockPageImages: Boolean = false,
        pageScript: (passPayloadName: String, rejectName: String, touchName: String) -> String = { _, _, _ -> "" },
    ): String {
        require((document == null) != (url == null)) { "Provide either a document or a url" }
        val waitSeconds = if (isDataRequest != null) DATA_REQUEST_WAIT_SECONDS else WEBVIEW_TIMEOUT_SECONDS
        // A visible challenge window is waiting on a person, so give them time to act instead
        // of tearing the page down after a minute.
        uaMigrationDone
        val showChallengeWindow = preferences.showChallengeWindow()
        val maxSessionNanos = when {
            isDataRequest != null -> null
            showChallengeWindow -> MAX_VISIBLE_CHALLENGE_WAIT_SECONDS.seconds.inWholeNanoseconds
            else -> MAX_DOCUMENT_WAIT_SECONDS.seconds.inWholeNanoseconds
        }
        // The idle deadline is only extended by Cloudflare traffic, so a challenge that goes
        // quiet (the widget waiting on a human, or a slow Turnstile retry) trips the 120 s idle
        // timeout before the 300 s challenge budget is ever reached. Match the idle window to
        // the challenge budget whenever the window is visible.
        val effectiveWaitSeconds = if (showChallengeWindow && isDataRequest == null) {
            MAX_VISIBLE_CHALLENGE_WAIT_SECONDS
        } else {
            waitSeconds
        }
        val sessionStartNanos = System.nanoTime()
        val timeoutDeadline = AtomicLong(sessionStartNanos + effectiveWaitSeconds.seconds.inWholeNanoseconds)
        val dataRequests = AtomicInteger()
        val (bridgeName, errorBridgeName, passPayloadName, rejectName) = List(4) { randomName() }
        val (touchBridgeName, touchName) = List(2) { randomName() }
        val logBridgeName = randomName()
        val logName = randomName()
        val stateBridgeName = randomName()
        val stateName = randomName()
        // The last page state the status script reported, so a timeout can name the real
        // cause instead of always blaming Cloudflare.
        val lastState = AtomicReference<PageState?>(null)
        Log.i(LOG_TAG, "webview: start ${url ?: document?.location()} (idle wait ${effectiveWaitSeconds}s)")
        // Cloudflare only clears its challenge while the page is attached to a window: detached,
        // Chromium reports the page hidden and the verification loop never finishes. A transparent,
        // non-touchable overlay gives the page a real window without showing anything.
        val overlay = AtomicReference<Dialog?>(null)
        // The view is exposed only once by withNativeWebView, but the state bridge needs it on
        // every tick to show or hide the window as the challenge comes and goes.
        val webViewRef = AtomicReference<android.webkit.WebView?>(null)
        return try {
            runWebView(timeout = Duration.INFINITE) {
                // No UA override: the device's own WebView user agent + client hints are the one
                // fingerprint the WAF consistently scores as genuine
                // Turnstile loads widget assets as images; blocking them can stall the challenge
                blockImages = false

                val emptyResponse = WebResourceResponse("text/plain", "utf-8", Buffer().inputStream())
                interceptRequest { request ->
                    // blob:/data:/about: must pass through untouched: Cloudflare's proof-of-work runs in a
                    // worker built from a blob URL, and an empty response there stalls the challenge forever
                    val rawUrl = request.url
                    if (rawUrl != null && rawUrl.scheme != "http" && rawUrl.scheme != "https") {
                        Log.i(LOG_TAG, "pass-through: ${rawUrl.toString().take(120)}")
                        return@interceptRequest null
                    }
                    val requestUrl = rawUrl?.toString()?.toHttpUrlOrNull()
                        ?: return@interceptRequest null
                    if (requestUrl.host == "challenges.cloudflare.com" || "/cdn-cgi/" in requestUrl.encodedPath) {
                        Log.i(LOG_TAG, "cf: ${request.method} $requestUrl")
                    }
                    if ("/api/" in requestUrl.encodedPath) {
                        Log.i(LOG_TAG, "api: ${request.method} $requestUrl")
                    }
                    if (UNUSED_SITE_PATHS.any(requestUrl.encodedPath::startsWith)) return@interceptRequest emptyResponse
                    // The solver's own request for this path reads the site's page
                    val isFrameLoad = request.requestHeaders["Accept"].orEmpty().contains("text/html")
                    if (isFrameLoad) Log.i(LOG_TAG, "navigating: $requestUrl")
                    if (requestUrl.encodedPath == WAF_CHALLENGE_PATH && isFrameLoad &&
                        requestUrl.queryParameter("__cf_chl_rt_tk") == null
                    ) {
                        if (!preferences.solveCaptchas()) {
                            Log.w(LOG_TAG, "site captcha hit, \"Solve captchas\" off -> rejecting")
                            reject(Exception("Open in WebView to solve the captcha, or turn on \"Solve captchas\" in extension settings"))
                            return@interceptRequest emptyResponse
                        }
                        val page = "<script>(${asset("solve_captcha.js")})(parent.$rejectName)</script>"
                        Log.i(LOG_TAG, "serving captcha solver page")
                        return@interceptRequest WebResourceResponse("text/html", "utf-8", page.byteInputStream())
                    }
                    val isData = isDataRequest?.invoke(requestUrl) == true
                    if (isData) Log.i(LOG_TAG, "data request #${dataRequests.incrementAndGet()}: $requestUrl")
                    if (requestUrl.isChapterListRequest()) chapterListPacer.waitForSlot()
                    // Cloudflare's challenge machine is alive while its traffic flows, so let that
                    // traffic extend the idle window: the challenge needs time to run its retries
                    if (isData || requestUrl.encodedPath.startsWith(WAF_PATH) ||
                        requestUrl.encodedPath.startsWith("/cdn-cgi/") ||
                        requestUrl.host.endsWith(".challenges.cloudflare.com")
                    ) {
                        Log.d(LOG_TAG, "idle deadline reset: $requestUrl")
                        timeoutDeadline.set(System.nanoTime() + effectiveWaitSeconds.seconds.inWholeNanoseconds)
                    }
                    // Experimental mode captures the page list from the site's client, so the
                    // reader's <img> elements are never read and their bytes are pure waste.
                    // Turnstile assets come from challenges.cloudflare.com, a different branch,
                    // so the challenge is unaffected. Only block images, never the API.
                    if (blockPageImages && isImageHost(requestUrl.host) &&
                        !requestUrl.encodedPath.startsWith("/api/")
                    ) {
                        Log.d(LOG_TAG, "image skipped: $requestUrl")
                        return@interceptRequest emptyResponse
                    }
                    val allowed = requestUrl.host == baseUrlHost ||
                        requestUrl.host.endsWith(".$baseUrlHost") ||
                        MIRROR_HOSTS.any { requestUrl.host == it || requestUrl.host.endsWith(".$it") } ||
                        requestUrl.host == "challenges.cloudflare.com" ||
                        // hagen.* serves the challenge's computation binary — blocking it stalls Turnstile forever
                        requestUrl.host.endsWith(".challenges.cloudflare.com") ||
                        // The reader page renders each page as an <img> from a rotating image CDN
                        // (static.comix.to and per-page <label>.<random>.site hosts). The page list
                        // is read from those elements, so blocking them leaves the reader empty.
                        isImageHost(requestUrl.host)
                    if (allowed) {
                        null
                    } else {
                        Log.i(LOG_TAG, "blocked: $requestUrl")
                        emptyResponse
                    }
                }

                jsBridge(bridgeName) {
                    Log.i(LOG_TAG, "payload ${it.length} chars")
                    dismissOverlay(overlay)
                    resolve(it)
                }
                jsBridge(errorBridgeName) {
                    Log.w(LOG_TAG, "rejected: $it")
                    dismissOverlay(overlay)
                    reject(Exception(it))
                }
                jsBridge(logBridgeName) { Log.i(LOG_TAG, "js: $it") }
                jsBridge(stateBridgeName) { raw ->
                    val state = runCatching { raw.parseAs<PageState>() }.getOrNull()
                    if (state != null) {
                        lastState.set(state)
                        // Show the window only while a challenge is actually on screen. Attaching
                        // it visible up front made every browse and search flash the page even
                        // though those runs never see a challenge.
                        setChallengeVisible(overlay, webViewRef, state.challenge, force = state.reveal)
                    }
                }
                val pageOrigin = document?.location()?.toHttpUrl()?.run { "$scheme://$host" }
                    ?: url!!.run { "$scheme://$host" }
                webMessageBridge(touchBridgeName, setOf(pageOrigin)) { message ->
                    val points = message.split(',').mapNotNull { it.toFloatOrNull() }
                    when (points.size) {
                        2 -> tap(points[0], points[1])
                        4 -> swipe(points[0], points[1], points[2], points[3])
                        else -> throw Exception("Bad touch from the page: $message")
                    }
                }
                // Turnstile renders in a cross-origin frame the top document cannot see or tap.
                // Inject a relay into EVERY frame (including challenges.cloudflare.com): the
                // frame that actually holds the widget reports its screen rect to the host,
                // which taps it through the same touch pipeline. If the blind tap does not
                // clear the challenge in ~8s, the overlay is force-shown so a human can finish
                // it (option 1 fallback).
                val frameRelayName = randomName()
                webMessageBridge(frameRelayName, setOf("*")) { message ->
                    val parts = message.split(':')
                    if (parts.size == 5 && parts[0] == "tap") {
                        val pts = parts.drop(1).mapNotNull { it.toFloatOrNull() }
                        if (pts.size == 4) {
                            Log.i(LOG_TAG, "cfTap: frame relay at ${pts[0]},${pts[1]} ${pts[2]}x${pts[3]}")
                            tap(pts[0] + minOf(28f, pts[2] / 2f), pts[1] + pts[3] / 2f)
                        }
                    }
                }
                injectAtDocumentStart(
                    """
                    (function () {
                        if (window !== window.top) {
                            var sent = 0;
                            function relay() {
                                var el = null;
                                var cands = document.querySelectorAll('input[type=checkbox], [role=checkbox], label, button');
                                for (var i = 0; i < cands.length; i++) {
                                    var r = cands[i].getBoundingClientRect();
                                    if (r.width >= 12 && r.height >= 12) { el = cands[i]; break; }
                                }
                                if (!el) return;
                                var r = el.getBoundingClientRect();
                                var x = r.left + Math.min(28, r.width / 2), y = r.top + r.height / 2;
                                var ox = 0, oy = 0, w = window;
                                try { while (w !== window.top && w.frameElement) { var fr = w.frameElement.getBoundingClientRect(); ox += fr.left; oy += fr.top; w = w.parent; } } catch (e) {}
                                sent++;
                                if (sent <= 4) try { window.$frameRelayName.postMessage('tap:' + Math.round(x + ox) + ':' + Math.round(y + oy) + ':' + Math.round(r.width) + ':' + Math.round(r.height)); } catch (e) {}
                            }
                            setInterval(relay, 900);
                        }
                    })();
                    """.trimIndent(),
                    setOf("*"),
                )
                // Refuse the site's first-tap ad window
                withNativeWebView { webView ->
                    webView.settings.setSupportMultipleWindows(true)
                    // Android denies third-party cookies to WebView by default, while Chrome allows
                    // them. Turnstile runs in a cross-origin frame and needs its cookies to finish
                    // verification, so with the default the widget sits at "Verifying..." forever
                    // even though the same device passes in Chrome.
                    CookieManager.getInstance().setAcceptThirdPartyCookies(webView, true)
                    // The stock WebView UA contains a "wv" token that Cloudflare scores as an
                    // embedded browser. Dropping just that token leaves a string identical to the
                    // Chrome build the WebView is based on, which is what passes on this device.
                    if (preferences.stripWebViewUa()) {
                        val plainUa = webView.settings.userAgentString.replace("; wv", "")
                        webView.settings.userAgentString = plainUa
                    }
                    if (overlay.get() == null) {
                        runCatching {
                            val dialog = Dialog(topActivity(), android.R.style.Theme_Translucent_NoTitleBar)
                            // Always attach hidden. The state bridge flips it visible the moment
                            // the page actually shows a challenge, so browse and search no longer
                            // flash the page for a challenge that never appears.
                            val showToUser = preferences.showChallengeWindow()
                            webView.setAlpha(0f)
                            webViewRef.set(webView)
                            // Remember the UA even after this WebView is gone: the WAF cookie
                            // it earns is bound to it, and the API client must echo it.
                            runCatching { rememberedWebViewUa = webView.settings.userAgentString }
                            dialog.setContentView(webView)
                            dialog.window?.apply {
                                setLayout(MATCH_PARENT, MATCH_PARENT)
                                setBackgroundDrawable(ColorDrawable(Color.TRANSPARENT))
                                addFlags(
                                    WindowManager.LayoutParams.FLAG_NOT_TOUCHABLE or
                                        WindowManager.LayoutParams.FLAG_NOT_FOCUSABLE or
                                        WindowManager.LayoutParams.FLAG_NOT_TOUCH_MODAL,
                                )
                            }
                            // A back-press dismisses the dialog without going through
                            // dismissOverlay, which would leave the reference pointing at a dead
                            // window that can never be shown again.
                            dialog.setOnDismissListener {
                                if (overlay.compareAndSet(dialog, null)) {
                                    Log.i(LOG_TAG, "overlay: dismissed by the user")
                                }
                            }
                            dialog.show()
                            overlay.set(dialog)
                            Log.i(LOG_TAG, "overlay: attached (hidden until a challenge appears, enabled=$showToUser)")
                        }.onFailure {
                            Log.w(LOG_TAG, "overlay: failed ${it.message} (run continues without a window)")
                        }
                    }
                    // No UA override. Cloudflare binds cf_clearance to the exact user agent that
                    // solved the challenge, and the clearance in this jar was solved by the
                    // WebView's own UA (via "Open in WebView"). Forcing the source header's UA
                    // here makes the cookie present but rejected, which is the fresh-challenge
                    // loop this extension used to get stuck in.
                    Log.i(LOG_TAG, "ua: webview=${webView.settings.userAgentString}")
                    // What the shared cookie jar actually holds for the site
                    runCatching {
                        val cookies = CookieManager.getInstance().getCookie(baseUrl).orEmpty()
                        Log.i(LOG_TAG, "cookie: ${cookies.split(';').map { it.substringBefore('=').trim() }}")
                        // Presence and size only: the WAF cookie is a credential and logcat is
                        // shared. The old full-value dump was also usually empty here, because
                        // it ran before the challenge had set anything.
                        val waf = cookies.split(';').map { it.trim() }
                            .firstOrNull { it.startsWith("waf_pass=") }
                        Log.i(
                            LOG_TAG,
                            "cookie: waf_pass=${waf != null} len=${waf?.length ?: 0} " +
                                "cf_clearance=${cookies.contains("cf_clearance=")} total=${cookies.length}",
                        )
                    }.onFailure { Log.w(LOG_TAG, "cookie: read failed ${it.message}") }
                }

                val captureScript = buildScript?.invoke(passPayloadName)
                val bootstrapScript = """
                window.$passPayloadName = payload => window.$bridgeName.post(payload);
                window.$rejectName = message => window.$errorBridgeName.post(message);
                window.$touchName = points => window.$touchBridgeName.postMessage(points.join(","));
                window.$logName = message => window.$logBridgeName.post(String(message).slice(0, 400));
                window.$stateName = message => window.$stateBridgeName.post(message);
                window.__comixLog = window.$logName;
                ${pageScript(passPayloadName, rejectName, touchName)}
                """.trimIndent()
                // One line per document state change, so the log shows the challenge -> page transitions
                val statusScript = """
                (() => {
                    const title = document.title || '';
                    const body = (document.body && document.body.innerText) || '';
                    const challenge = !!window._cf_chl_opt || title.indexOf('Just a moment') >= 0;
                    const thirdParty = title.indexOf('Third-party apps are not supported') >= 0 ||
                        body.indexOf("We don't support third-party apps") >= 0;
                    const s = document.readyState + ' vis=' + document.visibilityState + ' focus=' + document.hasFocus() +
                        ' cf=' + challenge + ' thirdParty=' + thirdParty +
                        ' page=' + (!!document.querySelector('link[rel="modulepreload"], script#initial-data')) +
                        ' title=' + title.slice(0, 60) + ' url=' + location.href;
                    if (s !== window.__comixStatus) {
                        window.__comixStatus = s;
                        window.$logName && window.$logName('[state] ' + s);
                        window.$stateName && window.$stateName.post(JSON.stringify({
                            challenge: challenge,
                            thirdParty: thirdParty,
                            title: title.slice(0, 120),
                            url: location.href
                        }));
                    }
                    if (challenge) {
                        // Blind-tap fallback: if the challenge has been on screen for ~8s with
                        // no clear (the cross-origin frame relay may be blocked), reveal the
                        // window so a human can finish it instead of timing out unseen.
                        window.__comixChallengeSince = window.__comixChallengeSince || Date.now();
                        if (!window.__comixRevealRequested && Date.now() - window.__comixChallengeSince > 8000) {
                            window.__comixRevealRequested = true;
                            window.$logName && window.$logName('[cfTap] blind tap did not clear; revealing window');
                            window.$stateName && window.$stateName.post(JSON.stringify({ reveal: true }));
                        }
                    } else {
                        window.__comixChallengeSince = 0;
                        window.__comixRevealRequested = false;
                    }
                })()
                """.trimIndent()
                if (url != null) {
                    // Navigating to a live page: bridges can't be prepended to the HTML, so evaluate
                    // them on every lifecycle event instead
                    onPageStarted {
                        evaluateJs(bootstrapScript)
                        // Hooks that must see the page's very first requests go in here, before
                        // the site's own scripts run.
                        captureEarly?.let { evaluateJs(it) }
                    }
                    onPageFinished { pageUrl ->
                        Log.i(LOG_TAG, "page finished: $pageUrl")
                        evaluateJs(bootstrapScript)
                        captureEarly?.let { evaluateJs(it) }
                    }
                }
                if (captureScript != null) {
                    onPageStarted { evaluateJs(captureScript) }
                    onPageFinished { evaluateJs(captureScript) }
                }
                val pollTicks = AtomicInteger()
                poll(SCRIPT_RETRY_INTERVAL_MS.milliseconds) {
                    val now = System.nanoTime()
                    if (pollTicks.incrementAndGet() % 100 == 0) {
                        Log.i(LOG_TAG, "poll: alive ${pollTicks.get() / 10}s, deadline in ${(timeoutDeadline.get() - now) / 1_000_000_000}s")
                    }
                    val challengeExpired = maxSessionNanos != null && now - sessionStartNanos >= maxSessionNanos
                    if (challengeExpired || now >= timeoutDeadline.get()) {
                        // Only claim a challenge when the page actually showed one. The old
                        // message blamed Cloudflare for every timeout, which is how a spent
                        // session's "third_party_app" answer got reported as "needs a human".
                        val state = lastState.get()
                        val message = when {
                            state?.challenge == true ->
                                "Cloudflare needs a human here. Open this in WebView once (manga menu -> WebView), wait for the page, then retry"
                            state?.thirdParty == true -> THIRD_PARTY_APP_MESSAGE
                            isDataRequest == null -> "Timed out waiting for WebView"
                            dataRequests.get() == 0 -> "Site never requested the data"
                            else -> "Nothing read from ${dataRequests.get()} site requests"
                        }
                        Log.w(LOG_TAG, "timeout: $message")
                        dismissOverlay(overlay)
                        reject(Exception(message))
                    } else {
                        if (url != null) {
                            evaluateJs(bootstrapScript)
                            evaluateJs(statusScript)
                        }
                        if (captureScript != null) evaluateJs(captureScript)
                    }
                }

                if (url != null) {
                    Log.i(LOG_TAG, "loading: $url")
                    loadUrl(url.toString())
                } else {
                    // After the site's own head scripts
                    Log.i(LOG_TAG, "loading captured document: ${document!!.location()}")
                    val html = document!!.clone().apply {
                        head().appendElement("script").append(bootstrapScript)
                    }.outerHtml()
                    loadData(document.location(), html)
                }
            }
        } finally {
            dismissOverlay(overlay)
        }
    }

    /**
     * Shows or hides the challenge window as the page reports a challenge.
     *
     * The state bridge runs on a WebView background thread, so every view and window operation
     * is posted to the main looper. The preference stays the master switch: with it off the
     * window is never revealed, and a challenge is reported as an error instead.
     */
    private fun setChallengeVisible(
        overlay: AtomicReference<Dialog?>,
        webViewRef: AtomicReference<android.webkit.WebView?>,
        challenge: Boolean,
        force: Boolean = false,
    ) {
        val dialog = overlay.get() ?: return
        val webView = webViewRef.get() ?: return
        // `force` is the fallback: the blind tap failed to clear the challenge, so reveal the
        // window for a human even if the preference is off (a hidden challenge would only time out).
        val reveal = challenge && (force || preferences.showChallengeWindow())
        if (reveal == lastChallengeVisible) return
        lastChallengeVisible = reveal
        val apply = Runnable {
            runCatching {
                if (reveal) {
                    webView.alpha = 1f
                    dialog.window?.clearFlags(
                        WindowManager.LayoutParams.FLAG_NOT_TOUCHABLE or
                            WindowManager.LayoutParams.FLAG_NOT_FOCUSABLE or
                            WindowManager.LayoutParams.FLAG_NOT_TOUCH_MODAL,
                    )
                } else {
                    webView.alpha = 0f
                    dialog.window?.addFlags(
                        WindowManager.LayoutParams.FLAG_NOT_TOUCHABLE or
                            WindowManager.LayoutParams.FLAG_NOT_FOCUSABLE or
                            WindowManager.LayoutParams.FLAG_NOT_TOUCH_MODAL,
                    )
                }
                Log.i(LOG_TAG, "overlay: ${if (reveal) "shown for a challenge" else "hidden (challenge cleared)"}")
            }.onFailure { Log.w(LOG_TAG, "overlay: visibility change failed ${it.message}") }
        }
        if (Looper.myLooper() == Looper.getMainLooper()) apply.run() else Handler(Looper.getMainLooper()).post(apply)
    }

    /** Removes the overlay window, if any, before the run's WebView is destroyed. */
    private fun dismissOverlay(overlay: AtomicReference<Dialog?>) {
        lastChallengeVisible = false
        val dialog = overlay.getAndSet(null) ?: return
        val dismiss = Runnable {
            runCatching {
                (dialog.window?.decorView as? android.view.ViewGroup)?.removeAllViews()
                if (dialog.isShowing) dialog.dismiss()
            }
        }
        if (Looper.myLooper() == Looper.getMainLooper()) {
            dismiss.run()
        } else {
            Handler(Looper.getMainLooper()).post(dismiss)
        }
    }

    private fun randomName() = (1..(10..20).random())
        .map { (('a'..'z') + ('A'..'Z')).random() }
        .joinToString("")

    private fun asset(name: String) = javaClass.getResource("/assets/$name")!!.readText()

    private fun HttpUrl.isChapterListRequest(): Boolean = pathSegments.size == 5 &&
        pathSegments[0] == "api" &&
        pathSegments[1] == "v1" &&
        pathSegments[2] == "manga" &&
        pathSegments[4] == "chapters"

    /** The browse/search list call: `/api/v1/manga?...` with no path segment after `manga`. */
    private fun HttpUrl.isBrowseListRequest(): Boolean = pathSegments.size == 3 &&
        pathSegments[0] == "api" &&
        pathSegments[1] == "v1" &&
        pathSegments[2] == "manga"

    override fun setupPreferenceScreen(screen: PreferenceScreen) {
        EditTextPreference(screen.context).apply {
            key = PREF_SIDECAR_URL
            title = "Comix-proxy sidecar URL"
            summary = "Optional. Base URL of a comix-proxy instance (e.g. http://192.168.1.10:9191). " +
                "The site's API needs a signed token only its own bundle can mint, so a sidecar is " +
                "the reliable way to get browse/search/chapter data once a session is spent. " +
                "Leave empty to use the on-device WebView only. Current: %s"
            dialogTitle = "Sidecar URL"
            setDefaultValue("")
        }.let(screen::addPreference)

        EditTextPreference(screen.context).apply {
            key = PREF_SIGNER_MANIFEST
            title = "Remote signer manifest (advanced)"
            summary = "Optional. URL of a signer-pipeline manifest.json, e.g. " +
                "https://yourserver/signer/manifest.json. When reachable, the tested signer it " +
                "publishes is used instead of resolving the site's current bundle, so signer " +
                "rotations need no APK update. The sha256 is verified and any failure falls back " +
                "to the on-device bundle. Restart the app after changing."
            dialogTitle = "Signer manifest URL"
            setDefaultValue("")
        }.let(screen::addPreference)

        EditTextPreference(screen.context).apply {
            key = PREF_PROXY_LIST
            title = "Proxy list"
            summary = "Optional. One proxy per line (host:port, http://user:pass@host:port, " +
                "socks5://host:port). Used for image and API traffic only; failed proxies are " +
                "skipped for 5 minutes. The WebView stays direct because Cloudflare binds its " +
                "clearance to the IP that solved it."
            dialogTitle = "Proxies, one per line"
            setDefaultValue("")
        }.let(screen::addPreference)

        EditTextPreference(screen.context).apply {
            key = PREF_BULK_DELAY_MS
            title = "Bulk download delay (ms)"
            summary = "Minimum gap between API calls during bulk downloads. Higher is gentler " +
                "on the site's per-session budget. Current: %s ms."
            dialogTitle = "Delay in milliseconds"
            setDefaultValue(DEFAULT_BULK_DELAY_MS)
        }.let(screen::addPreference)

        ListPreference(screen.context).apply {
            key = PREF_READER_MODE
            title = "Reader page list"
            summary = "Experimental: read the page list through the comix-proxy sidecar, with no " +
                "WebView and no page images downloaded. Requires the sidecar URL below; without it " +
                "this mode reports an error. Stable: open the reader in a WebView and scroll the " +
                "strip, which fetches every page image. Current: %s."
            entryValues = arrayOf(READER_MODE_EXPERIMENTAL, READER_MODE_STABLE)
            entries = arrayOf("Experimental (sidecar, no WebView)", "Stable (WebView + scroll)")
            setDefaultValue(READER_MODE_STABLE)
        }.let(screen::addPreference)

        SwitchPreferenceCompat(screen.context).apply {
            key = PREF_SHOW_CHALLENGE_WINDOW
            title = "Show the challenge window"
            summary = "When Cloudflare asks for a human, show the page so you can tick the box. " +
                "The clearance is stored in this app, so it only has to be done once per IP " +
                "change. Off: the window stays invisible and a challenge is reported as an error."
            setDefaultValue(false)
        }.let(screen::addPreference)

        SwitchPreferenceCompat(screen.context).apply {
            key = PREF_STRIP_WEBVIEW_UA
            title = "Use a plain Chrome user agent in the challenge window"
            summary = "The WebView user agent carries a \"wv\" token that Cloudflare scores as an " +
                "embedded browser and refuses to clear, which leaves the challenge window stuck on " +
                "\"Verifying...\" forever. This sends the same string without \"wv\". Note that " +
                "spoofing it can be worse: Cloudflare then runs a silent check with no checkbox to tap."
            setDefaultValue(false)
        }.let(screen::addPreference)

        SwitchPreferenceCompat(screen.context).apply {
            key = PREF_SOLVE_CAPTCHA
            title = "Solve captchas"
            summary = "Required: the site gates its manga and chapter endpoints behind a " +
                "captcha. When the API asks for one, the extension runs a hidden WebView pass " +
                "to solve it, then retries. Turn this off only to debug."
            setDefaultValue(true)
        }.let(screen::addPreference)

        SwitchPreferenceCompat(screen.context).apply {
            key = PREF_FETCH_CHAPTERS_UNTIL_KNOWN
            title = "Faster chapter list fetching"
            summary = "Enabled: Uses fewer requests, but may miss newly added older chapters " +
                "(e.g. chapter 5.5 when the latest known chapter is 150).\n\n" +
                "Disabled: Finds older chapter additions, but fetching large chapter lists is slower."
            setDefaultValue(true)
        }.let(screen::addPreference)

        ListPreference(screen.context).apply {
            key = PREF_POSTER_QUALITY
            title = "Thumbnail Quality"
            summary = "Change the quality of the thumbnail. Current: %s."
            entryValues = arrayOf("small", "medium", "large")
            entries = arrayOf("Small", "Medium", "Large")
            setDefaultValue("large")
        }.let(screen::addPreference)

        ListPreference(screen.context).apply {
            key = PREF_CONTENT_RATING
            title = "Content rating"
            summary = "Maximum content rating shown in popular, latest, and search " +
                "results. The Content rating filter in search overrides this. " +
                "Current: %s."
            entries = arrayOf("Show all", "Safe only", "Up to Suggestive", "Up to Erotica", "Up to Pornographic")
            entryValues = arrayOf("", "safe", "suggestive", "erotica", "pornographic")
            setDefaultValue(DEFAULT_CONTENT_RATING)
        }.let(screen::addPreference)

        MultiSelectListPreference(screen.context).apply {
            key = PREF_DEFAULT_TYPES
            title = "Default types"
            summary = "Types to include in popular, latest, and search results. " +
                "The Type filter in search overrides this."
            entries = Filters.getTypes().map { it.first }.toTypedArray()
            entryValues = Filters.getTypes().map { it.second }.toTypedArray()
            setDefaultValue(Filters.getTypes().map { it.second }.toSet())
        }.let(screen::addPreference)

        MultiSelectListPreference(screen.context).apply {
            key = PREF_DEFAULT_DEMOGRAPHICS
            title = "Default demographics"
            summary = "Demographics to include in popular, latest, and search " +
                "results. The Demographic filter in search overrides this."
            entries = Filters.getDemographics().map { it.first }.toTypedArray()
            entryValues = Filters.getDemographics().map { it.second }.toTypedArray()
            setDefaultValue(Filters.getDemographics().map { it.second }.toSet())
        }.let(screen::addPreference)

        MultiSelectListPreference(screen.context).apply {
            key = PREF_BLOCKED_GENRES
            title = "Blocked genres"
            summary = "Genres always excluded from results. The search filter " +
                "can still include a blocked genre as a one-off override."
            entries = Filters.getGenres().map { it.first }.toTypedArray()
            entryValues = Filters.getGenres().map { it.second }.toTypedArray()
            setDefaultValue(emptySet<String>())
        }.let(screen::addPreference)

        SwitchPreferenceCompat(screen.context).apply {
            key = DEDUPLICATE_CHAPTERS
            title = "Deduplicate Chapters"
            summary = "Remove duplicate chapters from the chapter list.\n" +
                "Official chapters (Comix-marked) are preferred, followed by the highest-voted or most recent.\n" +
                "Warning: It can be slow on large lists."
            setDefaultValue(false)
        }.let(screen::addPreference)

        EditTextPreference(screen.context).apply {
            key = PREF_SCANLATOR_BLACKLIST
            title = "Scanlator Blacklist"
            summary = "Filter out chapters from specific groups. Comma-separated list of group names or group IDs (e.g., 'Violet Scans, 307')."
            dialogTitle = "Exclude groups"
            setDefaultValue("")
        }.let(screen::addPreference)

        SwitchPreferenceCompat(screen.context).apply {
            key = ALTERNATIVE_NAMES_IN_DESCRIPTION
            title = "Show Alternative Names in Description"
            setDefaultValue(false)
        }.let(screen::addPreference)

        SwitchPreferenceCompat(screen.context).apply {
            key = PREF_SHOW_EXTRA_INFO
            title = "Show extra info in description"
            summary = "Append publication year, language, content rating, rank, " +
                "ratings count, follower count, and tracker links to the manga description."
            setDefaultValue(true)
        }.let(screen::addPreference)

        SwitchPreferenceCompat(screen.context).apply {
            key = PREF_SHOW_TAGS_IN_GENRES
            title = "Show tags in genre chips"
            summary = "Include the site's narrative tag list (e.g. Demons, " +
                "Vampires, Time Travel) alongside the curated genres in the " +
                "manga details. Off by default — the curated set matches what " +
                "the site itself shows on the page."
            setDefaultValue(false)
        }.let(screen::addPreference)

        ListPreference(screen.context).apply {
            key = PREF_SCORE_POSITION
            title = "Score display position"
            summary = "%s"
            entries = arrayOf("Top of description", "Bottom of description", "Don't show")
            entryValues = arrayOf("top", "bottom", "none")
            setDefaultValue("top")
        }.let(screen::addPreference)
    }

    private fun SharedPreferences.posterQuality() = getString(PREF_POSTER_QUALITY, "large")

    private fun SharedPreferences.deduplicateChapters() = getBoolean(DEDUPLICATE_CHAPTERS, false)

    private fun SharedPreferences.fetchChaptersUntilKnown() = getBoolean(PREF_FETCH_CHAPTERS_UNTIL_KNOWN, true)

    private fun SharedPreferences.scanlatorBlacklist(): Set<String> = getString(PREF_SCANLATOR_BLACKLIST, "")
        ?.split(",")
        ?.map { it.trim().lowercase() }
        ?.filter { it.isNotEmpty() }
        ?.toSet() ?: emptySet()

    private fun SharedPreferences.solveCaptchas() = getBoolean(PREF_SOLVE_CAPTCHA, true)

    private fun SharedPreferences.showChallengeWindow() = getBoolean(PREF_SHOW_CHALLENGE_WINDOW, false)

    /** True when the page list is captured from the site's client instead of the DOM. */
    private fun SharedPreferences.experimentalReader() = getString(PREF_READER_MODE, READER_MODE_STABLE) == READER_MODE_EXPERIMENTAL

    private fun SharedPreferences.stripWebViewUa() = getBoolean(PREF_STRIP_WEBVIEW_UA, false)

    private fun SharedPreferences.alternativeNamesInDescription() = getBoolean(ALTERNATIVE_NAMES_IN_DESCRIPTION, false)

    private fun SharedPreferences.scorePosition() = getString(PREF_SCORE_POSITION, "top") ?: "top"

    private fun SharedPreferences.showExtraInfo() = getBoolean(PREF_SHOW_EXTRA_INFO, true)

    private fun SharedPreferences.showTagsInGenres() = getBoolean(PREF_SHOW_TAGS_IN_GENRES, false)

    private fun SharedPreferences.defaultTypes(): Set<String> {
        val all = Filters.getTypes().map { it.second }.toSet()
        return getStringSet(PREF_DEFAULT_TYPES, all) ?: all
    }

    private fun SharedPreferences.defaultDemographics(): Set<String> {
        val all = Filters.getDemographics().map { it.second }.toSet()
        return getStringSet(PREF_DEFAULT_DEMOGRAPHICS, all) ?: all
    }

    private fun SharedPreferences.blockedGenres(): Set<String> = getStringSet(PREF_BLOCKED_GENRES, emptySet()) ?: emptySet()

    private fun SharedPreferences.sidecarUrl(): String? = getString(PREF_SIDECAR_URL, null)
        ?.trim()
        ?.takeIf { it.isNotEmpty() }

    private fun SharedPreferences.signerManifestUrl(): String? = getString(PREF_SIGNER_MANIFEST, null)
        ?.trim()
        ?.takeIf { it.isNotEmpty() }

    private fun SharedPreferences.proxyList(): List<String> = getString(PREF_PROXY_LIST, "")
        ?.split('\n')
        ?.map { it.trim() }
        ?.filter { it.isNotEmpty() && !it.startsWith("#") }
        .orEmpty()

    private fun SharedPreferences.bulkDownloadDelayMs(): Long = getString(PREF_BULK_DELAY_MS, DEFAULT_BULK_DELAY_MS)
        ?.toLongOrNull()
        ?.coerceIn(0, 60_000)
        ?: DEFAULT_BULK_DELAY_MS.toLong()

    // The legacy "Hide NSFW" boolean still exists in some users' preferences;
    // map it to a sensible default until they pick a value explicitly.
    private fun SharedPreferences.contentRating(): String {
        if (contains(PREF_CONTENT_RATING)) {
            return getString(PREF_CONTENT_RATING, DEFAULT_CONTENT_RATING) ?: DEFAULT_CONTENT_RATING
        }
        if (contains(LEGACY_HIDE_NSFW_PREF) && !getBoolean(LEGACY_HIDE_NSFW_PREF, true)) {
            return ""
        }
        return DEFAULT_CONTENT_RATING
    }

    companion object {
        private const val PREF_POSTER_QUALITY = "pref_poster_quality"
        private const val PREF_CONTENT_RATING = "pref_content_rating"
        private const val PREF_DEFAULT_TYPES = "pref_default_types"
        private const val PREF_DEFAULT_DEMOGRAPHICS = "pref_default_demographics"
        private const val PREF_BLOCKED_GENRES = "pref_blocked_genres"
        private const val LEGACY_HIDE_NSFW_PREF = "nsfw_pref"
        private const val DEDUPLICATE_CHAPTERS = "pref_deduplicate_chapters"
        private const val PREF_FETCH_CHAPTERS_UNTIL_KNOWN = "pref_fetch_chapters_until_known"
        private const val PREF_SCANLATOR_BLACKLIST = "pref_scanlator_blacklist"
        private const val ALTERNATIVE_NAMES_IN_DESCRIPTION = "pref_alt_names_in_description"
        private const val PREF_SHOW_EXTRA_INFO = "pref_show_extra_info"
        private const val PREF_SHOW_TAGS_IN_GENRES = "pref_show_tags_in_genres"
        private const val PREF_SCORE_POSITION = "pref_score_position"
        private const val PREF_SOLVE_CAPTCHA = "pref_solve_captcha"
        private const val PREF_SHOW_CHALLENGE_WINDOW = "pref_show_challenge_window"
        private const val PREF_READER_MODE = "pref_reader_mode"
        private const val READER_MODE_EXPERIMENTAL = "experimental"
        private const val READER_MODE_STABLE = "stable"
        private const val PREF_STRIP_WEBVIEW_UA = "pref_strip_webview_ua"
        private const val PREF_UA_MIGRATED = "pref_ua_migrated"
        private const val PREF_SIDECAR_URL = "pref_sidecar_url"
        private const val PREF_SIGNER_MANIFEST = "pref_signer_manifest"
        private const val PREF_PROXY_LIST = "pref_proxy_list"
        private const val PREF_BULK_DELAY_MS = "pref_bulk_delay_ms"

        // Last WebView UA seen. waf_pass is bound to it, so it must survive a process restart
        // even if probing the live WebView fails.
        private const val PREF_LAST_WEBVIEW_UA = "pref_last_webview_ua"
        private const val DEFAULT_BULK_DELAY_MS = "1500"

        // The last X-Enc keystream recovered on-device (hex, 1024 bytes). Written by
        // recoverKeystream so a rotation survives restarts without a new APK.
        private const val PREF_KEY_HEX = "pref_keystream_hex"

        // First browse page the next keystream recovery walks. Advanced past the sampled
        // pages so retries explore different titles (and keystream bands).
        private const val PREF_KEY_SEED_PAGE = "pref_keystream_seed_page"

        // Reported when the site answers with its application-level block. This is not a
        // Cloudflare challenge and retrying it does not help; the fix is a fresh session or
        // the sidecar. The host is deliberately not named: it moves.
        private const val THIRD_PARTY_APP_MESSAGE =
            "The site is refusing third-party apps for this session. " +
                "Open the site in WebView once (manga menu -> WebView) to get a fresh session, " +
                "or configure the comix-proxy sidecar in extension settings."

        private const val DEFAULT_CONTENT_RATING = "suggestive"
        private const val WEBVIEW_TIMEOUT_SECONDS = 120L
        private const val DATA_REQUEST_WAIT_SECONDS = 30L
        private const val SCRIPT_RETRY_INTERVAL_MS = 100L
        private const val MAX_CHAPTER_PAGES = 1000
        private const val CHAPTER_PAGE_SIZE = 100
        private const val CAPTCHA_ATTEMPTS = 3

        // The X-Enc keystream is a fixed cycle; one full cycle is 1024 bytes.
        private const val KEYSTREAM_SIZE = 1024

        // Browse pages walked for keystream samples. One page's titles cover only one band
        // of the cycle, so several are needed to fill 1024/1024.
        private const val KEYSTREAM_SEED_PAGES = 4

        // Do not start another WebView recovery pass for this long after one began. A failed
        // recovery (challenge page, no pairs) would otherwise retry on every API call.
        private const val KEYSTREAM_RETRY_COOLDOWN_MS = 90_000L

        // The startup health check runs at most once per 5 minutes per process.
        private const val SELF_CHECK_COOLDOWN_MS = 5 * 60_000L

        // Debug tracing: adb logcat -s ComixExt (all WebView activity + page JS messages)
        private const val MAX_DOCUMENT_WAIT_SECONDS = 60L
        private const val MAX_VISIBLE_CHALLENGE_WAIT_SECONDS = 300L
        private const val LOG_TAG = "ComixExt"
        private val chapterListPacer = RequestPacer(minGapMs = 2500, maxGapMs = 5000)
        private const val OFFICIAL_GROUP_ID = 10702
        private const val TAG_ID_CACHE_SIZE = 50
        private val SCRAMBLE_PATH_FALLBACK_REGEX = Regex("/(?:i5|s?i+)/")
        private val SERVER_ERROR_CODES = setOf(502, 503, 522, 523)
        private const val ALT_HOSTS_FRAGMENT = "alt="

        // Suffixes of the rotating per-page image hosts. The label in front of the suffix varies
        // per page and per deploy, so only the suffix is stable.
        private val IMAGE_HOST_SUFFIXES = listOf(".site")

        // Mirror hosts a page can land on, or carry cookies for, while a domain move is in
        // progress. build.gradle.kts is the canonical list (it drives the source picker and
        // the runtime baseUrl); this one only decides which hosts the WebView may load and
        // whose stale session cookies get cleared. Kept as one list so the next domain move
        // is a single edit here plus build.gradle, not a hunt through separate clients.
        private val MIRROR_HOSTS = listOf("comix.li", "comix.st", "comix.ws", "comix.to")

        // Installed on every page start while recovering the keystream. The site decrypts its
        // own X-Enc responses in JS, so the moment it pipes the XORed bytes into
        // DecompressionStream both halves of the pair exist in memory. XHR and fetch are
        // wrapped because the site has used either for these calls; a miss is silent.
        private val KEYSTREAM_CAPTURE_HOOK = """
            (function () {
                if (window.__comixKs) return;
                var KS = window.__comixKs = { ct: [], df: [], since: Date.now(), done: false };
                function log(m) { try { window.__comixLog && window.__comixLog(m); } catch (e) {} }
                function b64(u8) {
                    var s = '';
                    for (var i = 0; i < u8.length; i += 0x8000) {
                        s += String.fromCharCode.apply(null, u8.subarray(i, i + 0x8000));
                    }
                    return btoa(s);
                }
                function pushCt(buf, url) {
                    try {
                        var u8 = new Uint8Array(buf);
                        if (u8.length > 2) {
                            KS.ct.push({ u: String(url || ''), d: b64(u8) });
                            log('ks: ct ' + u8.length + 'B');
                        }
                    } catch (e) { log('ks: ct encode failed'); }
                }
                var xo = XMLHttpRequest.prototype.open;
                var xs = XMLHttpRequest.prototype.send;
                XMLHttpRequest.prototype.open = function (method, url) {
                    this.__comixKsUrl = String(url || '');
                    return xo.apply(this, arguments);
                };
                XMLHttpRequest.prototype.send = function () {
                    var self = this;
                    this.addEventListener('load', function () {
                        try {
                            if ((self.getResponseHeader('X-Enc') || '') === '') return;
                            if (self.responseType === 'arraybuffer' && self.response) {
                                pushCt(self.response, self.__comixKsUrl);
                            }
                        } catch (e) {}
                    });
                    return xs.apply(this, arguments);
                };
                var of = window.fetch;
                window.fetch = function (input, init) {
                    var url = typeof input === 'string' ? input : (input && input.url) || '';
                    var p = of.apply(this, arguments);
                    try {
                        p.then(function (res) {
                            try {
                                if (!res || !res.headers) return;
                                if ((res.headers.get('X-Enc') || '') === '') return;
                                res.clone().arrayBuffer().then(function (b) {
                                    pushCt(b, url);
                                }).catch(function () {});
                            } catch (e) {}
                        }).catch(function () {});
                    } catch (e) {}
                    return p;
                };
                var op = ReadableStream.prototype.pipeThrough;
                ReadableStream.prototype.pipeThrough = function (transform, options) {
                    try {
                        if (transform instanceof DecompressionStream) {
                            var parts = this.tee();
                            (function (stream) {
                                var reader = stream.getReader();
                                var chunks = [];
                                function pump() {
                                    reader.read().then(function (r) {
                                        if (r.done) {
                                            var n = 0;
                                            for (var i = 0; i < chunks.length; i++) n += chunks[i].length;
                                            var all = new Uint8Array(n), o = 0;
                                            for (var j = 0; j < chunks.length; j++) {
                                                all.set(chunks[j], o);
                                                o += chunks[j].length;
                                            }
                                            KS.df.push({ d: b64(all) });
                                            log('ks: df ' + all.length + 'B');
                                        } else {
                                            chunks.push(new Uint8Array(r.value));
                                            pump();
                                        }
                                    }).catch(function () {});
                                }
                                pump();
                            })(parts[0]);
                            return op.call(parts[1], transform, options);
                        }
                    } catch (e) {}
                    return op.apply(this, arguments);
                };
            })();
        """.trimIndent()

        // Runs on every poll tick. Waits until the captured pair count has been stable for
        // one tick (so a second in-flight response is not cut off), then hands the pairs to
        // Kotlin. With no pair at all it gives up after the grace period instead of making
        // the caller wait out the whole WebView timeout.
        private fun keystreamPageScript(passPayloadName: String): String = """
            (function () {
                var K = window.__comixKs;
                if (!K || K.done) return;
                var n = Math.min(K.ct.length, K.df.length);
                if (n > 0 && K.stableAt === n) {
                    K.done = true;
                    window.$passPayloadName(JSON.stringify({
                        pairs: K.ct.slice(0, n).map(function (c, i) { return { ct: c.d, df: K.df[i].d, u: c.u }; })
                    }));
                    return;
                }
                K.stableAt = n;
                if (n === 0 && Date.now() - K.since > 12000) {
                    K.done = true;
                    window.$passPayloadName('{"pairs":[]}');
                }
            })();
        """.trimIndent()

        // Installed on every page start so the title page's own chapter request is captured
        // before the site's scripts can fire it. Responses are queued for chapter_list.js.
        private val CHAPTER_CAPTURE_HOOK = """
            (function () {
                if (window.__comixChapterCapture) return;
                window.__comixChapterCapture = true;
                window.__comixChapterResponses = [];
                window.__comixChapterWaiters = [];
                var originalOpen = XMLHttpRequest.prototype.open;
                var originalSend = XMLHttpRequest.prototype.send;
                XMLHttpRequest.prototype.open = function (method, url) {
                    this.__comixUrl = String(url || '');
                    return originalOpen.apply(this, arguments);
                };
                XMLHttpRequest.prototype.send = function () {
                    var url = this.__comixUrl || '';
                    if (url.indexOf('/chapters') >= 0) {
                        var self = this;
                        this.addEventListener('load', function () {
                            try {
                                var body = JSON.parse(self.responseText);
                                var waiters = window.__comixChapterWaiters;
                                window.__comixChapterWaiters = [];
                                if (waiters.length) {
                                    waiters.forEach(function (w) { w(body); });
                                } else {
                                    window.__comixChapterResponses.push(body);
                                }
                            } catch (e) {}
                        });
                    }
                    return originalSend.apply(this, arguments);
                };
            })();
        """.trimIndent()

        // Site requests in the WebView that the extension has no use for: error reports, comments, upload images
        private val UNUSED_SITE_PATHS = listOf("/api/v1/client-errors", "/api/v1/threads/", "/assets/uploads/")

        // Site's captcha page, shown when the API answers 403 captcha_required
        private const val WAF_CHALLENGE_PATH = "/@waf/challenge"

        // Site's captcha endpoints, which also keep a WebView run alive while the solver works
        private const val WAF_PATH = "/@waf/"
    }
}

/**
 * One ciphertext/plaintext pair captured inside the WebView during keystream recovery.
 *
 * [ct] is the raw response body: a 2-byte big-endian offset followed by the XORed payload.
 * [df] is the post-decrypt deflate stream the site was about to inflate — exactly what the
 * XOR must produce, so `ct[2+i] xor df[i]` is the key byte at `(offset + i) mod 1024`.
 */
@kotlinx.serialization.Serializable
private data class KeystreamPair(val ct: String = "", val df: String = "", val u: String = "")

@kotlinx.serialization.Serializable
private data class KeystreamPayload(val pairs: List<KeystreamPair> = emptyList())

private fun ByteArray.toHex(): String = joinToString("") { "%02x".format(it) }
