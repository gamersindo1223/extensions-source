package eu.kanade.tachiyomi.extension.en.comix

import android.util.Log
import app.cash.quickjs.QuickJs
import kotlinx.serialization.builtins.serializer
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.contentOrNull
import kotlinx.serialization.json.intOrNull
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import okhttp3.HttpUrl.Companion.toHttpUrlOrNull
import okhttp3.OkHttpClient
import okhttp3.Request
import java.io.File
import java.security.MessageDigest

/**
 * Mints comix.to API tokens on the device, without a sidecar.
 *
 * The site signs every `/api/v1/...` call with `_=<kid>.<16 base64url chars>`, a pure
 * function of the path and its params. The signer is plain JavaScript inside the
 * `apicore-<build>-<hash>.js` chunk, held as a module-local `$j` that is not exported.
 *
 * QuickJS has no ES module support, so the chunk is flattened into a classic script
 * before evaluation:
 *
 *  - the single `import{...}from"./runtime.js"` is removed, and the runtime helper's
 *    exports are bound to the *import aliases* the chunk uses. Binding the helper's own
 *    export names instead would clobber the chunk's local `function n()`, which the
 *    anti-tamper loop at the top of the file depends on.
 *  - the trailing `export{...}` is removed and `$j` is assigned to a global.
 *
 * All shape resolution happens inside JavaScript and comes back as JSON, because the
 * QuickJS bridge only marshals primitives cleanly.
 *
 * The chunk is re-fetched whenever the site redeploys: a stale bundle answers
 * `403 key_retired`, which is the signal to drop the cache and pull again.
 */
internal class ComixSigner(
    private val client: OkHttpClient,
    private val cacheDir: File,
    /**
     * The installed WebView's own User-Agent.
     *
     * The site's WAF binds `waf_pass` to the UA that earned it, so every request that touches
     * the site — including these bundle-chunk downloads — has to present the same string.
     * Sending a hardcoded UA while the cookie was earned by a newer Chrome is an instant 403.
     */
    private val userAgent: String? = null,
    initialBaseUrl: String,
    /**
     * Optional `signer-pipeline` manifest URL.
     *
     * When set and reachable, the published, pre-tested signer artifact is used instead of
     * resolving the site's current bundle locally. That lets signer changes ship without a
     * new APK. Empty means the on-device path only. Any remote failure falls back to it, so
     * a publisher outage can never take signing down.
     */
    initialManifestUrl: String? = null,
) {
    /**
     * The host the bundle is pulled from.
     *
     * Deliberately a variable, not a constant. The site retires domains (`comix.to` is dead)
     * and the source switches mirrors at runtime, so the signer has to follow whatever host
     * the source is actually talking to. Hardcoding it is what made the bundle fetch ask the
     * retired host, get a redirect/notice page back and die with "no build hash".
     */
    @Volatile
    var baseUrl: String = initialBaseUrl.trimEnd('/')
        set(value) {
            field = value.trimEnd('/')
        }

    /** Signer-pipeline manifest, or null when the on-device bundle path should be used. */
    private val manifestUrl: String? = initialManifestUrl?.trim()?.takeIf { it.isNotEmpty() }

    /** Cache for the remote artifact; separate from the site-bundle cache. */
    private val remoteDir = File(cacheDir, "remote")

    /**
     * Set when the current remote artifact looks wrong (token rejected). The rest of this
     * process uses the site's own bundle instead, which is the only way out if the publisher
     * shipped a stale artifact without bumping its version. A fresh process tries remote again.
     */
    @Volatile
    private var remoteDisabled = false

    /** True while the active bundle came from the publisher, so freshness checks are skipped. */
    @Volatile
    private var bundleIsRemote = false

    /**
     * Returns the WAF cookies the WebView currently holds.
     *
     * The bundle fetch needs these for the same reason the API calls do: the site now
     * answers `/` with a Turnstile "Security check" page unless the request carries
     * `waf_pass`. Without it [fetchBundle] follows the redirect, finds no
     * `assets/build/<hash>` and dies with "no build hash" — so no token is ever minted
     * and reading fails everywhere.
     */
    var wafCookieProvider: (() -> String?)? = null

    /**
     * True when the last bundle fetch was answered with the WAF challenge instead of the
     * app shell. Lets the caller tell "blocked by a captcha" (solve once, then retry) from
     * a genuine network or parse failure (fall back).
     */
    @Volatile
    var lastFetchBlockedByChallenge: Boolean = false
        private set
    private class Bundle(
        val script: String,
        val kid: String,
        /**
         * How a token is produced.
         *
         * `PLAIN` — the signer is a plain function in `apicore` and [sign] names it.
         * `VM` — the signer is inside the bytecode VM in `secure-*`; it is reached through
         * the VM's published state object and [sign] names the member to call.
         */
        val mode: Mode,
        /** Function name for PLAIN, member name for VM. */
        val sign: String,
        /** Every non-signer function; the real decryptor is pinned on first use. */
        val decryptCandidates: List<String>,
    ) {
        @Volatile
        var decrypt: String? = null

        /**
         * The site build hash this bundle was pulled from.
         *
         * A cached bundle outlives a deploy. Signing with its retired kid makes the server
         * answer with a body the current keystream cannot open — indistinguishable from a key
         * rotation — so this is compared with the live build before the cache is trusted.
         * Empty means a cache written before the field existed.
         */
        @Volatile
        var build: String = ""

        /**
         * The hashed `main-*.js` filename the bundle was resolved from.
         *
         * The build hash can stay the same while the chunks are re-deployed (the signing kid
         * rotates in place), so the chunk filename is the finer freshness signal: it changes
         * whenever the deploy regenerates the assets.
         */
        @Volatile
        var fingerprint: String = ""

        enum class Mode { PLAIN, VM }
    }

    @Volatile
    private var bundle: Bundle? = null

    private val lock = Any()

    /** Returns the `_` token for a request path and its canonical (sorted) query. */
    fun sign(path: String, query: String): String? {
        val loaded = ensureBundle() ?: return null
        // The signed string is the API path with `/api/v1` removed but the leading slash
        // kept (`/chapters/123`), plus `?` and the query when there is one.
        val bare = path.removePrefix("/api/v1")
        val target = if (query.isEmpty()) bare else "$bare?$query"
        val token = withEngine(loaded) { engine ->
            when (loaded.mode) {
                Bundle.Mode.PLAIN ->
                    engine.evaluate("__COMIX_SIGN[${quote(loaded.sign)}](${quote(target)})") as? String
                // The VM's signer is `k(pathWithQuery, true)`. The boolean is not optional in
                // effect: calling it with one argument produced a token the API rejected with
                // `invalid_token`, and passing a bare query string instead of the whole
                // `path?query` produced a different (also rejected) value. The second argument
                // is what selects the "sign a request path" branch.
                //
                // The resolver runs first, in this same engine: engines are per-call (QuickJS
                // does not reset its stack between evaluate() calls), so the table handle the
                // resolve pass stored does not survive into a later call. Resolving inline
                // costs one extra pass and is the only correct option here.
                Bundle.Mode.VM ->
                    engine.evaluate(
                        "(__COMIX_VM_RESOLVE(), " +
                            "globalThis.__COMIX_VM_SIGN[${quote(loaded.sign)}](${quote(target)}, true))",
                    ) as? String
            }
        }
        // The kid (`<kid>~<sig>`) identifies which signing epoch minted the token. If the
        // envelope key is bound to the signing epoch, this number has to match the kid the
        // site's own browser uses, so it is worth having in logcat next to every request.
        // Logged at debug: one line per API call flooded the buffer during a library
        // refresh and pushed out the lines that explain a failure.
        if (token != null) {
            Log.d(LOG_TAG, "signer: minted kid=${token.substringBefore('~').take(16)} len=${token.length} $target")
        } else {
            Log.w(LOG_TAG, "signer: minted no token for $target")
        }
        return token
    }

    /**
     * Pulls and caches the bundle ahead of the first request.
     *
     * The bundle fetch is three HTTP calls plus a resolution pass; doing it here moves that
     * cost off the first chapter-list read, which is what the user waits on. It does NOT
     * keep an engine alive — see [withEngine] for why engines are per-call. Safe to call
     * from any thread and safe to call more than once.
     */
    fun warmUp() {
        val cached = ensureBundle()
        // A publisher-supplied artifact is pre-tested and versioned by the pipeline; the
        // site-build comparison below only applies to locally resolved bundles.
        if (cached != null && !bundleIsRemote) checkBuildFreshness(cached)
    }

    /**
     * Re-pulls the bundle when the site's build hash has moved since it was cached.
     *
     * Failure leaves the cache alone: a WAF challenge page has no build hash, and treating
     * that as "stale" would throw away a working bundle over a transient block.
     */
    private fun checkBuildFreshness(cached: Bundle) {
        val live = try {
            val home = httpGet("$baseUrl/", "text/html") ?: return
            val build = BUILD_REGEX.find(home)?.groupValues?.get(1) ?: return
            build to (MAIN_REGEX.find(home)?.value.orEmpty())
        } catch (t: Throwable) {
            Log.w(LOG_TAG, "signer: freshness check failed: ${t.message}")
            return
        }
        val liveBuild = live.first
        val liveMain = live.second
        if (cached.build.isEmpty() || cached.fingerprint.isEmpty()) {
            // Cache written before the fields existed: its signing epoch is unknown, and a
            // re-pull is cheaper than carrying it until the first request fails.
            Log.i(LOG_TAG, "signer: cached bundle has no build/fingerprint, re-pulling")
            invalidate()
            ensureBundle()
            return
        }
        if (liveBuild != cached.build || (liveMain.isNotEmpty() && liveMain != cached.fingerprint)) {
            Log.w(
                LOG_TAG,
                "signer: bundle moved (build ${cached.build}->$liveBuild, " +
                    "main ${cached.fingerprint}->$liveMain), re-pulling",
            )
            invalidate()
            ensureBundle()
        } else {
            Log.i(LOG_TAG, "signer: cached bundle is current (build $liveBuild, main $liveMain, kid=${cached.kid})")
        }
    }

    /**
     * Decodes a `{"e":"..."}` envelope into the plaintext payload.
     *
     * The decryptor cannot be identified by name or by position: the signer object also
     * holds a base64 encoder and decoder, and all four are renamed every deploy. It is
     * therefore probed on a real envelope and pinned once one returns an object.
     */
    fun decode(envelope: String): String? {
        val loaded = ensureBundle() ?: return null
        val plain = withEngine(loaded) { engine ->
            val literal = quote(envelope)

            loaded.decrypt?.let { name ->
                val pinned = engine.evaluate("__COMIX_DECODE(${quote(name)}, $literal)")
                if (pinned is String) return@withEngine pinned
            }

            val candidates = loaded.decryptCandidates.joinToString(",") { quote(it) }
            val found = engine.evaluate("__COMIX_FIND_DECODER([$candidates], $literal)") as? String
                ?: return@withEngine null
            val parsed = Json.parseToJsonElement(found).jsonObject
            val name = parsed.getValue("name").jsonPrimitive.content
            loaded.decrypt = name
            Log.i(LOG_TAG, "signer: decryptor is $name")
            parsed.getValue("data").jsonPrimitive.content
        } ?: return null

        // The decryptor yields the WHOLE response body: {"status":"ok","result":{...}}.
        // The site's own interceptor unwraps `.result` before its callers see it, and the
        // DTOs expect the unwrapped shape (a chapter object with `pages`, or {items,meta}).
        // Skipping this makes the parse "succeed" against the wrong shape and return null,
        // which surfaces as "page list shape not recognised".
        return unwrapResult(plain)
    }

    /** Returns `result` when the payload is a `{status, result}` wrapper, else the input. */
    private fun unwrapResult(json: String): String = runCatching {
        val obj = Json.parseToJsonElement(json).jsonObject
        val result = obj["result"]
        if (obj["status"] != null && result != null) result.toString() else json
    }.getOrDefault(json)

    /** Drops the cached bundle so the next call pulls a fresh one. */
    fun invalidate() {
        synchronized(lock) {
            bundle = null
            remoteDisabled = true
            runCatching { cacheDir.deleteRecursively() }
        }
    }

    /**
     * Re-pulls the bundle while keeping the current one if the fetch fails.
     *
     * [invalidate] is for a confirmed rotation; this is for a suspected one (a 403 challenge,
     * a maybe-stale kid). Clearing the cache first meant a Cloudflare interstitial at startup
     * deleted the last working bundle and left the signer dead until a restart.
     */
    fun refresh() {
        val fresh = synchronized(lock) {
            // Keep the old bundle in place until a new one actually resolves.
            val candidate = runCatching { fetchBundle() }.getOrNull()
            if (candidate != null) bundle = candidate
            candidate != null
        }
        if (fresh) {
            Log.i(LOG_TAG, "signer: refreshed (kid=${bundle?.kid})")
        } else {
            Log.w(LOG_TAG, "signer: refresh failed; keeping the existing bundle (kid=${bundle?.kid})")
        }
    }

    // --- bundle lifecycle ---------------------------------------------------

    private fun ensureBundle(): Bundle? = bundle ?: synchronized(lock) {
        bundle ?: loadBundle().also { bundle = it }
    }

    private fun loadBundle(): Bundle? {
        // A configured publisher is authoritative while it is reachable; everything about it
        // is optional, and any failure drops back to the site's own bundle.
        if (manifestUrl != null && !remoteDisabled) {
            fetchRemote()?.let {
                bundleIsRemote = true
                return it
            }
            readRemoteCached()?.let {
                bundleIsRemote = true
                return it
            }
            Log.w(LOG_TAG, "signer: remote signer unavailable, falling back to the site bundle")
        }
        bundleIsRemote = false
        return readCached() ?: fetchBundle()
    }

    private fun remoteFile(name: String) = File(remoteDir, name)

    /**
     * Fetches and verifies the signer-pipeline artifact.
     *
     * The manifest is a tiny JSON document with a monotonic `version`, the artifact URL and
     * its sha256. The artifact itself is cached by version, so the steady-state cost per
     * process is one manifest request. The manifest/artifact host is NOT the site, so no
     * site cookies are attached — sending session cookies to a third-party publisher would
     * leak the user's session.
     */
    private fun fetchRemote(): Bundle? = runCatching {
        val manifestUrl = manifestUrl ?: return null
        val manifestText = remoteGet(manifestUrl, "application/json") ?: error("manifest unavailable")
        val manifest = Json.parseToJsonElement(manifestText).jsonObject
        val version = manifest["version"]?.jsonPrimitive?.intOrNull ?: error("manifest has no version")
        val artifactRef = manifest["url"]?.jsonPrimitive?.contentOrNull ?: error("manifest has no url")
        val sha = manifest["sha256"]?.jsonPrimitive?.contentOrNull?.lowercase() ?: error("manifest has no sha256")
        val manifestKid = manifest["kid"]?.jsonPrimitive?.contentOrNull.orEmpty()
        val manifestBuild = manifest["build"]?.jsonPrimitive?.contentOrNull.orEmpty()

        val stateFile = remoteFile("state.json")
        val currentFile = remoteFile("current.js")
        var script: String? = null
        val cachedVersion = if (stateFile.isFile) {
            runCatching {
                Json.parseToJsonElement(stateFile.readText()).jsonObject["version"]?.jsonPrimitive?.intOrNull
            }.getOrNull() ?: -1
        } else {
            -1
        }

        if (currentFile.isFile && cachedVersion >= version) {
            script = currentFile.readText()
            Log.i(LOG_TAG, "signer: remote v$version already cached (kid=${manifestKid.ifEmpty { "?" }})")
        } else {
            val artifactUrl = if (artifactRef.startsWith("http")) {
                artifactRef
            } else {
                manifestUrl.toHttpUrlOrNull()?.resolve(artifactRef)?.toString() ?: artifactRef
            }
            val bytes = remoteGetBytes(artifactUrl) ?: error("artifact unavailable")
            val digest = MessageDigest.getInstance("SHA-256").digest(bytes)
                .joinToString("") { "%02x".format(it) }
            if (digest != sha) error("artifact sha256 mismatch ($digest != $sha)")
            script = String(bytes, Charsets.UTF_8)
            remoteDir.mkdirs()
            val tmp = remoteFile("current.js.tmp")
            tmp.writeText(script)
            if (!tmp.renameTo(currentFile)) {
                currentFile.delete()
                tmp.renameTo(currentFile)
            }
            stateFile.writeText(
                """{"version":$version,"kid":${quote(manifestKid)},"build":${quote(manifestBuild)}}""",
            )
            Log.i(
                LOG_TAG,
                "signer: remote v$version downloaded (${bytes.size}B, sha256 ok, kid=${manifestKid.ifEmpty { "?" }})",
            )
        }

        val resolved = resolveRemote(script!!, manifestBuild) ?: error("artifact did not resolve")
        if (manifestKid.isNotEmpty() && resolved.kid != manifestKid) {
            Log.w(LOG_TAG, "signer: artifact kid ${resolved.kid} != manifest kid $manifestKid")
        }
        resolved
    }.onFailure {
        Log.w(LOG_TAG, "signer: remote signer failed: ${it.message}, falling back")
    }.getOrNull()

    /** Uses the last verified remote artifact when the publisher cannot be reached. */
    private fun readRemoteCached(): Bundle? = runCatching {
        if (manifestUrl == null) return null
        val currentFile = remoteFile("current.js")
        val stateFile = remoteFile("state.json")
        if (!currentFile.isFile || !stateFile.isFile) return null
        val state = Json.parseToJsonElement(stateFile.readText()).jsonObject
        val build = state["build"]?.jsonPrimitive?.contentOrNull.orEmpty()
        resolveRemote(currentFile.readText(), build).also {
            if (it != null) Log.i(LOG_TAG, "signer: using cached remote artifact (kid=${it.kid})")
        }
    }.onFailure { Log.w(LOG_TAG, "signer: remote cache unreadable: ${it.message}") }.getOrNull()

    /**
     * Resolves a published artifact, which may be a raw `secure-*` chunk or an already
     * flattened script.
     *
     * The VM resolver is appended only when the artifact does not already carry it; a
     * second copy would redeclare its globals and fail the whole evaluate.
     */
    private fun resolveRemote(script: String, build: String): Bundle? {
        val prepared = if ("__COMIX_VM_RESOLVE" in script) script else flattenVm(script)
        resolveVm(prepared, build)?.let {
            it.build = build
            return it
        }
        return resolve(script)?.also { it.build = build }
    }

    /** GET for publisher-hosted files. Deliberately no site cookies. */
    private fun remoteGet(url: String, accept: String): String? = remoteGetBytes(url, accept)?.toString(Charsets.UTF_8)

    private fun remoteGetBytes(url: String, accept: String = "*/*"): ByteArray? = runCatching {
        val request = Request.Builder()
            .url(url)
            .header("Accept", accept)
            .header("User-Agent", userAgent ?: USER_AGENT)
            .build()
        client.newCall(request).execute().use { response ->
            Log.i(LOG_TAG, "signer: remote GET $url -> ${response.code}")
            if (!response.isSuccessful) return null
            response.body.bytes()
        }
    }.onFailure { Log.w(LOG_TAG, "signer: remote GET failed: ${it.message}") }.getOrNull()

    private fun cacheFile(name: String) = File(cacheDir, name)

    private fun readCached(): Bundle? {
        val scriptFile = cacheFile(SCRIPT_NAME)
        val metaFile = cacheFile(META_NAME)
        if (!scriptFile.isFile || !metaFile.isFile) return null
        return runCatching {
            val meta = Json.parseToJsonElement(metaFile.readText()).jsonObject
            // A cache written before the VM mode existed has no "mode" field; those bundles
            // were all plain-JS, so treat a missing mode as PLAIN rather than discarding it.
            val mode = meta["mode"]?.jsonPrimitive?.contentOrNull
                ?.let { runCatching { Bundle.Mode.valueOf(it) }.getOrNull() }
                ?: Bundle.Mode.PLAIN
            Bundle(
                script = scriptFile.readText(),
                kid = meta.getValue("kid").jsonPrimitive.content,
                mode = mode,
                sign = meta.getValue("sign").jsonPrimitive.content,
                decryptCandidates = meta.getValue("candidates").jsonArray.map { it.jsonPrimitive.content },
            ).apply {
                build = meta["build"]?.jsonPrimitive?.contentOrNull.orEmpty()
                fingerprint = meta["fingerprint"]?.jsonPrimitive?.contentOrNull.orEmpty()
            }
        }.getOrNull()
    }

    private fun fetchBundle(): Bundle? = runCatching {
        val home = httpGet("$baseUrl/", "text/html") ?: error("home page unavailable")
        val build = BUILD_REGEX.find(home)?.groupValues?.get(1) ?: run {
            // The app shell always embeds `assets/build/<hash>`. Its absence means we were
            // served something else — in practice the Turnstile "Security check" page — so
            // record that and let the caller solve once and retry.
            lastFetchBlockedByChallenge = true
            error("no build hash (WAF challenge page?)")
        }
        lastFetchBlockedByChallenge = false
        // The full filename carries a hash suffix; rebuilding it from the build id 404s.
        val mainFile = MAIN_REGEX.find(home)?.value ?: error("no main chunk")
        val main = httpGet("$baseUrl/assets/build/$build/dist/$mainFile", "*/*") ?: error("main chunk unavailable")

        // Strategy 1: the bytecode VM in `secure-*`.
        //
        // As of build `35595e3d` the signer is back inside the VM that the chunk evaluates at
        // import time. The VM publishes its whole scope on a global whose name rotates per
        // build (`vmK7_ef91e5`, `vmf7_5d788`, …), and the signer is the `K` member of that
        // object: `{h,i,j:kid,k,l,m}`. This is the path that actually works today.
        val secureFile = SECURE_REGEX.find(main)?.value
        if (secureFile != null) {
            val secure = httpGet("$baseUrl/assets/build/$build/dist/$secureFile", "*/*")
            if (secure != null) {
                val flattened = flattenVm(secure)
                resolveVm(flattened, build)?.let { resolved ->
                    cacheBundle(resolved, build, mainFile)
                    Log.i(LOG_TAG, "signer: VM mode, build $build, kid=${resolved.kid}")
                    return@runCatching resolved
                }
                Log.w(LOG_TAG, "signer: VM strategy failed, trying the plain-JS apicore path")
            }
        }

        // Strategy 2 (fallback): the signer as plain JavaScript inside `apicore`.
        //
        // Build `tnc8ou` shipped this shape and the site may return to it. Kept because the
        // site has flipped between the two at least twice, and whichever it ships next this
        // makes the extension work without another rebuild.
        val apicoreFile = APICORE_REGEX.find(main)?.value ?: error("no apicore chunk")
        val apicore = httpGet("$baseUrl/assets/build/$build/dist/$apicoreFile", "*/*")
            ?: error("apicore unavailable")

        // The runtime helper is whatever apicore itself imports; taking it from the
        // import statement is more robust than guessing from the main chunk.
        val helperFile = IMPORT_REGEX.find(apicore)?.groupValues?.get(2) ?: error("no runtime import")
        val helper = httpGet("$baseUrl/assets/build/$build/dist/$helperFile", "*/*")
            ?: error("runtime helper unavailable")

        val script = flatten(helper, apicore)
        val resolved = resolve(script) ?: error("signer could not be resolved")

        cacheBundle(resolved, build, mainFile)
        Log.i(LOG_TAG, "signer: plain-JS mode, build $build, kid=${resolved.kid}, sign=${resolved.sign}")
        resolved
    }.onFailure { Log.w(LOG_TAG, "signer: bundle fetch failed: ${it.message}") }.getOrNull()

    private fun cacheBundle(resolved: Bundle, build: String, fingerprint: String) {
        cacheDir.mkdirs()
        resolved.build = build
        resolved.fingerprint = fingerprint
        cacheFile(SCRIPT_NAME).writeText(resolved.script)
        cacheFile(META_NAME).writeText(resolved.meta(build, fingerprint))
    }

    /**
     * Prepares `secure-*` for a non-module engine.
     *
     * The chunk is self-contained — it imports nothing — so the only module syntax to remove
     * is the trailing `export{…}`. Everything else evaluates as a plain script, which is what
     * QuickJS can do. Verified: the file runs unmodified apart from that one statement.
     */
    private fun flattenVm(secure: String): String {
        val body = EXPORT_TAIL_REGEX.replace(secure, "")
        // Newer builds declare the VM scope with `const`, so it lives in the script's
        // top-level lexical environment instead of becoming a property of globalThis. The
        // resolver is appended to the same script, so it can read those bindings directly —
        // but only by name, hence the candidate probe list. `typeof` on a name that is not
        // declared is safe and simply skips it.
        val names = VM_VAR_DECL_REGEX.findAll(body)
            .map { it.groupValues[1] }
            .distinct()
            .toList()
        val probes = buildString {
            names.forEach { name ->
                append("var $name" + "_scope = null;\n")
                append("try { $name" + "_scope = typeof $name !== 'undefined' ? $name : null; } catch (e) {}\n")
                append("var $name" + "_res = tryScope(${quote(name)}, $name" + "_scope);\n")
                append("if ($name" + "_res) return $name" + "_res;\n")
            }
        }
        val resolver = VM_RESOLVER.replace("__COMIX_VM_NAMES__", probes)
        return buildString {
            append(body).append('\n')
            append(resolver).append('\n')
        }
    }

    private fun Bundle.meta(build: String, fingerprint: String): String = buildString {
        append("""{"kid":${quote(kid)},"sign":${quote(sign)},"mode":${quote(mode.name)},"build":${quote(build)},""")
        append(""""fingerprint":${quote(fingerprint)},"candidates":[""")
        append(decryptCandidates.joinToString(",") { quote(it) })
        append("]}")
    }

    private fun httpGet(url: String, accept: String): String? = runCatching {
        val builder = Request.Builder()
            .url(url)
            .header("Accept", accept)
            .header("User-Agent", userAgent ?: USER_AGENT)
        // Every request to the site is WAF-gated now, the home page included. The cookie has
        // to ride along or the 302 to /@waf/challenge is followed and the body is a Turnstile
        // page with no build hash in it.
        wafCookieProvider?.invoke()?.takeUnless { it.isBlank() }?.let { builder.header("Cookie", it) }
        val request = builder.build()
        client.newCall(request).execute().use { response ->
            // Diagnostics kept deliberately: the bundle fetch is now WAF-gated, and when it
            // fails the only useful questions are "did the cookie go out?" and "what came
            // back?". Without them a challenge page and a 404 look identical in the log.
            // 160 chars is what separates a Cloudflare interstitial, a mirror notice and a
            // 404 page; 48 only ever showed the same `<html><head>` prefix for all three.
            val body = response.body.string()
            Log.i(
                LOG_TAG,
                "signer: GET $url -> ${response.code}, ${body.length} chars, " +
                    "cookie=${if (request.header("Cookie") == null) "none" else "sent"}, " +
                    "ct=${response.header("Content-Type") ?: "?"}, " +
                    "build=${BUILD_REGEX.containsMatchIn(body)}, " +
                    "head=${body.take(160).replace('\n', ' ')}",
            )
            if (!response.isSuccessful) {
                // A Cloudflare interstitial here is a challenge, not a missing bundle. Record
                // it so sign() reports "captcha" instead of silently returning null and the
                // caller gives up without ever running the solver.
                val challenge = response.code == 403 || response.code == 503
                if (challenge && (
                        body.contains("Just a moment") ||
                            body.contains("_cf_chl_opt") ||
                            body.contains("cf-chl-widget") ||
                            body.contains("cdn-cgi/challenge-platform")
                        )
                ) {
                    lastFetchBlockedByChallenge = true
                }
                return null
            }
            body
        }
    }.getOrNull()

    // --- script flattening --------------------------------------------------

    private fun flatten(helper: String, apicore: String): String {
        val importMatch = IMPORT_REGEX.find(apicore) ?: error("apicore has no import statement")
        val importSpec = importMatch.groupValues[1]

        // The helper ends with `export{Ce as n,a as r,b as t};`. Map export name to the
        // local, then bind the aliases the chunk actually imports.
        val helperExport = HELPER_EXPORT_REGEX.find(helper) ?: error("helper has no export")
        val byExportName = helperExport.groupValues[1].split(',')
            .mapNotNull { pair ->
                val parts = pair.split(EXPORT_AS).map { it.trim() }
                if (parts.size == 2) parts[1] to parts[0] else null
            }
            .toMap()

        val imports = importSpec.split(',')
            .mapNotNull { pair ->
                val parts = pair.split(EXPORT_AS).map { it.trim() }
                if (parts.size != 2) return@mapNotNull null
                val local = byExportName[parts[0]] ?: error("helper has no export ${parts[0]}")
                parts[1] to local
            }

        // In ESM the helper and the chunk are separate modules with separate top-level
        // scopes. Concatenating them would merge those scopes, and the helper's own
        // `var a` / `var b` / `var so` / `var to` collide with the chunk's declarations
        // of the same names — which silently corrupts the signer and yields tokens the
        // API rejects as `invalid_token`. Wrapping the helper in an IIFE keeps its
        // scope private and exposes only the three bindings the chunk imports.
        val helperBody = helper.substring(0, helperExport.range.first)
        val returned = imports.joinToString(", ") { (alias, local) -> "$alias: $local" }
        val helperScoped = buildString {
            append("var __comixRuntime = (function () {\n")
            append(helperBody).append('\n')
            append("return { ").append(returned).append(" };\n")
            append("})();\n")
            imports.forEach { (alias, _) ->
                append("var ").append(alias).append(" = __comixRuntime.").append(alias).append(";\n")
            }
        }

        val body = apicore.replace(IMPORT_REGEX, "")
        val apicoreExport = APICORE_EXPORT_REGEX.find(body) ?: error("apicore has no export")
        val apicoreBody = body.substring(0, apicoreExport.range.first)

        // The signer object's variable name is NOT stable — it has been `$j`, `ak`, `bh`.
        // Find it by shape instead of assuming a name: an object literal whose members
        // include a kid accessor and a function that builds `<kid> + "." + <digest>`.
        // (A decoy also exists: `NAME=null; function f(){ return NAME ?? (NAME=…) }` — a
        // lazy-init holder that is not the signer. The object literal is the real one.)
        val signerVar = findSignerVar(apicoreBody)
            ?: error("could not locate the signer object in the apicore chunk")

        return buildString {
            append(helperScoped)
            append(apicoreBody).append('\n')
            append("globalThis.__COMIX_SIGN = ").append(signerVar).append(";\n")
            append(RESOLVER)
        }
    }

    /**
     * Locates the signer object's variable name by shape.
     *
     * A regex cannot do this: the object literal contains nested braces (arrow bodies and
     * nested objects), so the scan brace-counts to the matching close.
     */
    private fun findSignerVar(source: String): String? {
        val start = Regex("""(?:var\s+|let\s+|const\s+)?([A-Za-z_$][\w$]*)\s*=\s*\{""")
        for (match in start.findAll(source)) {
            val name = match.groupValues[1]
            val open = match.range.last
            val body = sliceBalanced(source, open) ?: continue
            if (!Regex("""\+\s*"\."\s*\+""").containsMatchIn(body)) continue
            val hasKid = Regex(""""[a-z0-9]{2,6}"\s*:""").containsMatchIn(body) ||
                Regex(""":\s*[A-Za-z_$][\w$]*\[[^\]]+\]""").containsMatchIn(body)
            if (hasKid) return name
        }
        return null
    }

    /** Returns the text between the brace at [open] and its match, or null if unbalanced. */
    private fun sliceBalanced(source: String, open: Int): String? {
        var depth = 0
        var quote: Char? = null
        var i = open
        while (i < source.length) {
            val c = source[i]
            if (quote != null) {
                if (c == '\\') {
                    i += 2
                    continue
                }
                if (c == quote) quote = null
                i++
                continue
            }
            when (c) {
                '"', '\'', '`' -> quote = c
                '{' -> depth++
                '}' -> {
                    depth--
                    if (depth == 0) return source.substring(open + 1, i)
                }
            }
            i++
        }
        return null
    }

    /**
     * Resolves the signer's members by shape and returns them as JSON.
     *
     * Nothing is hardcoded: the names rotate on every deploy (`wx`/`U_`/`QR`, then
     * `XG`/`Kh`/`Fs`). The kid is the only short lowercase string, the signer is the
     * function whose output starts with `<kid>.`, and the decryptor is whichever of the
     * remaining functions yields an object for a real envelope.
     */
    private fun resolve(script: String): Bundle? = withEngine(Bundle(script, "", Bundle.Mode.PLAIN, "", emptyList())) { engine ->
        val json = engine.evaluate("__COMIX_RESOLVE()") as? String
        if (json == null) {
            Log.w(LOG_TAG, "signer: resolve returned nothing")
            return@withEngine null
        }
        val obj = Json.parseToJsonElement(json).jsonObject
        if (obj["sign"] == null) {
            Log.w(LOG_TAG, "signer: resolve failed: $json")
            return@withEngine null
        }
        Bundle(
            script = script,
            kid = obj.getValue("kid").jsonPrimitive.content,
            mode = Bundle.Mode.PLAIN,
            sign = obj.getValue("sign").jsonPrimitive.content,
            decryptCandidates = obj.getValue("candidates").jsonArray.map { it.jsonPrimitive.content },
        )
    }

    /**
     * Resolves the signer inside the `secure-*` bytecode VM.
     *
     * The VM evaluates at import time and publishes its whole scope onto a global whose name
     * carries a per-build suffix. That object's `K` member is the signer table
     * (`{h,i,j:kid,k,l,m}`), which is why this cannot be found by scanning source text: the
     * names exist only after the interpreter has run, and the interpreter's program is
     * XOR-decrypted from a base64 blob.
     *
     * So: evaluate the chunk, find the global by shape (an object whose `K.j` is a short
     * lowercase string), then call `K.k` to prove it mints `<kid>~…`.
     */
    private fun resolveVm(script: String, build: String): Bundle? = withEngine(Bundle(script, "", Bundle.Mode.VM, "", emptyList())) { engine ->
        val json = engine.evaluate("__COMIX_VM_RESOLVE()") as? String
        if (json == null) {
            Log.w(LOG_TAG, "signer: VM resolver returned nothing")
            return@withEngine null
        }
        val obj = runCatching { Json.parseToJsonElement(json).jsonObject }.getOrNull()
        if (obj == null || obj["error"] != null) {
            Log.w(LOG_TAG, "signer: VM resolve failed: ${json.take(220)}")
            return@withEngine null
        }
        val signName = obj["sign"]?.jsonPrimitive?.contentOrNull
        val kid = obj["kid"]?.jsonPrimitive?.contentOrNull
        if (signName == null || kid == null) {
            Log.w(LOG_TAG, "signer: VM resolve incomplete: ${json.take(220)}")
            return@withEngine null
        }
        Bundle(
            script = script,
            kid = kid,
            mode = Bundle.Mode.VM,
            sign = signName,
            decryptCandidates = obj["candidates"]?.jsonArray?.map { it.jsonPrimitive.content } ?: emptyList(),
        )
    }

    // --- engine -------------------------------------------------------------

    /**
     * Runs [block] against a QuickJS instance holding the flattened bundle.
     *
     * A fresh engine per call, deliberately. Reusing one instance was tried and reverted:
     * QuickJS does not reset its stack between `evaluate()` calls, so the ~167 KB bundle
     * plus the resolver probe accumulated stack until the next call died with
     * `stack overflow` — which surfaced as "could not mint a token" and dropped the caller
     * into the 20 s WebView fallback. The parse is ~120 ms; a correct token is worth more.
     *
     * `warmUp()` still pays that cost ahead of the first request, and the bundle itself is
     * cached on disk, so a cold start does not re-download the three chunks.
     */
    private fun <T> withEngine(bundle: Bundle, block: (QuickJs) -> T?): T? = runCatching {
        val engine = try {
            QuickJs.create()
        } catch (e: Throwable) {
            Log.w(LOG_TAG, "signer: QuickJs.create() threw: ${e.message} (${e.javaClass.simpleName})")
            throw e
        }
        engine.use {
            try {
                engine.evaluate(shims(baseUrl, userAgent ?: USER_AGENT))
            } catch (e: Throwable) {
                // The shims failed. Bisect them, because QuickJS's own message ("cannot
                // convert to object") does not say which construct it rejected.
                Log.w(LOG_TAG, "signer: shims failed: ${e.message}")
                diagnoseStatements(engine, shims(baseUrl, userAgent ?: USER_AGENT), "shim")
                throw e
            }
            try {
                engine.evaluate(bundle.script)
            } catch (e: Throwable) {
                Log.w(LOG_TAG, "signer: chunk evaluate failed: ${e.message}")
                diagnoseStatements(engine, bundle.script, "chunk")
                throw e
            }
            block(engine)
        }
    }.onFailure { Log.w(LOG_TAG, "signer: engine failed: ${it.message}") }.getOrNull()

    /**
     * Evaluates statement-by-statement until one throws, then logs it. QuickJS reports only
     * "cannot convert to object" with no location, so this is the only way to find the
     * offending construct.
     */
    private fun diagnoseStatements(engine: QuickJs, script: String, label: String) {
        runCatching {
            val statements = splitStatements(script)
            for ((index, stmt) in statements.withIndex()) {
                val result = runCatching { engine.evaluate(stmt) }
                if (result.isFailure) {
                    val err = result.exceptionOrNull()?.message
                    Log.w(LOG_TAG, "signer: $label statement ${index + 1}/${statements.size} failed: $err")
                    Log.w(LOG_TAG, "signer:   >>> ${stmt.take(300).replace('\n', ' ')}")
                    return@runCatching
                }
            }
            Log.w(LOG_TAG, "signer: $label: every statement evaluated individually")
        }.onFailure { Log.w(LOG_TAG, "signer: $label diagnosis failed: ${it.message}") }
    }

    /** Splits on top-level `;` / newline at brace depth 0, ignoring strings. */
    private fun splitStatements(script: String): List<String> {
        val out = mutableListOf<String>()
        val sb = StringBuilder()
        var depth = 0
        var quote: Char? = null
        var i = 0
        while (i < script.length) {
            val c = script[i]
            if (quote != null) {
                sb.append(c)
                if (c == '\\' && i + 1 < script.length) {
                    sb.append(script[i + 1])
                    i += 2
                    continue
                }
                if (c == quote) quote = null
                i++
                continue
            }
            when (c) {
                '"', '\'', '`' -> {
                    quote = c
                    sb.append(c)
                }
                '{', '(', '[' -> {
                    depth++
                    sb.append(c)
                }
                '}', ')', ']' -> {
                    depth--
                    sb.append(c)
                }
                ';' -> {
                    if (depth == 0) {
                        sb.append(c)
                        out.add(sb.toString())
                        sb.clear()
                    } else {
                        sb.append(c)
                    }
                }
                '\n' -> {
                    if (depth == 0 && sb.isNotBlank()) {
                        out.add(sb.toString())
                        sb.clear()
                    } else {
                        sb.append(c)
                    }
                }
                else -> sb.append(c)
            }
            i++
        }
        if (sb.isNotBlank()) out.add(sb.toString())
        return out.filter { it.isNotBlank() }
    }

    private fun quote(value: String): String = Json.encodeToString(String.serializer(), value)

    companion object {
        private const val LOG_TAG = "ComixExt"
        private const val SCRIPT_NAME = "comix-signer.js"
        private const val META_NAME = "comix-signer.json"

        private const val USER_AGENT =
            "Mozilla/5.0 (Linux; Android 10; K) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/155.0.0.0 Safari/537.36"

        private val BUILD_REGEX = Regex("""assets/build/([a-f0-9]+)""")
        private val MAIN_REGEX = Regex("""main-[a-z0-9]+-[A-Za-z0-9_-]+\.js""")
        private val APICORE_REGEX = Regex("""apicore-[a-z0-9]+-[A-Za-z0-9_-]+\.js""")

        /** The bytecode-VM chunk that holds the signer on current builds. */
        private val SECURE_REGEX = Regex("""secure-[a-z0-9]+-[A-Za-z0-9_-]+\.js""")

        /** Matches a trailing ESM export list, the only module syntax the VM chunk has. */
        private val EXPORT_TAIL_REGEX = Regex("""\n?\s*export\s*\{[^}]*\}\s*;?\s*$""")

        // Top-level VM declarations in the secure chunk. The VM scope used to be a property of
        // globalThis; newer builds declare it with `const` inside one comma-chained list
        // (`const vmww=…,vmw7_…={…},vmw6_…=function…`), which is a lexical binding and
        // therefore invisible to `Object.getOwnPropertyNames(globalThis)`. The resolver is
        // appended to the same script, so it can read these bindings by name.
        //
        // The name is not assumed to start with `vm`: obfuscation renames it per build, and the
        // resolver proves a candidate by behaviour (a table that has a kid string and a function
        // minting `<kid>~…`), so probing every `x =` name is safe.
        private val VM_VAR_DECL_REGEX = Regex("""[,\s;]([A-Za-z_$][\w$]*)\s*=""")
        private val IMPORT_REGEX = Regex("""import\{([^}]*)\}from"\./([^"]+)"""")
        private val HELPER_EXPORT_REGEX = Regex("""export\{([^}]*)\};?\s*$""")
        private val APICORE_EXPORT_REGEX = Regex("""export\{[^}]*\};?\s*$""")
        private val EXPORT_AS = Regex("""\s+as\s+""")

        /** Shape-based resolution, evaluated once per bundle. */
        private val RESOLVER = """
            globalThis.__COMIX_RESOLVE = function () {
                var S = __COMIX_SIGN;
                var keys = Object.keys(S);
                var kidName = null, kidValue = null;
                for (var i = 0; i < keys.length; i++) {
                    if (typeof S[keys[i]] === 'string') { kidName = keys[i]; kidValue = S[keys[i]]; break; }
                }
                if (!kidName) return null;
                var kid = kidValue;
                var fns = keys.filter(function (k) { return typeof S[k] === 'function'; });
                var signName = null;
                var probes = [];
                for (var j = 0; j < fns.length; j++) {
                    var note;
                    try {
                        var probe = S[fns[j]]('x');
                        note = typeof probe + ':' + String(probe).slice(0, 30);
                        if (typeof probe === 'string' && probe.indexOf(kid + '.') === 0) { signName = fns[j]; break; }
                    } catch (e) {
                        note = 'threw:' + String(e && e.message ? e.message : e).slice(0, 60);
                    }
                    probes.push(fns[j] + '=' + note);
                }
                if (!signName) {
                    return JSON.stringify({ error: probes.join(' | '), kid: kid, fns: fns });
                }
                var candidates = fns.filter(function (k) { return k !== signName; });
                return JSON.stringify({ kid: kid, sign: signName, candidates: candidates });
            };
            globalThis.__COMIX_DECODE = function (name, envelope) {
                try {
                    var out = __COMIX_SIGN[name](envelope);
                    if (typeof out === 'string') return out;
                    if (out && typeof out === 'object') return JSON.stringify(out);
                } catch (e) {}
                return null;
            };
            globalThis.__COMIX_FIND_DECODER = function (candidates, envelope) {
                for (var i = 0; i < candidates.length; i++) {
                    try {
                        var out = __COMIX_SIGN[candidates[i]](envelope);
                        if (out && typeof out === 'object') {
                            return JSON.stringify({ name: candidates[i], data: JSON.stringify(out) });
                        }
                    } catch (e) {}
                }
                return null;
            };
        """.trimIndent()

        /**
         * Finds the signer inside the `secure-*` VM.
         *
         * The VM publishes its scope on a global with a per-build suffix, so the name cannot be
         * a constant. The discriminator is structural: the signer table is the object whose
         * members include both a short lowercase string (the kid) and functions, and calling
         * one of those functions with a path must produce `<kid>` followed by a separator and a
         * 16-character body. Every check is on observable behaviour, so obfuscation of the
         * source cannot defeat it.
         *
         * The resolver then stores the table on a stable name for [sign] to call later.
         */
        private val VM_RESOLVER = """
            globalThis.__COMIX_VM_RESOLVE = function () {
                // The VM scope is published as a global on older builds (the chunk did
                // `vmss.vmK7_...`), but newer ones declare it with `const` — a lexical
                // binding that never becomes a property of globalThis. So look at both:
                // free-variable scope resolution finds the const one, and the global scan
                // stays as the fallback for the older shape.
                var names = Object.getOwnPropertyNames(globalThis);
                var notes = [];

                function looksLikeTable(t, name) {
                    if (!t || typeof t !== 'object') return null;
                    var keys;
                    try { keys = Object.keys(t); } catch (e) { return null; }
                    if (keys.length < 2 || keys.length > 24) return null;
                    var kid = null, hasFn = false;
                    for (var i = 0; i < keys.length; i++) {
                        var v;
                        try { v = t[keys[i]]; } catch (e) { continue; }
                        if (typeof v === 'string' && v.length >= 2 && v.length <= 8 && /^[a-z0-9]+$/.test(v)) kid = v;
                        else if (typeof v === 'function') hasFn = true;
                    }
                    if (!kid || !hasFn) return null;
                    var signName = null;
                    for (var j = 0; j < keys.length; j++) {
                        var fn;
                        try { fn = t[keys[j]]; } catch (e) { continue; }
                        if (typeof fn !== 'function') continue;
                        var out;
                        try {
                            out = fn('/manga/x/chapters?page=1', true);
                        } catch (e) {
                            notes.push(name + '.' + keys[j] + ':threw');
                            continue;
                        }
                        if (typeof out === 'string' && out.indexOf(kid) === 0 && out.length > kid.length + 4) {
                            signName = keys[j];
                            break;
                        }
                    }
                    if (!signName) return null;
                    var candidates = keys.filter(function (k) {
                        return k !== signName && typeof t[k] === 'function';
                    });
                    return { table: t, kid: kid, sign: signName, candidates: candidates };
                }

                function tryScope(name, scope) {
                    if (!scope || typeof scope !== 'object') return null;
                    // The signer table has been member `K` so far, but obfuscation renames
                    // per build. Try the known member first, then any other own object that
                    // carries the kid string + signing function shape.
                    var tried = [];
                    var found = null;
                    try { if (scope.K) tried.push(scope.K); } catch (e) {}
                    var own = [];
                    try { own = Object.keys(scope); } catch (e) { own = []; }
                    for (var s = 0; s < own.length; s++) {
                        var val;
                        try { val = scope[own[s]]; } catch (e) { continue; }
                        if (val && typeof val === 'object') tried.push(val);
                    }
                    for (var t = 0; t < tried.length && t < 80; t++) {
                        found = looksLikeTable(tried[t], name);
                        if (found) break;
                    }
                    if (!found) { notes.push(name + ':no-table'); return null; }
                    globalThis.__COMIX_VM_SIGN = found.table;
                    globalThis.__COMIX_VM_STATE = scope;
                    return JSON.stringify({ kid: found.kid, sign: found.sign, candidates: found.candidates });
                }

                // Free-variable scan: every name the chunk declared at top level (const, let,
                // var) is visible here as an identifier. A bare `typeof X` on an undeclared
                // name is safe and does not throw.
                __COMIX_VM_NAMES__

                // Runtime probe fallback: a chunk could be wrapped so the names are not
                // even in the enclosing scope. Walk only the declarations the artifact
                // itself names.
                for (var n = 0; n < names.length; n++) {
                    var name = names[n];
                    if (name.indexOf('vm') !== 0) continue;
                    var scope = null;
                    try { scope = globalThis[name]; } catch (e) { continue; }
                    var r = tryScope(name, scope);
                    if (r) return r;
                }
                return JSON.stringify({ error: notes.slice(0, 12).join(' | ') });
            };
        """.trimIndent()

        /**
         * Browser globals the chunk reads at module scope. Timers are neutralised: the
         * bundle installs an import-time interval that would otherwise keep firing.
         */
        private fun shims(baseUrl: String, userAgent: String): String = """
            globalThis.window = globalThis;
            globalThis.self = globalThis;
            globalThis.console = { log: function(){}, warn: function(){}, error: function(){}, trace: function(){}, info: function(){}, debug: function(){} };
            globalThis.setTimeout = function(){ return 0; };
            globalThis.setInterval = function(){ return 0; };
            globalThis.clearTimeout = function(){};
            globalThis.clearInterval = function(){};
            globalThis.requestAnimationFrame = function(){ return 0; };
            globalThis.cancelAnimationFrame = function(){};
            globalThis.requestIdleCallback = function(){ return 0; };
            globalThis.document = {
                addEventListener: function(){}, removeEventListener: function(){},
                visibilityState: 'visible', cookie: '',
                createElement: function(){ return { style: {}, setAttribute: function(){}, appendChild: function(){}, remove: function(){} }; },
                querySelector: function(){ return null; },
                querySelectorAll: function(){ return []; },
                documentElement: {}, body: {}, head: { appendChild: function(){} }
            };
            globalThis.navigator = {
                userAgent: '$userAgent',
                appCodeName: 'Mozilla', language: 'en-US', languages: ['en-US', 'en'],
                platform: 'Linux', vendor: 'Google Inc.',
                cookieEnabled: true, onLine: true, webdriver: false
            };
            globalThis.location = {
                href: '$baseUrl/', origin: '$baseUrl',
                hostname: '${baseUrl.substringAfter("://").substringBefore("/").substringBefore(":")}',
                protocol: 'https:', pathname: '/', search: '', hash: ''
            };
            globalThis.__mkStore = function () {
                return {
                    _d: {},
                    getItem: function (k) { return this._d[k] === undefined ? null : this._d[k]; },
                    setItem: function (k, v) { this._d[k] = String(v); },
                    removeItem: function (k) { delete this._d[k]; },
                    clear: function () { this._d = {}; }
                };
            };
            globalThis.sessionStorage = __mkStore();
            globalThis.localStorage = __mkStore();
            globalThis.screen = { width: 1600, height: 2560, availWidth: 1600, availHeight: 2560, colorDepth: 24, pixelDepth: 24 };
            globalThis.devicePixelRatio = 2;
            globalThis.innerWidth = 1600;
            globalThis.innerHeight = 2560;
            globalThis.outerWidth = 1600;
            globalThis.outerHeight = 2560;
            globalThis.addEventListener = function(){};
            globalThis.removeEventListener = function(){};
            globalThis.dispatchEvent = function(){ return true; };
            globalThis.CustomEvent = function (t, o) { this.type = t; this.detail = o && o.detail; };
            globalThis.matchMedia = function () { return { matches: false, addListener: function(){}, removeListener: function(){}, addEventListener: function(){}, removeEventListener: function(){} }; };
            globalThis.btoa = function (s) {
                var chars = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';
                var out = '';
                for (var i = 0; i < s.length; i += 3) {
                    var a = s.charCodeAt(i), b = s.charCodeAt(i + 1), c = s.charCodeAt(i + 2);
                    out += chars[a >> 2];
                    out += chars[((a & 3) << 4) | (isNaN(b) ? 0 : b >> 4)];
                    out += isNaN(b) ? '=' : chars[((b & 15) << 2) | (isNaN(c) ? 0 : c >> 6)];
                    out += isNaN(c) ? '=' : chars[c & 63];
                }
                return out;
            };
            globalThis.atob = function (s) {
                var chars = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';
                var out = '';
                s = String(s).replace(/=+$/, '');
                var bits = 0, acc = 0;
                for (var i = 0; i < s.length; i++) {
                    var v = chars.indexOf(s.charAt(i));
                    if (v < 0) continue;
                    acc = (acc << 6) | v;
                    bits += 6;
                    if (bits >= 8) { bits -= 8; out += String.fromCharCode((acc >> bits) & 255); }
                }
                return out;
            };
            // QuickJS has no TextEncoder/TextDecoder. The signer converts the string to sign
            // into UTF-8 bytes before hashing, so without these every call throws and the
            // signer cannot be resolved at all. Node provides them natively, which is why
            // this only shows up on-device.
            globalThis.TextEncoder = function () {
                this.encoding = 'utf-8';
                this.encode = function (input) {
                    var str = input === undefined ? '' : String(input);
                    var bytes = [];
                    for (var i = 0; i < str.length; i++) {
                        var c = str.charCodeAt(i);
                        if (c < 0x80) {
                            bytes.push(c);
                        } else if (c < 0x800) {
                            bytes.push(0xc0 | (c >> 6), 0x80 | (c & 0x3f));
                        } else if (c >= 0xd800 && c <= 0xdbff && i + 1 < str.length) {
                            var c2 = str.charCodeAt(i + 1);
                            if (c2 >= 0xdc00 && c2 <= 0xdfff) {
                                var cp = 0x10000 + ((c - 0xd800) << 10) + (c2 - 0xdc00);
                                bytes.push(
                                    0xf0 | (cp >> 18),
                                    0x80 | ((cp >> 12) & 0x3f),
                                    0x80 | ((cp >> 6) & 0x3f),
                                    0x80 | (cp & 0x3f),
                                );
                                i++;
                            } else {
                                bytes.push(0xef, 0xbf, 0xbd);
                            }
                        } else {
                            bytes.push(0xe0 | (c >> 12), 0x80 | ((c >> 6) & 0x3f), 0x80 | (c & 0x3f));
                        }
                    }
                    return new Uint8Array(bytes);
                };
            };
            globalThis.TextDecoder = function () {
                this.encoding = 'utf-8';
                this.decode = function (input) {
                    if (!input) return '';
                    var bytes = input;
                    var out = '';
                    for (var i = 0; i < bytes.length;) {
                        var b = bytes[i];
                        if (b < 0x80) { out += String.fromCharCode(b); i += 1; }
                        else if (b < 0xe0) { out += String.fromCharCode(((b & 0x1f) << 6) | (bytes[i + 1] & 0x3f)); i += 2; }
                        else if (b < 0xf0) {
                            out += String.fromCharCode(((b & 0x0f) << 12) | ((bytes[i + 1] & 0x3f) << 6) | (bytes[i + 2] & 0x3f));
                            i += 3;
                        } else {
                            var cp = ((b & 0x07) << 18) | ((bytes[i + 1] & 0x3f) << 12) |
                                ((bytes[i + 2] & 0x3f) << 6) | (bytes[i + 3] & 0x3f);
                            cp -= 0x10000;
                            out += String.fromCharCode(0xd800 + (cp >> 10), 0xdc00 + (cp & 0x3ff));
                            i += 4;
                        }
                    }
                    return out;
                };
            };
            // QuickJS has no URL. The chunk builds one to compare a request against the
            // base URL, so a minimal parser is enough: it needs scheme, host, pathname,
            // search, hash, origin and toString().
            globalThis.URL = function (input, base) {
                var raw = String(input);
                if (base && raw.charAt(0) === '/') {
                    var b = String(base);
                    var m = b.match(/^([a-z]+:)\/\/([^\/?#]+)(.*)$/i);
                    if (m) {
                        raw = m[1] + '//' + m[2] + raw;
                    }
                }
                var parts = raw.match(/^([a-z]+:)\/\/([^\/?#]*)([^?#]*)(\?[^#]*)?(#.*)?$/i);
                if (!parts) {
                    this.protocol = '';
                    this.host = '';
                    this.hostname = '';
                    this.pathname = raw;
                    this.search = '';
                    this.hash = '';
                    this.origin = '';
                    this.href = raw;
                    return;
                }
                this.protocol = parts[1];
                this.host = parts[2];
                this.hostname = parts[2].split(':')[0];
                this.pathname = parts[3] || '/';
                this.search = parts[4] || '';
                this.hash = parts[5] || '';
                this.origin = parts[1] + '//' + parts[2];
                this.href = raw;
            };
            globalThis.URL.prototype.toString = function () { return this.href; };
            globalThis.URL.prototype.toJSON = function () { return this.href; };
            globalThis.URLSearchParams = function (init) {
                var self = this;
                this._p = [];
                if (typeof init === 'string') {
                    init.replace(/^\?/, '').split('&').forEach(function (pair) {
                        if (!pair) return;
                        var i = pair.indexOf('=');
                        var k = i < 0 ? pair : pair.slice(0, i);
                        var v = i < 0 ? '' : pair.slice(i + 1);
                        self._p.push([decodeURIComponent(k), decodeURIComponent(v)]);
                    });
                }
            };
            globalThis.URLSearchParams.prototype.get = function (k) {
                for (var i = 0; i < this._p.length; i++) if (this._p[i][0] === k) return this._p[i][1];
                return null;
            };
            globalThis.URLSearchParams.prototype.set = function (k, v) {
                for (var i = 0; i < this._p.length; i++) if (this._p[i][0] === k) { this._p[i][1] = String(v); return; }
                this._p.push([String(k), String(v)]);
            };
            globalThis.URLSearchParams.prototype.append = function (k, v) { this._p.push([String(k), String(v)]); };
            globalThis.URLSearchParams.prototype.toString = function () {
                return this._p.map(function (p) {
                    return encodeURIComponent(p[0]) + '=' + encodeURIComponent(p[1]);
                }).join('&');
            };
        """.trimIndent()
    }
}
