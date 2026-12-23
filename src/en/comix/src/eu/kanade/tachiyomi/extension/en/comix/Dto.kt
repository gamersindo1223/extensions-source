package eu.kanade.tachiyomi.extension.en.comix

import eu.kanade.tachiyomi.source.model.SChapter
import eu.kanade.tachiyomi.source.model.SManga
import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put
import java.math.BigDecimal
import java.math.RoundingMode
import java.util.Calendar

const val MANGA_ID_MEMO = "mangaId"
const val CHAPTER_ID_MEMO = "chapterId"
const val CHAPTER_VOTES_MEMO = "votes"
const val CHAPTER_OFFICIAL_MEMO = "official"
const val CHAPTER_GROUP_ID_MEMO = "groupId"
const val CHAPTER_LIST_DEDUPLICATED_MEMO = "chapterListDeduplicated"
const val CHAPTER_LIST_BLACKLIST_MEMO = "chapterListBlacklist"
const val CHAPTER_LIST_COMPLETE_MEMO = "chapterListComplete"
const val CHAPTER_LIST_FETCHED_AT_MEMO = "chapterListFetchedAt"

@Serializable
class Term(
    val title: String,
)

@Serializable
class TagSearchResponse(
    val result: List<TagSearchHit> = emptyList(),
)

@Serializable
class TagSearchHit(val id: Int)

@Serializable
class Manga(
    val hid: String,
    private val title: String,
    private val altTitles: List<String> = emptyList(),
    @SerialName("alt_titles") private val altTitlesOld: List<String> = emptyList(),
    private val synopsis: String? = null,
    /**
     * HTML twin of [synopsis]. Some titles (notably official/region-locked ones) ship only
     * this field, or ship an empty plain `synopsis` with the real text here; the site's own
     * detail page falls back to it. Parsed as a fallback so the description is not blank.
     */
    private val synopsisHtml: String? = null,
    private val type: String = "",
    private val poster: Poster? = null,
    private val status: String = "",
    private val contentRating: String = "safe",
    private val authors: List<Term>? = null,
    @SerialName("author") private val authorOld: List<Term>? = null,
    private val artists: List<Term>? = null,
    @SerialName("artist") private val artistOld: List<Term>? = null,
    private val genres: List<Term>? = null,
    @SerialName("genre") private val genreOld: List<Term>? = null,
    private val tags: List<Term>? = null,
    @SerialName("theme") private val themeOld: List<Term>? = null,
    private val demographics: List<Term>? = null,
    @SerialName("demographic") private val demographicOld: List<Term>? = null,
    private val formats: List<Term>? = null,
    private val ratedAvg: Double = 0.0,
    private val ratedCount: Long = 0L,
    private val followsTotal: Long = 0L,
    private val rank: Int = 0,
    private val year: Int? = null,
    private val originalLanguage: String? = null,
    private val links: Map<String, String?>? = null,
    private val url: String? = null,
    val chapterUpdatedAtFormatted: String? = null,
) {
    @Serializable
    class Poster(
        private val small: String? = null,
        private val medium: String? = null,
        private val large: String? = null,
    ) {
        /**
         * The API started returning cover paths relative to the site root ("/images/covers/…")
         * instead of absolute URLs. Stored as-is they are unloadable, and the image loader
         * fails silently — the tile just stays blank. Resolve them against the source's base
         * URL here, the single choke point shared by the detail and browse mappings; absolute
         * values (older cached shapes) pass through untouched.
         */
        fun from(quality: String?, baseUrl: String) = when (quality) {
            "large" -> large ?: medium ?: small
            "small" -> small ?: medium ?: large
            else -> medium ?: large ?: small
        }?.let { path ->
            if (path.startsWith("http")) path else "$baseUrl$path"
        } ?: ""
    }

    private val fancyScore: String
        get() {
            if (ratedAvg == 0.0) return ""

            val score = ratedAvg.toBigDecimal()
            val stars = score.div(BigDecimal(2))
                .setScale(0, RoundingMode.HALF_UP).toInt()

            val scoreString = if (score.scale() == 0) {
                score.toPlainString()
            } else {
                score.stripTrailingZeros().toPlainString()
            }

            return buildString {
                append("★".repeat(stars))
                if (stars < 5) append("☆".repeat(5 - stars))
                append(" $scoreString")
            }
        }

    fun toSManga(
        posterQuality: String?,
        baseUrl: String,
        altTitlesInDesc: Boolean = false,
        scorePosition: String,
        showExtraInfo: Boolean = true,
        showTags: Boolean = false,
    ) = SManga.create().apply {
        url = this@Manga.url?.substringAfter("/title") ?: "/$hid"
        memo = buildJsonObject { put(MANGA_ID_MEMO, hid) }
        title = this@Manga.title

        val actualAuthors = authors ?: authorOld
        val actualArtists = artists ?: artistOld

        author = actualAuthors?.joinToString { it.title }
        artist = actualArtists?.joinToString { it.title }
        description = buildString {
            if (scorePosition == "top") {
                fancyScore.takeIf { it.isNotEmpty() }?.let {
                    append(it)
                    append("\n\n")
                }
            }

            // The site ships the description under `synopsis` on most titles, but some
            // (official / newer ones) carry only `synopsisHtml`, or an empty plain field.
            // Fall back so the entry does not open with a blank description.
            descriptionSource()?.let { append(it) }

            val actualAltTitles = altTitles.ifEmpty { altTitlesOld }
            if (altTitlesInDesc && actualAltTitles.isNotEmpty()) {
                append("\n\n")
                append("**Alternative Names**:\n")
                append(actualAltTitles.joinToString("\n") { "- $it" })
            }

            if (showExtraInfo) {
                val extras = buildExtraInfo()
                if (extras.isNotEmpty()) {
                    if (isNotEmpty()) append("\n\n")
                    append(extras.joinToString("\n"))
                }

                val trackerLinks = getTrackerLinks()
                if (trackerLinks.isNotEmpty()) {
                    if (isNotEmpty()) append("\n\n")
                    append("**Trackers**:\n")
                    append(trackerLinks.joinToString("\n") { "- $it" })
                }
            }

            if (scorePosition == "bottom") {
                fancyScore.takeIf { it.isNotEmpty() }?.let {
                    if (isNotEmpty()) append("\n\n")
                    append(it)
                }
            }
        }
        initialized = true
        status = when (this@Manga.status) {
            "releasing" -> SManga.ONGOING
            "on_hiatus" -> SManga.ON_HIATUS
            "finished" -> SManga.COMPLETED
            "discontinued" -> SManga.CANCELLED
            else -> SManga.UNKNOWN
        }
        thumbnail_url = this@Manga.poster?.from(posterQuality, baseUrl)
        genre = getGenres(showTags)
    }

    /**
     * Plain-text description body: the plain `synopsis` when present, otherwise the
     * stripped `synopsisHtml`. Internal so a unit test can check the fallback without
     * constructing an `SManga` (which is an Android stub in a plain JVM test).
     */
    internal fun descriptionSource(): String? = synopsis?.takeUnless { it.isBlank() }
        ?: synopsisHtml?.let(::stripHtml)?.takeUnless { it.isBlank() }

    fun toBasicSManga(posterQuality: String?, baseUrl: String) = SManga.create().apply {
        url = this@Manga.url?.substringAfter("/title") ?: "/$hid"
        memo = buildJsonObject { put(MANGA_ID_MEMO, hid) }
        title = this@Manga.title
        thumbnail_url = this@Manga.poster?.from(posterQuality, baseUrl)
    }

    private fun buildExtraInfo(): List<String> = buildList {
        year?.takeIf { it > 0 }?.let { add("**Year**: $it") }
        originalLanguage?.takeIf { it.isNotBlank() }?.let { add("**Language**: ${it.uppercase()}") }
        contentRating.takeIf { it.isNotBlank() }?.let {
            add("**Content rating**: ${it.replaceFirstChar(Char::uppercase)}")
        }
        rank.takeIf { it > 0 }?.let { add("**Rank**: #$it") }
        ratedCount.takeIf { it > 0 }?.let { add("**Rated by**: $it") }
        followsTotal.takeIf { it > 0 }?.let { add("**Followed by**: $it") }
    }

    private fun getTrackerLinks(): List<String> {
        val linkMap = links ?: return emptyList()
        val siteNames = listOf(
            "al" to "AniList",
            "mal" to "MyAnimeList",
            "mu" to "MangaUpdates",
            "md" to "MangaDex",
            "mb" to "MangaBaka",
        )
        val knownLinks = siteNames.mapNotNull { (key, name) ->
            val url = linkMap[key]?.takeIf { it.isNotBlank() } ?: return@mapNotNull null
            "[$name]($url)"
        }
        val unknownLinks = linkMap.filterKeys { k -> siteNames.none { it.first == k } }
            .mapNotNull { (key, url) ->
                val validUrl = url?.takeIf { it.startsWith("http") } ?: return@mapNotNull null
                "[${key.uppercase()}]($validUrl)"
            }
        return knownLinks + unknownLinks
    }

    // Tags are separate from the curated genres in the site's detail UI.
    private fun getGenres(showTags: Boolean) = buildList {
        when (type) {
            "manhwa" -> add("Manhwa")
            "manhua" -> add("Manhua")
            "manga" -> add("Manga")
            else -> add("Other")
        }
        (genres ?: genreOld)?.map { it.title }?.let { addAll(it) }
        (demographics ?: demographicOld)?.map { it.title }?.let { addAll(it) }
        if (showTags) tags?.map { it.title }?.let { addAll(it) }
        if (contentRating == "erotica" || contentRating == "pornographic") add("NSFW")
    }.distinct().joinToString()
}

@Serializable
class SingleMangaResponse(
    val result: Manga,
)

@Serializable
class Meta(
    val page: Int = 1,
    private val lastPage: Int = 1,
    @SerialName("last_page") private val lastPageOld: Int = 1,
    val hasNext: Boolean = false,
) {
    val actualLastPage: Int get() = maxOf(lastPage, lastPageOld)
}

@Serializable
class Pagination(
    val page: Int = 1,
    private val lastPage: Int = 1,
    @SerialName("last_page") private val lastPageOld: Int = 1,
) {
    val actualLastPage: Int get() = maxOf(lastPage, lastPageOld)
}

@Serializable
class SearchResponse(
    val result: Items,
) {
    @Serializable
    class Items(
        val items: List<Manga> = emptyList(),
        private val meta: Meta? = null,
        private val pagination: Pagination? = null,
    ) {
        fun hasNextPage(): Boolean = when {
            meta != null -> meta.page < meta.actualLastPage
            pagination != null -> pagination.page < pagination.actualLastPage
            else -> false
        }
    }
}

@Serializable
class ChapterList(
    val chapters: List<Chapter>,
    val complete: Boolean,
    val error: String? = null,
    val page: Int? = null,
    val lastPage: Int? = null,
    /** How many API calls produced this list; 0 when it came from the WebView. */
    val requests: Int = 0,
)

/**
 * The chapter API's page shape, as the sidecar returns it: an items array plus pagination.
 * The site's own client reads this directly, so no `result` wrapper is needed.
 */
@Serializable
class ChapterDetailsResponse(
    val items: List<Chapter> = emptyList(),
    private val meta: Meta? = null,
    private val pagination: Pagination? = null,
) {
    fun hasNextPage(): Boolean = when {
        meta != null -> meta.page < meta.actualLastPage
        pagination != null -> pagination.page < pagination.actualLastPage
        else -> false
    }
}

@Serializable
class Chapter(
    val id: Int,
    val url: String = "",
    val number: Double,
    private val name: String = "",
    val votes: Int = 0,
    private val createdAtFormatted: String = "",
    val group: ScanlationGroup? = null,
    /**
     * The individual who uploaded the chapter. The API sends this alongside [group] and it
     * is populated for uploads with **no** group — exactly the rows that used to render as
     * "Unknown" (e.g. RGtheGreat's re-uploads, Silent Reaper's). It is a separate identity
     * from a scanlation group, so it is only used as a fallback, never as a replacement.
     */
    val creator: Creator? = null,
    val isOfficial: Boolean = false,
) {
    @Serializable
    class ScanlationGroup(
        val id: Int? = null,
        val name: String,
    )

    @Serializable
    class Creator(
        val id: Int? = null,
        private val username: String? = null,
        private val name: String? = null,
    ) {
        /** Display name when the API has one, else the handle. */
        val displayName: String?
            get() = name?.takeUnless { it.isBlank() } ?: username?.takeUnless { it.isBlank() }
    }

    fun toSChapter(mangaSlug: String) = SChapter.create().apply {
        url = this@Chapter.url.indexOf("/title/").let { index ->
            if (index != -1) {
                this@Chapter.url.substring(index + 1)
            } else {
                "title/$mangaSlug/$id-chapter-${number.toString().removeSuffix(".0")}"
            }
        }
        memo = buildJsonObject {
            put(CHAPTER_ID_MEMO, id)
            put(CHAPTER_VOTES_MEMO, votes)
            put(CHAPTER_OFFICIAL_MEMO, isOfficial)
            group?.id?.takeIf { it > 0 }?.let { put(CHAPTER_GROUP_ID_MEMO, it) }
        }
        name = buildString {
            append("Chapter ")
            append(this@Chapter.number.toString().removeSuffix(".0"))
            this@Chapter.name.takeUnless { it.isEmpty() }?.let { append(": $it") }
        }
        date_upload = parseRelativeDate(this@Chapter.createdAtFormatted)
        chapter_number = this@Chapter.number.toFloat()
        scanlator = scanlatorLabel()
    }

    /**
     * Best available uploader label, in order of specificity.
     *
     * The API is inconsistent about where attribution lives: official publisher releases
     * carry a `group` (Manga UP!, Comikey, Square Enix Manga), while community uploads
     * often have **no group at all** and only a `creator` (RGtheGreat, Silent Reaper).
     * Reading only `group` therefore rendered a large share of rows as "Unknown" even
     * though the site knows who uploaded them.
     *
     * `groupId: 0` is the API's "no group" sentinel — it is not a real id, so it must not
     * be treated as one. Official chapters with no group and no creator fall back to a
     * plain "Official" rather than "Unknown", because we do know that much.
     */
    private fun scanlatorLabel(): String {
        group?.name?.takeUnless { it.isBlank() }?.let { return it }
        creator?.displayName?.let { return it }
        return if (isOfficial) "Official" else "Unknown"
    }
}

@Serializable
class ChapterPages(
    val baseUrl: String = "",
    val items: List<PageDto>,
    private val alt: List<String>? = null,
    private val node: String? = null,
) {
    // Alt hosts in the site reader's retry order
    fun altHosts(host: String, index: Int): List<String> {
        if (alt.isNullOrEmpty()) return emptyList()
        val label = host.substringBefore('.')
        val start = index % alt.size
        val domains = alt.drop(start) + alt.take(start)
        val hosts = domains.map { "$label.$it" } + domains.map { "${node ?: label}.$it" }
        return List(6) { hosts[it % hosts.size] }
    }

    @Serializable
    class PageDto(
        val url: String,
        val s: Int = 0,
    )
}

/**
 * What the sidecar returns for `/api/v1/chapters/{id}`: the whole chapter object, whose `pages`
 * field holds the page list. A sidecar that returns the bare page list is also accepted, in
 * which case [bare] is set instead.
 */
@Serializable
class SidecarChapterResponse(
    val pages: ChapterPages? = null,
    val baseUrl: String = "",
    val items: List<ChapterPages.PageDto> = emptyList(),
    private val alt: List<String>? = null,
    private val node: String? = null,
) {
    /** The page list, from either shape. */
    fun pageList(): ChapterPages? = pages ?: if (items.isNotEmpty()) {
        ChapterPages(baseUrl = baseUrl, items = items, alt = alt, node = node)
    } else {
        null
    }
}

private val DATE_REGEX = Regex("""^(\d+)\s*(s|m|h|d|w|mo|mos|y|yr|yrs|min|mins|sec|secs|hr|hrs|day|days|week|weeks|month|months|year|years)$""")

/**
 * Converts the site's `synopsisHtml` into readable text.
 *
 * Deliberately simple: the tag shapes are a closed set (p / br / b / strong / i / a / span),
 * entities are the common ones, and the target is a description field, not a DOM tree.
 */
private val HTML_TAG_REGEX = Regex("""<[^>]+>""")
private val HTML_COMMENT_REGEX = Regex("""<!--.*?-->""")
private val HTML_BLOCK_BREAK_REGEX = Regex("""(?i)</?(p|div|br|li|h[1-6])[^>]*>""")
private val HTML_ENTITY_REGEX = Regex("""&(#\d+|#x[0-9a-fA-F]+|[a-zA-Z]+);""")

internal fun stripHtml(html: String): String {
    var text = HTML_COMMENT_REGEX.replace(html, "")
    text = HTML_BLOCK_BREAK_REGEX.replace(text, "\n")
    text = HTML_TAG_REGEX.replace(text, "")
    text = HTML_ENTITY_REGEX.replace(text) { m ->
        when (val entity = m.groupValues[1].lowercase()) {
            "amp" -> "&"
            "lt" -> "<"
            "gt" -> ">"
            "quot" -> "\""
            "apos" -> "'"
            "nbsp" -> " "
            "hellip" -> "…"
            "mdash" -> "—"
            "ndash" -> "–"
            else -> when {
                entity.startsWith("#x") -> entity.takeIf { it.length > 2 }
                    ?.substring(2)?.toIntOrNull(16)?.let { codePointToChar(it) }
                    ?: m.value
                entity.startsWith("#") -> entity.substring(1).toIntOrNull()
                    ?.let { codePointToChar(it) } ?: m.value
                else -> m.value
            }
        }
    }
    return text.lines().map { it.trim() }.joinToString("\n").trim()
}

private fun codePointToChar(codePoint: Int): String = if (codePoint in 1..0x10FFFF) String(Character.toChars(codePoint)) else ""

// Relative site date ("2w ago"); with latest, the latest time the text can stand for
fun parseRelativeDate(dateStr: String, latest: Boolean = false): Long {
    if (dateStr.isEmpty()) return 0L
    val trimmed = dateStr.trim().lowercase().removeSuffix(" ago")
    val match = DATE_REGEX.find(trimmed) ?: return 0L

    val amount = (match.groupValues[1].toIntOrNull() ?: return 0L) - if (latest) 1 else 0
    val unit = match.groupValues[2]

    val calendar = Calendar.getInstance()
    when (unit) {
        "s", "sec", "secs" -> calendar.add(Calendar.SECOND, -amount)
        "m", "min", "mins" -> calendar.add(Calendar.MINUTE, -amount)
        "h", "hr", "hrs" -> calendar.add(Calendar.HOUR_OF_DAY, -amount)
        "d", "day", "days" -> calendar.add(Calendar.DAY_OF_YEAR, -amount)
        "w", "week", "weeks" -> calendar.add(Calendar.WEEK_OF_YEAR, -amount)
        "mo", "mos", "month", "months" -> calendar.add(Calendar.MONTH, -amount)
        "y", "yr", "yrs", "year", "years" -> calendar.add(Calendar.YEAR, -amount)
    }
    return calendar.timeInMillis
}
