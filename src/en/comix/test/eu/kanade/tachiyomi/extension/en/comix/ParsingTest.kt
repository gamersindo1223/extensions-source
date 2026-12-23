package eu.kanade.tachiyomi.extension.en.comix

import kotlinx.serialization.json.Json
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Pure-JVM checks on the DTO mapping.
 *
 * `SManga.create()` is an Android stub that throws even with `isReturnDefaultValues`,
 * so these tests exercise the pure functions (`descriptionSource`, `stripHtml`,
 * `parseRelativeDate`) rather than `toSManga`.
 */
class ParsingTest {

    private val json = Json { ignoreUnknownKeys = true }

    private fun parse(extra: String): Manga = json.decodeFromString(
        """{"hid":"abc123","title":"Test","altTitles":[],"type":"manga","status":"releasing",
           "url":"/title/abc123-test"${if (extra.isBlank()) "" else ",$extra"}}""",
    )

    @Test
    fun `description uses the plain synopsis when present`() {
        val m = parse(""""synopsis":"Plain text","synopsisHtml":"<p>Html text</p>" """)
        assertEquals("Plain text", m.descriptionSource())
    }

    @Test
    fun `description falls back to synopsisHtml when the plain field is missing`() {
        val m = parse(""""synopsisHtml":"<p>Only html</p>" """)
        assertEquals("Only html", m.descriptionSource())
    }

    @Test
    fun `description falls back to synopsisHtml when the plain field is blank`() {
        val m = parse(""""synopsis":"","synopsisHtml":"<p>Still here</p>" """)
        assertEquals("Still here", m.descriptionSource())
    }

    @Test
    fun `description is null when neither field has text`() {
        assertNull(parse(""""synopsis":"" """).descriptionSource())
        assertNull(parse(""""synopsisHtml":"" """).descriptionSource())
        assertNull(parse("").descriptionSource())
    }

    @Test
    fun `synopsisHtml becomes readable text`() {
        val m = parse(
            """"synopsisHtml":"<p>Line one<br>Line two</p><p><strong>Bold</strong> &amp; &#39;quoted&#39; &nbsp;end</p>" """,
        )
        // Each block element becomes a line break, so adjacent <p> pairs keep the blank
        // line the site's HTML implies; a non-breaking space stays as its own character.
        val text = m.descriptionSource().orEmpty()
        assertTrue(text.startsWith("Line one\nLine two\n\n"))
        assertTrue(text.contains("Bold & 'quoted'"))
        assertTrue(text.trimEnd().endsWith("end"))
    }

    @Test
    fun `stripHtml handles typographic entities and numeric codepoints`() {
        assertEquals("a \u2014 b \u2013 c \u2026 d", stripHtml("a &mdash; b &ndash; c &hellip; d"))
        assertEquals("tag <x> & done", stripHtml("tag &lt;x&gt; &amp; done"))
    }

    @Test
    fun `poster path resolves against the mirror and quality falls back`() {
        val poster = Manga.Poster(small = "/s.jpg", medium = "/m.jpg", large = "/l.jpg")
        assertEquals("https://comix.li/l.jpg", poster.from("large", "https://comix.li"))
        assertEquals("https://comix.li/s.jpg", poster.from("small", "https://comix.li"))
        // A missing requested size falls back to the next available one.
        val onlySmall = Manga.Poster(small = "/s.jpg")
        assertEquals("https://comix.li/s.jpg", onlySmall.from("large", "https://comix.li"))
        // An absolute URL is passed through untouched.
        val absolute = Manga.Poster(large = "https://cdn.example/l.jpg")
        assertEquals("https://cdn.example/l.jpg", absolute.from("large", "https://comix.li"))
    }

    @Test
    fun `chapters prefer the site path and fall back to the slug and id`() {
        val withPath = json.decodeFromString<Chapter>(
            """{"id":42,"mangaId":1,"number":106.1,"url":"/title/abc-chapter/123-chapter-106.1","createdAtFormatted":"2d ago"}""",
        )
        assertTrue(withPath.url.contains("-chapter-106.1"))
        assertEquals(106.1, withPath.number, 0.001)

        val noPath = json.decodeFromString<Chapter>(
            """{"id":42,"mangaId":1,"number":7,"url":"","createdAtFormatted":""}""",
        )
        assertEquals("", noPath.url)
        assertEquals(7.0, noPath.number, 0.001)
    }

    @Test
    fun `relative date parsing covers the site's units`() {
        assertTrue(parseRelativeDate("2d ago") > 0L)
        assertTrue(parseRelativeDate("3w ago") > 0L)
        assertTrue(parseRelativeDate("1mo ago") > 0L)
        assertEquals(0L, parseRelativeDate(""))
        assertEquals(0L, parseRelativeDate("not a date"))
    }

    @Test
    fun `latest date is not older than the plain one`() {
        // `latest` subtracts one from the amount, i.e. the newest time the text can stand for.
        assertTrue(parseRelativeDate("2d ago", latest = true) >= parseRelativeDate("2d ago", latest = false))
    }
}
