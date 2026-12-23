package eu.kanade.tachiyomi.extension.en.comix

import org.junit.Assert.assertEquals
import org.junit.Test

/**
 * The signer signs the exact string it is handed and the server only accepts the sorted
 * form, so a change to this ordering is an auth failure, not a formatting nit.
 */
class CanonicalQueryTest {

    @Test
    fun `keys are sorted`() {
        assertEquals(
            "limit=20&order[number]=desc&page=1",
            canonicalQuery(mapOf("page" to listOf("1"), "limit" to listOf("20"), "order[number]" to listOf("desc"))),
        )
    }

    @Test
    fun `single value keys keep their bare name`() {
        assertEquals("page=1", canonicalQuery(mapOf("page" to listOf("1"))))
    }

    @Test
    fun `multiple values become indexed`() {
        assertEquals("tag[0]=a&tag[1]=b", canonicalQuery(mapOf("tag" to listOf("a", "b"))))
    }

    @Test
    fun `an explicit bracket suffix is dropped for the index form`() {
        assertEquals("tag[0]=a&tag[1]=b", canonicalQuery(mapOf("tag[]" to listOf("a", "b"))))
    }

    @Test
    fun `a single value under an explicit bracket suffix becomes indexed`() {
        // The bracket suffix marks the parameter as a list, so the index form is used even
        // when only one value is present - that is the shape the site's API expects.
        assertEquals("tag[0]=a", canonicalQuery(mapOf("tag[]" to listOf("a"))))
    }

    @Test
    fun `values are not url-encoded here - the signer expects the literal string`() {
        // The caller encodes when building the URL; the signature is over the canonical
        // form, so brackets stay literal.
        assertEquals(
            "keyword=A B&order[relevance]=desc",
            canonicalQuery(mapOf("keyword" to listOf("A B"), "order[relevance]" to listOf("desc"))),
        )
    }
}
