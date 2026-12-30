// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT
//
// parseJson refuses a document nested deeper than MAX_JSON_DEPTH before parsing it, so no tree the library keeps,
// stores (a token response in the token cache) or serializes again can exhaust the stack.

package net.rcbj.oidccaep

import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test

class JsonDepthTests {
    private fun nested(depth: Int) = "[".repeat(depth) + "]".repeat(depth)

    @Test fun testTheDepthLimit() {
        parseJson(nested(MAX_JSON_DEPTH))
        parseJson("{\"a\":${nested(MAX_JSON_DEPTH - 1)}}")
        for (text in listOf(nested(MAX_JSON_DEPTH + 1), "{\"a\":${nested(MAX_JSON_DEPTH)}}", nested(50_000))) {
            try {
                parseJson(text)
                fail(text.take(20))
            } catch (e: IllegalArgumentException) {
            }
        }
        // Brackets inside strings, escaped quotes included, are not nesting.
        assertFalse(jsonNestingExceeds("[\"" + "[".repeat(100) + "\\\"" + "{".repeat(100) + "\"]", MAX_JSON_DEPTH))
        assertTrue(jsonNestingExceeds(nested(3), 2))
        assertEquals(1, (parseJson("[\"[[[[\"]") as kotlinx.serialization.json.JsonArray).size)
    }

    /** A token response with a deeply nested member is refused as a bad response, not a crash. */
    @Test fun testADeeplyNestedTokenResponseIsRefused() = runBlocking {
        val op = StubOP()
        op.rawTokenResponse = { it.replaceFirst("{", "{\"x\":${nested(50_000)},") }
        val client = makeClient(op)
        try {
            client.authorize(StubBrowser(op))
            fail("a deeply nested token response was accepted")
        } catch (e: OIDCError) {
        }
        // The same response without the member signs in.
        op.rawTokenResponse = null
        assertEquals("user-1", client.authorize(StubBrowser(op)).tokenSet.claims?.string("sub"))
    }
}
