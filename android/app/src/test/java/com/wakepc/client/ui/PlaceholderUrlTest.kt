package com.wakepc.client.ui

import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class PlaceholderUrlTest {
    @Test
    fun detectsExampleDomains() {
        assertTrue(isPlaceholderUrl("https://example.com"))
        assertTrue(isPlaceholderUrl("https://wake.EXAMPLE.org/"))
        assertFalse(isPlaceholderUrl("https://wake.home.test"))
        assertFalse(isPlaceholderUrl("http://192.168.1.10:8080"))
        assertFalse(isPlaceholderUrl("https://notexample.com"))
        assertFalse(isPlaceholderUrl("not a url"))
    }
}
