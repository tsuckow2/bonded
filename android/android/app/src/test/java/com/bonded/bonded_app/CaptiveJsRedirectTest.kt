package com.bonded.bonded_app

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/** Simple JS redirect following (plan 4.140): parser shapes,
 * setTimeout delay, scheme refusal, loop cap, target-page
 * reclassification, unchanged js-shell early bail. Runner tests
 * reuse the fake-clock pattern from CaptiveCountdownTest. */
class CaptiveJsRedirectTest {
    private val probeUrl = "http://connectivitycheck.gstatic.com/generate_204"

    // The live capture, verbatim shape (gateway IP as captured
    // class; redacted only in the diagnostics copy).
    private val fortigatePage =
            """<html><body><script language="JavaScript">window.location="http://172.16.60.1:1000/fgtauth";</script></body></html>"""

    private val enabledForm =
            """<html><body><form method="post" action="/accept">
                 <input type="hidden" name="token" value="abc">
                 <input type="submit" value="Accept and Continue">
               </form></body></html>"""

    private class FakeClock(var nowMs: Long = 0L)

    private class FakeTransport(pages: List<CaptiveFetchedPage>) {
        private val queue = ArrayDeque(pages)
        private var last: CaptiveFetchedPage = pages.last()
        val fetchUrls = mutableListOf<String>()
        val submits = mutableListOf<CaptiveAction>()

        fun fetch(url: String): CaptiveFetchedPage {
            fetchUrls.add(url)
            if (queue.isNotEmpty()) last = queue.removeFirst()
            return last
        }
    }

    private fun page(body: String, url: String) = CaptiveFetchedPage(200, url, body)

    private fun runner(
            transport: FakeTransport,
            clock: FakeClock,
            logs: MutableList<String> = mutableListOf(),
    ) = CaptiveCountdownRunner(
            fetch = { transport.fetch(it) },
            submit = { transport.submits.add(it); CaptiveFetchedPage(200, probeUrl, "") },
            snapshot = { CaptivePageSnapshot(it.body, it.url) },
            clockMs = { clock.nowMs },
            sleepMs = { clock.nowMs += it },
            logInfo = { logs.add(it) },
    )

    @Test
    fun parser_fortigateFixture() {
        val parsed = parseJsRedirect(fortigatePage, probeUrl)
        assertEquals(0L to "http://172.16.60.1:1000/fgtauth", parsed)
        val classified = classifyCaptivePage(fortigatePage, probeUrl)
        assertTrue(classified is CaptiveClassification.Wait)
        classified as CaptiveClassification.Wait
        assertEquals("js-redirect", classified.reason)
        assertEquals("http://172.16.60.1:1000/fgtauth", classified.refreshUrl)
        assertEquals(0L, classified.refreshDelayMs)
    }

    @Test
    fun parser_shapes() {
        fun target(script: String, base: String = "http://portal.example.net/login") =
                parseJsRedirect("<script>$script</script>", base)?.second

        assertEquals("http://portal.example.net/next", target("location = '/next';"))
        assertEquals(
                "http://portal.example.net/next",
                target("document.location.href = \"/next\";"),
        )
        assertEquals(
                "http://portal.example.net/next",
                target("self.location.replace('/next')"),
        )
        assertEquals(
                "https://portal.example.net/next",
                target("top.location.assign('https://portal.example.net/next')"),
        )
        assertEquals(
                "http://portal.example.net/auth?x=1",
                target("""window.location = "/auth" + "?x=1";"""),
        )
        assertEquals(
                "http://portal.example.net/next",
                target("window.location='\\/next';"),
        )
        // Relative against the page path.
        assertEquals(
                "http://portal.example.net/step2",
                target("location.href='step2'"),
        )
    }

    @Test
    fun parser_refusals() {
        fun parsed(script: String) =
                parseJsRedirect("<script>$script</script>", "http://portal.example.net/")

        assertNull(parsed("""window.location = "javascript:alert(1)";"""))
        assertNull(parsed("""window.location = "data:text/html,hi";"""))
        assertNull(parsed("""window.location = "file:///etc/passwd";"""))
        // Variable-built URL: literal prefix is not the target.
        assertNull(parsed("""window.location = "/auth?tok=" + token;"""))
        assertNull(parsed("""window.location = targetUrl;"""))
        assertNull(parsed("""window.location = `/auth/${'$'}{id}`;"""))
        // Comparison is not navigation.
        assertNull(parsed("""if (location.href == "/next") { go(); }"""))
        // Commented out.
        assertNull(parsed("""// window.location = "/next";"""))
        assertNull(parsed("""/* location.replace('/next') */"""))
        // External script body is not inline JS.
        assertNull(
                parseJsRedirect(
                        """<script src="/app.js">window.location="/next";</script>""",
                        "http://portal.example.net/",
                )
        )
        // Non-JS script type.
        assertNull(
                parseJsRedirect(
                        """<script type="application/json">{"x":"location='/next'"}</script>""",
                        "http://portal.example.net/",
                )
        )
    }

    @Test
    fun parser_setTimeoutDelay() {
        fun parsed(script: String) =
                parseJsRedirect("<script>$script</script>", "http://portal.example.net/login")

        assertEquals(
                15_000L to "http://portal.example.net/next",
                parsed("""setTimeout(function(){ window.location = "/next"; }, 15000);"""),
        )
        assertEquals(
                5_000L to "http://portal.example.net/next",
                parsed("""setTimeout(() => { location.replace('/next'); }, 5000);"""),
        )
        assertEquals(
                3_000L to "http://portal.example.net/next",
                parsed("""setTimeout("window.location='/next'", 3000);"""),
        )
        // Immediate beats delayed.
        assertEquals(
                0L to "http://portal.example.net/now",
                parsed(
                        """setTimeout(function(){ location="/later"; }, 9000);
                           window.location = "/now";"""
                ),
        )
    }

    @Test
    fun runner_fortigateRedirect_reachesPortalAndAccepts() {
        val clock = FakeClock()
        val logs = mutableListOf<String>()
        val transport =
                FakeTransport(
                        listOf(
                                page(fortigatePage, probeUrl),
                                page(enabledForm, "http://172.16.60.1:1000/fgtauth"),
                        )
                )
        val outcome = runner(transport, clock, logs).run(probeUrl)
        assertTrue(outcome is CaptiveAttemptOutcome.Submitted)
        assertEquals(1, transport.submits.size)
        // Immediate: no poll sleep before following.
        assertEquals(0L, clock.nowMs)
        assertEquals("http://172.16.60.1:1000/fgtauth", transport.fetchUrls[1])
        assertTrue(logs.any { it.contains("js redirect host=172.16.60.1 delayMs=0") })
    }

    @Test
    fun runner_delayedJsRedirect_waitsRealDelay() {
        val clock = FakeClock()
        val transport =
                FakeTransport(
                        listOf(
                                page(
                                        """<script>setTimeout(function(){
                                             window.location="/next"; }, 15000);</script>""",
                                        "http://portal.example.net/login",
                                ),
                                page(enabledForm, "http://portal.example.net/next"),
                        )
                )
        val outcome = runner(transport, clock).run(probeUrl)
        assertTrue(outcome is CaptiveAttemptOutcome.Submitted)
        assertEquals(15_000L, clock.nowMs)
    }

    @Test
    fun runner_jsRedirectToPasswordPage_bails() {
        val clock = FakeClock()
        val transport =
                FakeTransport(
                        listOf(
                                page(fortigatePage, probeUrl),
                                page(
                                        """<form method="post" action="/login">
                                             <input type="text" name="username">
                                             <input type="password" name="password">
                                             <input type="submit" value="Connect">
                                           </form>""",
                                        "http://172.16.60.1:1000/fgtauth",
                                ),
                        )
                )
        val outcome = runner(transport, clock).run(probeUrl)
        assertTrue(outcome is CaptiveAttemptOutcome.Bailed)
        assertEquals("credential-input", (outcome as CaptiveAttemptOutcome.Bailed).reason)
        assertTrue(transport.submits.isEmpty())
    }

    @Test
    fun runner_jsRedirectLoop_capped() {
        val clock = FakeClock()
        fun bounce(to: String) =
                page(
                        """<script>window.location="$to";</script>""",
                        if (to.endsWith("/b")) "http://portal.example.net/a"
                        else "http://portal.example.net/b",
                )
        val transport =
                FakeTransport(
                        listOf(
                                bounce("http://portal.example.net/b"),
                                bounce("http://portal.example.net/a"),
                                bounce("http://portal.example.net/b"),
                                bounce("http://portal.example.net/a"),
                                bounce("http://portal.example.net/b"),
                                bounce("http://portal.example.net/a"),
                                bounce("http://portal.example.net/b"),
                        )
                )
        val outcome = runner(transport, clock).run(probeUrl)
        assertTrue(outcome is CaptiveAttemptOutcome.Bailed)
        assertEquals("redirect-loop", (outcome as CaptiveAttemptOutcome.Bailed).reason)
        // 1 initial fetch + 5 follows, then the cap fires.
        assertEquals(6, transport.fetchUrls.size)
        assertTrue(transport.submits.isEmpty())
    }

    @Test
    fun runner_unchangedJsShell_bailsEarly() {
        val clock = FakeClock()
        val shell =
                page(
                        """<html><body><script src="/app.js"></script>
                           <div id="root"></div></body></html>""",
                        "http://portal.example.net/login",
                )
        val transport = FakeTransport(listOf(shell))
        val outcome = runner(transport, clock).run(probeUrl)
        assertTrue(outcome is CaptiveAttemptOutcome.Bailed)
        outcome as CaptiveAttemptOutcome.Bailed
        assertEquals("js-shell", outcome.reason)
        // 30 s of identical polls, not the full 90 s cap.
        assertEquals(30_000L, clock.nowMs)
    }
}
