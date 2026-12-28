package com.bonded.bonded_app

import java.io.ByteArrayInputStream
import java.io.File
import java.net.InetAddress
import java.net.ServerSocket
import java.net.Socket
import java.net.URL
import java.util.zip.GZIPOutputStream
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/** Captive-portal countdown support + cleartext fetch fix
 * (plan 4.133): classifier disabled/meta-refresh shapes, the
 * wait/poll runner on a fake clock, the raw-socket HTTP client
 * against a loopback fixture, cookie-jar persistence, and the
 * network-security-config regression that would have caught
 * 4.128 never fetching a real portal. */
class CaptiveCountdownTest {
    private val portalUrl = "http://portal.example.net/login"

    private val disabledForm =
            """<html><body><p>Please wait <span id="t">30</span> seconds.</p>
               <form method="post" action="/accept">
                 <input type="hidden" name="token" value="abc">
                 <input type="submit" value="Accept and Continue" disabled>
               </form></body></html>"""

    private val enabledForm = disabledForm.replace(" disabled>", ">")

    private val noButtonPage =
            """<html><body><h1>Welcome</h1><p>Terms of use apply to this
               network. The button will appear shortly, please wait for
               the countdown to finish before continuing to the
               internet.</p></body></html>"""

    private class FakeClock(var nowMs: Long = 0L)

    /** Scripted transport: each fetch returns the next page (the
     * last one repeats); submits are recorded. */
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

    private fun page(body: String, url: String = portalUrl, status: Int = 200) =
            CaptiveFetchedPage(status, url, body)

    private fun runner(
            transport: FakeTransport,
            clock: FakeClock,
            logs: MutableList<String> = mutableListOf(),
            validated: () -> Boolean = { false },
            alive: () -> Boolean = { true },
            onWaiting: () -> Unit = {},
    ) = CaptiveCountdownRunner(
            fetch = { transport.fetch(it) },
            submit = { transport.submits.add(it); CaptiveFetchedPage(200, portalUrl, "") },
            snapshot = { CaptivePageSnapshot(it.body, it.url) },
            isValidated = validated,
            isNetworkAlive = alive,
            clockMs = { clock.nowMs },
            sleepMs = { clock.nowMs += it },
            logInfo = { logs.add(it) },
            onWaiting = onWaiting,
    )

    @Test
    fun classifier_disabledAndHiddenAccepts_flagged() {
        val disabled = classifyCaptivePage(disabledForm, portalUrl)
        assertTrue(disabled is CaptiveClassification.Accept)
        assertTrue((disabled as CaptiveClassification.Accept).action.disabled)

        val hiddenLink =
                classifyCaptivePage(
                        """<p>Wait…</p><a href="/go" style="display:none">Connect</a>""",
                        portalUrl,
                )
        assertTrue(hiddenLink is CaptiveClassification.Accept)
        assertTrue((hiddenLink as CaptiveClassification.Accept).action.disabled)

        val enabled = classifyCaptivePage(enabledForm, portalUrl)
        assertTrue(enabled is CaptiveClassification.Accept)
        assertFalse((enabled as CaptiveClassification.Accept).action.disabled)
    }

    @Test
    fun classifier_metaRefresh_waitOnlyWhenClean() {
        val clean =
                classifyCaptivePage(
                        """<html><head><meta http-equiv="refresh" content="15; url=/next">
                           </head><body><p>Please wait…</p></body></html>""",
                        portalUrl,
                )
        assertTrue(clean is CaptiveClassification.Wait)
        clean as CaptiveClassification.Wait
        assertEquals(15_000L, clean.refreshDelayMs)
        assertEquals("http://portal.example.net/next", clean.refreshUrl)

        // A password field on a refresh page still bails outright.
        val dirty =
                classifyCaptivePage(
                        """<meta http-equiv="refresh" content="5; url=/next">
                           <form action="/login"><input type="password" name="p">
                           <input type="submit" value="Connect"></form>""",
                        portalUrl,
                )
        assertTrue(dirty is CaptiveClassification.Bail)
        assertEquals("credential-input", (dirty as CaptiveClassification.Bail).reason)
    }

    @Test
    fun runner_disabledThenEnabledOnRefetch_submitsAndWaits() {
        val clock = FakeClock()
        val logs = mutableListOf<String>()
        var waitingNotified = 0
        val transport =
                FakeTransport(listOf(page(disabledForm), page(disabledForm), page(enabledForm)))
        val outcome =
                runner(transport, clock, logs, onWaiting = { waitingNotified += 1 })
                        .run(CaptivePortalFetcher.PROBE_URL)
        assertTrue(outcome is CaptiveAttemptOutcome.Submitted)
        // Submitted while disabled (server may enforce its own
        // wait), re-submitted on the poll, submitted enabled.
        assertEquals(3, transport.submits.size)
        assertTrue(transport.submits[0].disabled)
        assertFalse(transport.submits[2].disabled)
        assertEquals(10_000L, clock.nowMs)
        assertEquals(1, waitingNotified)
        assertTrue(logs.any { it.contains("countdown wait start") })
        assertTrue(logs.any { it.contains("outcome=accept") })
    }

    @Test
    fun runner_buttonAbsentThenAppears() {
        val clock = FakeClock()
        val transport = FakeTransport(listOf(page(noButtonPage), page(noButtonPage), page(enabledForm)))
        val outcome = runner(transport, clock).run(CaptivePortalFetcher.PROBE_URL)
        assertTrue(outcome is CaptiveAttemptOutcome.Submitted)
        assertEquals(1, transport.submits.size)
        assertEquals(10_000L, clock.nowMs)
        // Polls re-fetch the portal page URL, not the probe.
        assertEquals(portalUrl, transport.fetchUrls[1])
    }

    @Test
    fun runner_metaRefresh_followedAfterDelay() {
        val clock = FakeClock()
        val refreshPage =
                page(
                        """<html><head><meta http-equiv="refresh" content="12; url=/step2">
                           </head><body><p>Please wait…</p></body></html>"""
                )
        val transport =
                FakeTransport(
                        listOf(
                                refreshPage,
                                page(enabledForm, url = "http://portal.example.net/step2"),
                        )
                )
        val outcome = runner(transport, clock).run(CaptivePortalFetcher.PROBE_URL)
        assertTrue(outcome is CaptiveAttemptOutcome.Submitted)
        assertEquals(12_000L, clock.nowMs)
        assertEquals("http://portal.example.net/step2", transport.fetchUrls[1])
    }

    @Test
    fun runner_countdownNeverCompletes_countdownTimeoutBail() {
        val clock = FakeClock()
        val transport = FakeTransport(listOf(page(noButtonPage)))
        val outcome = runner(transport, clock).run(CaptivePortalFetcher.PROBE_URL)
        assertTrue(outcome is CaptiveAttemptOutcome.Bailed)
        outcome as CaptiveAttemptOutcome.Bailed
        assertEquals("countdown-timeout", outcome.reason)
        assertEquals("last=no-accept-action", outcome.detail)
        // Last fetched page rides along for fingerprint/capture.
        assertEquals(noButtonPage, outcome.page?.html)
        assertTrue(clock.nowMs >= 90_000L)
        assertTrue(transport.submits.isEmpty())
    }

    @Test
    fun runner_passwordAppearsMidWait_bailsImmediately() {
        val clock = FakeClock()
        val passwordPage =
                page(
                        """<form method="post" action="/login">
                             <input type="text" name="username">
                             <input type="password" name="password">
                             <input type="submit" value="Connect">
                           </form>"""
                )
        val transport = FakeTransport(listOf(page(noButtonPage), passwordPage))
        val outcome = runner(transport, clock).run(CaptivePortalFetcher.PROBE_URL)
        assertTrue(outcome is CaptiveAttemptOutcome.Bailed)
        assertEquals("credential-input", (outcome as CaptiveAttemptOutcome.Bailed).reason)
        assertEquals(5_000L, clock.nowMs)
        assertTrue(transport.submits.isEmpty())
    }

    @Test
    fun runner_validatedByOtherMeans_abortsWait() {
        val clock = FakeClock()
        val transport = FakeTransport(listOf(page(noButtonPage)))
        val outcome =
                runner(transport, clock, validated = { clock.nowMs >= 7_000L })
                        .run(CaptivePortalFetcher.PROBE_URL)
        assertTrue(outcome is CaptiveAttemptOutcome.AlreadyValidated)
        // Aborted during the second poll sleep, not at its end.
        assertEquals(7_000L, clock.nowMs)
        assertEquals(2, transport.fetchUrls.size)
    }

    @Test
    fun runner_networkLost_abortsWait() {
        val clock = FakeClock()
        val transport = FakeTransport(listOf(page(disabledForm)))
        val outcome =
                runner(transport, clock, alive = { clock.nowMs < 3_000L })
                        .run(CaptivePortalFetcher.PROBE_URL)
        assertTrue(outcome is CaptiveAttemptOutcome.Bailed)
        assertEquals("network-lost", (outcome as CaptiveAttemptOutcome.Bailed).reason)
        assertEquals(3_000L, clock.nowMs)
    }

    @Test
    fun runner_disqualifyingPage_neverWaits() {
        val clock = FakeClock()
        val transport =
                FakeTransport(
                        listOf(
                                page(
                                        """<form action="/a">
                                             <label><input type="checkbox" name="t"> Agree</label>
                                             <input type="submit" value="Connect" disabled>
                                           </form>"""
                                )
                        )
                )
        val outcome = runner(transport, clock).run(CaptivePortalFetcher.PROBE_URL)
        assertTrue(outcome is CaptiveAttemptOutcome.Bailed)
        assertEquals("checkbox-input", (outcome as CaptiveAttemptOutcome.Bailed).reason)
        assertEquals(0L, clock.nowMs)
        assertEquals(1, transport.fetchUrls.size)
    }

    @Test
    fun cookieJar_persistsAcrossPolls_scopedByDomainAndPath() {
        val jar = CaptiveCookieJar()
        jar.store(
                URL(portalUrl),
                listOf("session=tok123; Path=/; HttpOnly", "pref=en; Path=/login"),
        )
        // Same jar instance serves every countdown poll fetch.
        assertEquals(
                "session=tok123; pref=en",
                jar.headerFor(URL("http://portal.example.net/login")),
        )
        assertEquals("session=tok123", jar.headerFor(URL("http://portal.example.net/accept")))
        assertEquals(null, jar.headerFor(URL("http://other.example.net/login")))
        assertEquals(listOf("session", "pref"), jar.names())
        // A refreshed cookie replaces, never duplicates.
        jar.store(URL(portalUrl), listOf("session=tok456; Path=/"))
        assertEquals(
                "pref=en; session=tok456",
                jar.headerFor(URL("http://portal.example.net/login")),
        )
    }

    @Test
    fun errorDetail_sanitized_noUrlsOrTokens() {
        val detail =
                sanitizeCaptiveErrorDetail(
                        java.io.IOException(
                                "Cleartext HTTP traffic to portal.example.net not " +
                                        "permitted for http://portal.example.net/login?token=abc123 " +
                                        "session=0123456789abcdef0123456789abcdef"
                        )
                )
        assertTrue(detail!!.contains("Cleartext HTTP traffic"))
        assertFalse(detail.contains("token=abc123"))
        assertFalse(detail.contains("0123456789abcdef0123456789abcdef"))
        assertFalse(detail.contains("http://"))
    }

    @Test
    fun rawHttp_loopbackServer_chunkedAndCookiesAndPost() {
        val requests = mutableListOf<String>()
        val server = ServerSocket(0, 2, InetAddress.getByName("127.0.0.1"))
        val thread =
                Thread {
                    repeat(2) { index ->
                        server.accept().use { socket ->
                            val reader = socket.getInputStream().bufferedReader()
                            val request = StringBuilder()
                            var contentLength = 0
                            while (true) {
                                val line = reader.readLine() ?: break
                                if (line.isEmpty()) break
                                request.append(line).append('\n')
                                if (line.startsWith("Content-Length:", ignoreCase = true)) {
                                    contentLength = line.substringAfter(':').trim().toInt()
                                }
                            }
                            if (contentLength > 0) {
                                val body = CharArray(contentLength)
                                var read = 0
                                while (read < contentLength) {
                                    val n = reader.read(body, read, contentLength - read)
                                    if (n < 0) break
                                    read += n
                                }
                                request.append(String(body, 0, read))
                            }
                            synchronized(requests) { requests.add(request.toString()) }
                            val response =
                                    if (index == 0) {
                                        "HTTP/1.1 302 Found\r\n" +
                                                "Location: /login\r\n" +
                                                "Set-Cookie: session=tok123; Path=/\r\n" +
                                                "Transfer-Encoding: chunked\r\n\r\n" +
                                                "5\r\nhello\r\n0\r\n\r\n"
                                    } else {
                                        "HTTP/1.1 200 OK\r\n" +
                                                "Content-Type: text/html; charset=UTF-8\r\n" +
                                                "Content-Length: 2\r\n\r\nok"
                                    }
                            socket.getOutputStream().write(response.toByteArray())
                            socket.getOutputStream().flush()
                        }
                    }
                }
        thread.isDaemon = true
        thread.start()
        try {
            val base = "http://127.0.0.1:${server.localPort}"
            Socket("127.0.0.1", server.localPort).use { socket ->
                socket.soTimeout = 5_000
                val response =
                        captiveHttpOverSocket(
                                socket,
                                "GET",
                                URL("$base/generate_204"),
                                null,
                                listOf("User-Agent" to "test"),
                                512 * 1024,
                        )
                assertEquals(302, response.status)
                assertEquals("/login", response.header("Location"))
                assertEquals(listOf("session=tok123; Path=/"), response.headersNamed("Set-Cookie"))
                assertEquals("hello", String(response.body))
            }
            Socket("127.0.0.1", server.localPort).use { socket ->
                socket.soTimeout = 5_000
                val response =
                        captiveHttpOverSocket(
                                socket,
                                "POST",
                                URL("$base/accept"),
                                "token=abc&agree=yes",
                                listOf("Cookie" to "session=tok123"),
                                512 * 1024,
                        )
                assertEquals(200, response.status)
                assertEquals("ok", String(response.body))
            }
            thread.join(5_000)
            synchronized(requests) {
                assertTrue(requests[0].startsWith("GET /generate_204 HTTP/1.1"))
                assertTrue(requests[0].contains("Accept-Encoding: identity"))
                assertTrue(requests[1].startsWith("POST /accept HTTP/1.1"))
                assertTrue(requests[1].contains("Cookie: session=tok123"))
                assertTrue(requests[1].contains("token=abc&agree=yes"))
            }
        } finally {
            server.close()
        }
    }

    @Test
    fun rawHttpParser_gzipAnd204AndCap() {
        val gzipped =
                java.io.ByteArrayOutputStream().also { bytes ->
                    GZIPOutputStream(bytes).use { it.write("portal".toByteArray()) }
                }.toByteArray()
        val head =
                ("HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\n" +
                                "Content-Length: ${gzipped.size}\r\n\r\n")
                        .toByteArray()
        val response =
                parseCaptiveHttpResponse(ByteArrayInputStream(head + gzipped), 1024)
        assertEquals("portal", String(response.body))

        val noContent =
                parseCaptiveHttpResponse(
                        ByteArrayInputStream("HTTP/1.1 204 No Content\r\n\r\n".toByteArray()),
                        1024,
                )
        assertEquals(204, noContent.status)
        assertEquals(0, noContent.body.size)

        val capped =
                parseCaptiveHttpResponse(
                        ByteArrayInputStream(
                                "HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\n"
                                        .toByteArray() + ByteArray(100) { 'x'.code.toByte() }
                        ),
                        10,
                )
        assertEquals(10, capped.body.size)
    }

    /** The 4.128 root cause: the probe is plain HTTP, the network
     * security config permits cleartext only for named domains
     * (not the probe host, not arbitrary portal hosts), and
     * HttpURLConnection therefore threw before any page arrived.
     * Invariant: either cleartext is permitted for the probe host
     * by config, or plain-HTTP captive fetches bypass
     * HttpURLConnection via the raw-socket client. Neither held
     * in 4.128. */
    @Test
    fun cleartextRegression_probeFetchableUnderSecurityConfig() {
        val configFile =
                listOf(
                                File("src/main/res/xml/network_security_config.xml"),
                                File("app/src/main/res/xml/network_security_config.xml"),
                                File(
                                        "android/android/app/src/main/res/xml/" +
                                                "network_security_config.xml"
                                ),
                        )
                        .firstOrNull { it.exists() }
        assertTrue("network_security_config.xml not found from ${File(".").absolutePath}",
                configFile != null)
        val config = configFile!!.readText()
        val probeHost = URL(CaptivePortalFetcher.PROBE_URL).host
        val cleartextForProbe =
                Regex(
                                "<base-config[^>]*cleartextTrafficPermitted\\s*=\\s*\"true\""
                        )
                        .containsMatchIn(config) ||
                        (config.contains(probeHost) &&
                                config.contains("cleartextTrafficPermitted=\"true\""))
        assertTrue(
                "plain-HTTP probe must be fetchable: config permits cleartext " +
                        "for $probeHost, or the fetcher uses the raw-socket client",
                cleartextForProbe || captiveUsesRawSocket(CaptivePortalFetcher.PROBE_URL),
        )
        // And HTTPS must stay on the verified path.
        assertFalse(captiveUsesRawSocket("https://portal.example.net/login"))
    }
}
