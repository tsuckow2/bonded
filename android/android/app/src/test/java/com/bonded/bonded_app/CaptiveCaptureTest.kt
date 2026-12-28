package com.bonded.bonded_app

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/** Captive-portal bail capture slice 2 (plan 4.128): redaction
 * fixtures, capture gating, structural fingerprint, size cap.
 * All pure — no Android, no network. Redaction bias is
 * over-redact: a miss is a privacy bug. */
class CaptiveCaptureTest {

    @Test
    fun hiddenAndPrefilledValues_strippedNameTypeKept() {
        val html =
                """
                <form method="post" action="/guest">
                  <input type="hidden" name="session_token" value="hiddensecretvalue1">
                  <input type="text" name="room" value="412">
                  <input type="text" name="lastname" value="PrefilledSurname">
                  <input type="email" name="email" value="guest.person@example.com">
                  <input type="password" name="password" value="hunter2secret">
                  <input type="submit" name="go" value="Continue">
                  <button type="submit" name="agree" value="yes-secret">Connect</button>
                  <textarea name="notes">prefilled note text</textarea>
                  <select name="floor"><option value="4">Floor 4 secret</option></select>
                </form>
                """
        val out = redactCaptivePage(html)
        for (secret in
                listOf(
                        "hiddensecretvalue1", "412", "PrefilledSurname",
                        "guest.person@example.com", "hunter2secret", "Continue",
                        "yes-secret", "prefilled note text", "Floor 4 secret",
                )) {
            assertFalse("secret survived: $secret in $out", out.contains(secret))
        }
        assertTrue(out.contains("""name="session_token""""))
        assertTrue(out.contains("""type="hidden""""))
        assertTrue(out.contains("""name="room""""))
        assertTrue(out.contains("""value="""""))
    }

    @Test
    fun urlQueryFragmentUserinfo_strippedEverywhere() {
        val html =
                """
                <form action="https://user:passw0rd@portal.example.net/login?token=querysecret1#fragsecret">
                <a href="/accept?mac=aa:bb:cc:dd:ee:ff&sid=linksecret1#top">Connect</a>
                <img src="https://cdn.example.net/logo.png?v=imgsecret1">
                <a href="javascript:steal('jssecret1')">x</a>
                <a href="mailto:someone@example.com">mail</a>
                <p>Redirect to https://portal.example.net/next?code=textsecret1#done now</p>
                <a :href="'/bound?token=boundsecret1'">bound</a>
                <p>See /relative/path?room=relativesecret1 for details</p>
                </form>
                """
        val out = redactCaptivePage(html)
        for (secret in
                listOf(
                        "querysecret1", "fragsecret", "passw0rd", "linksecret1",
                        "imgsecret1", "jssecret1", "someone@example.com",
                        "textsecret1", "aa:bb:cc:dd:ee:ff", "boundsecret1", "relativesecret1",
                )) {
            assertFalse("secret survived: $secret in $out", out.contains(secret))
        }
        assertTrue(out.contains("https://portal.example.net/login"))
        assertTrue(out.contains("/accept"))
        assertTrue(out.contains("https://cdn.example.net/logo.png"))
    }

    @Test
    fun macIpEmail_redacted() {
        val html =
                """
                <p>MAC aa:bb:cc:dd:ee:ff / AA-BB-CC-DD-EE-FF / aabb.ccdd.eeff / a1b2c3d4e5f6</p>
                <p>IPv4 192.168.1.123 and 10.0.0.5/24</p>
                <p>IPv6 2001:db8:85a3:0000:0000:8a2e:0370:7334 and fe80::1ff:fe23:4567 and ::1</p>
                <p>Contact guest.person+tag@example.co.uk or admin@portal.local</p>
                <p>Your room: 412</p>
                """
        val out = redactCaptivePage(html)
        for (secret in
                listOf(
                        "aa:bb:cc:dd:ee:ff", "AA-BB-CC-DD-EE-FF", "aabb.ccdd.eeff",
                        "a1b2c3d4e5f6", "192.168.1.123", "10.0.0.5",
                        "2001:db8", "fe80::1ff", "guest.person+tag@example.co.uk",
                        "admin@portal.local", "412",
                )) {
            assertFalse("secret survived: $secret in $out", out.contains(secret))
        }
    }

    @Test
    fun tokenRuns_redacted() {
        val secrets =
                listOf(
                        "0123456789abcdef0123456789abcdef", // hex
                        "AbCdEfGhIjKlMnOpQrStUv", // mixed-case alnum
                        "aGVsbG8td29ybGQtdGhpcw==", // base64-ish with padding
                        "abcDEF123-_ghiJKL456", // base64url joined
                        "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.signaturepart123", // JWT
                        "123e4567-e89b-12d3-a456-426614174000", // UUID
                        "%41%42%43%44%45%46%47%48", // percent-encoded run
                        "supersecrettokenvalue123",
                )
        val html = secrets.joinToString("\n") { "<p>$it</p>" } +
                "\n<p>token=assignmentsecret1 session: sessionsecret2</p>" +
                "\n<p>Authorization: Bearer bearersecret123</p>"
        val out = redactCaptivePage(html)
        for (secret in secrets + listOf("assignmentsecret1", "sessionsecret2", "bearersecret123")) {
            assertFalse("secret survived: $secret in $out", out.contains(secret))
        }
    }

    @Test
    fun scriptStyleBodiesAndHandlers_strippedTagsKept() {
        val html =
                """
                <html><head>
                <script src="/app.js?ver=scriptsecret1">var t="scriptbodysecret1"; fetch("/x?k=1");</script>
                <style>.x{background:url(/bg.png?k=stylesecret1)} /* stylebodysecret1 */</style>
                <meta name="csrf-token" content="metasecretvalue1">
                </head><body onload="init('handlersecret1')">
                <div class="portal-box" data-session="datasecret1" style="color:red" srcdoc="<p>srcdocsecret1</p>">
                <!-- commentsecret1 -->
                <form action="/accept"><input type="checkbox" name="agree">
                <input type="submit" value="Connect"></form>
                </div>
                <script>unclosedsecret1
                """
        val out = redactCaptivePage(html)
        for (secret in
                listOf(
                        "scriptsecret1", "scriptbodysecret1", "stylesecret1",
                        "stylebodysecret1", "metasecretvalue1", "handlersecret1",
                        "datasecret1", "srcdocsecret1", "commentsecret1",
                        "unclosedsecret1",
                )) {
            assertFalse("secret survived: $secret in $out", out.contains(secret))
        }
        assertTrue(out.contains("<script"))
        assertTrue(out.contains("""src="/app.js""""))
        assertTrue(out.contains("</script>"))
        assertTrue(out.contains("<style"))
        assertTrue(out.contains("""name="agree""""))
    }

    @Test
    fun cookieHeaders_valuesStrippedNamesKept() {
        val html =
                """
                <p>Cookie: sessionid=cookiesecret1; theme=darksecret</p>
                <p>Set-Cookie: portal_auth=setcookiesecret1; Path=/; HttpOnly</p>
                """
        val out = redactCaptivePage(html)
        assertFalse(out.contains("cookiesecret1"))
        assertFalse(out.contains("setcookiesecret1"))
        assertTrue(out.contains("sessionid=[redacted]"))
        assertTrue(out.contains("portal_auth=[redacted]"))
    }

    @Test
    fun secretAbsence_megaFixture() {
        // Every known secret string in the fixture must appear
        // NOWHERE in the redacted page, the capture block, or the
        // structural fingerprint.
        val secrets =
                listOf(
                        "hiddenTokenValue99", "Room412Secret", "SurnameSecret",
                        "guest.secret@example.com", "queryTokenSecret99",
                        "aa:bb:cc:dd:ee:ff", "192.168.44.55",
                        "2001:db8:1234:5678:9abc:def0:1234:5678",
                        "scriptEmbeddedSecret99", "cookieValueSecret99",
                        "redirectTokenSecret99", "dataAttrSecret99",
                        "handlerSecret99", "metaTokenSecret99",
                )
        val page =
                CaptivePageSnapshot(
                        html =
                                """
                                <html><head><title>Hotel Wi-Fi</title>
                                <meta name="csrf-token" content="metaTokenSecret99">
                                <script>var mac="aa:bb:cc:dd:ee:ff"; var s="scriptEmbeddedSecret99";</script>
                                </head><body onload="go('handlerSecret99')">
                                <h1>Welcome guest.secret@example.com</h1>
                                <p>Device aa:bb:cc:dd:ee:ff at 192.168.44.55 /
                                   2001:db8:1234:5678:9abc:def0:1234:5678</p>
                                <form method="post" action="/login?token=queryTokenSecret99">
                                  <input type="hidden" name="tok" value="hiddenTokenValue99">
                                  <input type="text" name="room" value="Room412Secret">
                                  <input type="text" name="lastname" value="SurnameSecret">
                                  <input type="checkbox" name="agree" data-x="dataAttrSecret99">
                                  <input type="submit" value="Connect">
                                </form>
                                <p>Cookie: sid=cookieValueSecret99</p>
                                </body></html>
                                """,
                        pageUrl = "http://portal.example.net/login?token=queryTokenSecret99",
                        redirectChain =
                                listOf(
                                        "http://connectivitycheck.gstatic.com/generate_204",
                                        "http://portal.example.net/login?token=redirectTokenSecret99",
                                ),
                        cookieNames = listOf("sid", "portal_auth"),
                )
        val outputs =
                listOf(
                        redactCaptivePage(page.html),
                        buildCaptiveCaptureBlock("checkbox-input", 1_700_000_000_000L, page),
                        captiveStructuralFingerprint("checkbox-input", page, "portal.example.net"),
                )
        for (output in outputs) {
            for (secret in secrets) {
                assertFalse("secret survived: $secret in $output", output.contains(secret))
            }
        }
        val block = outputs[1]
        assertTrue(block.contains("=== captive-portal capture begin"))
        assertTrue(block.contains("reason=checkbox-input"))
        assertTrue(block.contains("ts=1700000000000"))
        assertTrue(block.contains("=== captive-portal capture end ==="))
        assertTrue(block.contains("cookies: sid,portal_auth"))
        assertTrue(block.contains("page: http://portal.example.net/login"))
    }

    @Test
    fun sizeCap_truncatesWithMarkerWithinCap() {
        val big = "<html><body>" + "<p>terms and conditions apply here</p>".repeat(4000) +
                "</body></html>"
        val out = redactCaptivePage(big)
        assertTrue(out.toByteArray(Charsets.UTF_8).size <= CAPTIVE_CAPTURE_MAX_BYTES)
        assertTrue(out.contains("[truncated:"))
        // Small explicit cap, multibyte content: still within cap.
        val unicode = "<p>" + "é".repeat(5000) + "</p>"
        val capped = redactCaptivePage(unicode, maxBytes = 512)
        assertTrue(capped.toByteArray(Charsets.UTF_8).size <= 512)
        assertTrue(capped.contains("[truncated:"))
        // Under the cap: no marker.
        val small = redactCaptivePage("<p>hello</p>")
        assertFalse(small.contains("[truncated:"))
    }

    @Test
    fun fingerprint_structureWithoutValues() {
        val page =
                CaptivePageSnapshot(
                        html =
                                """
                                <html><body>
                                <form method="post" action="/login">
                                  <input type="hidden" name="tok" value="hiddensecret1">
                                  <input type="text" name="room" value="412">
                                  <input type="checkbox" name="agree">
                                  <input type="submit" value="Connect">
                                </form>
                                <a href="/terms">Terms of use</a>
                                <a href="/help">Help</a>
                                </body></html>
                                """,
                        pageUrl = "http://portal.example.net/login",
                )
        val line = captiveStructuralFingerprint("credential-input", page, "portal.example.net")
        assertTrue(line.contains("reason=credential-input"))
        assertTrue(line.contains("host=portal.example.net"))
        assertTrue(line.contains("forms=1"))
        assertTrue(line.contains("hidden:tok"))
        assertTrue(line.contains("text:room"))
        assertTrue(line.contains("checkbox:agree"))
        assertTrue(line.contains("buttons=[Connect]"))
        assertTrue(line.contains("links=[Terms of use,Help]"))
        assertTrue(line.contains("jsShell=false"))
        assertTrue(line.contains("pageBytes="))
        assertFalse(line.contains("hiddensecret1"))
        assertFalse(line.contains(":412"))
        assertTrue("fingerprint must fit the 512-char INFO cap", line.length <= 512)
    }

    @Test
    fun fingerprint_jsShellAndNoPage() {
        val shell =
                CaptivePageSnapshot(
                        html = """<html><head><script src="/a.js"></script></head><body><div id="root"></div></body></html>""",
                        pageUrl = "http://portal.example.net/",
                )
        assertTrue(
                captiveStructuralFingerprint("js-shell", shell, "portal.example.net")
                        .contains("jsShell=true")
        )
        val noPage = captiveStructuralFingerprint("network-error:IOException", null, null)
        assertTrue(noPage.contains("host=?"))
        assertTrue(noPage.contains("forms=0"))
        assertTrue(noPage.contains("pageBytes=0"))
    }

    @Test
    fun captureGate_allThreeRequired() {
        for (attempt in listOf(false, true)) {
            for (diagnostics in listOf(false, true)) {
                for (toggle in listOf(false, true)) {
                    assertEquals(
                            "attempt=$attempt diagnostics=$diagnostics toggle=$toggle",
                            attempt && diagnostics && toggle,
                            captiveCaptureAllowed(attempt, diagnostics, toggle),
                    )
                }
            }
        }
    }

    private class FakeClock(var nowMs: Long = 1_700_000_000_000L) {
        fun advance(ms: Long) {
            nowMs += ms
        }
    }

    private fun captureHandler(
            clock: FakeClock,
            validated: () -> Boolean,
            outcome: CaptiveAttemptOutcome,
            consent: CaptiveCaptureConsent,
            logs: MutableList<String>,
            captures: MutableList<Pair<String, String>>,
    ) = CaptivePortalHandler<String>(
            budget = CaptiveAttemptBudget(),
            clockMs = { clock.nowMs },
            sleepMs = { clock.advance(it) },
            isValidated = { validated() },
            fetchAndSubmit = { outcome },
            logInfo = { logs.add(it) },
            notifyAccepted = {},
            captureConsent = { consent },
            captureSink = { reason, block -> captures.add(reason to block) },
    )

    private fun bailOutcome() =
            CaptiveAttemptOutcome.Bailed(
                    "checkbox-input",
                    "portal.example.net",
                    CaptivePageSnapshot(
                            html = """<form><input type="checkbox" name="agree"><input type="submit" value="Connect"></form>""",
                            pageUrl = "http://portal.example.net/login?token=querysecret1",
                    ),
            )

    @Test
    fun handler_captureFiresOnlyWhenAllGatesHold() {
        val consents =
                listOf(
                        CaptiveCaptureConsent(diagnosticsUploadEnabled = false, captureToggleOn = false),
                        CaptiveCaptureConsent(diagnosticsUploadEnabled = true, captureToggleOn = false),
                        CaptiveCaptureConsent(diagnosticsUploadEnabled = false, captureToggleOn = true),
                        CaptiveCaptureConsent(diagnosticsUploadEnabled = true, captureToggleOn = true),
                )
        for (consent in consents) {
            val clock = FakeClock()
            val logs = mutableListOf<String>()
            val captures = mutableListOf<Pair<String, String>>()
            val handler =
                    captureHandler(clock, { false }, bailOutcome(), consent, logs, captures)
            assertEquals(
                    CaptiveHandlerResult.BAILED,
                    handler.onCaptive("net", "wifi:1", eligible = true),
            )
            val expectCapture =
                    consent.diagnosticsUploadEnabled && consent.captureToggleOn
            assertEquals("consent=$consent", if (expectCapture) 1 else 0, captures.size)
            // Fingerprint rides the bail log regardless of the
            // capture toggle / diagnostics gate.
            assertTrue(
                    "fingerprint missing for consent=$consent: $logs",
                    logs.any { it.contains("captive-portal fingerprint") },
            )
            if (expectCapture) {
                val (reason, block) = captures.single()
                assertEquals("checkbox-input", reason)
                assertTrue(block.contains("captive-portal capture begin"))
                assertFalse(block.contains("querysecret1"))
            }
        }
    }

    @Test
    fun handler_submittedNotValidated_captures_validatedDoesNot() {
        val consent =
                CaptiveCaptureConsent(diagnosticsUploadEnabled = true, captureToggleOn = true)
        val submitted =
                CaptiveAttemptOutcome.Submitted(
                        "portal.example.net",
                        "Connect",
                        CaptivePageSnapshot(
                                html = """<form><input type="submit" value="Connect"></form>""",
                                pageUrl = "http://portal.example.net/",
                        ),
                )
        // Submitted but never validated: capture.
        run {
            val clock = FakeClock()
            val logs = mutableListOf<String>()
            val captures = mutableListOf<Pair<String, String>>()
            val handler = captureHandler(clock, { false }, submitted, consent, logs, captures)
            assertEquals(
                    CaptiveHandlerResult.SUBMITTED_NOT_VALIDATED,
                    handler.onCaptive("net", "wifi:1", eligible = true),
            )
            assertEquals(1, captures.size)
            assertEquals("submitted-not-validated", captures.single().first)
            assertTrue(logs.any { it.contains("captive-portal fingerprint") })
        }
        // Validated: no capture, no fingerprint.
        run {
            val clock = FakeClock()
            val logs = mutableListOf<String>()
            val captures = mutableListOf<Pair<String, String>>()
            var validated = false
            val handler =
                    CaptivePortalHandler<String>(
                            budget = CaptiveAttemptBudget(),
                            clockMs = { clock.nowMs },
                            sleepMs = {
                                clock.advance(it)
                                validated = true
                            },
                            isValidated = { validated },
                            fetchAndSubmit = { submitted },
                            logInfo = { logs.add(it) },
                            notifyAccepted = {},
                            captureConsent = { consent },
                            captureSink = { reason, block -> captures.add(reason to block) },
                    )
            assertEquals(
                    CaptiveHandlerResult.VALIDATED,
                    handler.onCaptive("net", "wifi:1", eligible = true),
            )
            assertTrue(captures.isEmpty())
            assertFalse(logs.any { it.contains("fingerprint") })
        }
    }

    @Test
    fun handler_oneCapturePerAttempt() {
        val consent =
                CaptiveCaptureConsent(diagnosticsUploadEnabled = true, captureToggleOn = true)
        val clock = FakeClock()
        val logs = mutableListOf<String>()
        val captures = mutableListOf<Pair<String, String>>()
        val handler = captureHandler(clock, { false }, bailOutcome(), consent, logs, captures)
        assertEquals(
                CaptiveHandlerResult.BAILED,
                handler.onCaptive("net", "wifi:1", eligible = true),
        )
        assertEquals(1, captures.size)
        // Immediate retry is budget-denied: no second capture.
        assertEquals(
                CaptiveHandlerResult.BUDGET_DENIED,
                handler.onCaptive("net", "wifi:1", eligible = true),
        )
        assertEquals(1, captures.size)
        // Next spaced attempt: exactly one more.
        clock.advance(300_000L)
        assertEquals(
                CaptiveHandlerResult.BAILED,
                handler.onCaptive("net", "wifi:1", eligible = true),
        )
        assertEquals(2, captures.size)
    }

    @Test
    fun handler_noPageNoCapture() {
        val consent =
                CaptiveCaptureConsent(diagnosticsUploadEnabled = true, captureToggleOn = true)
        val clock = FakeClock()
        val logs = mutableListOf<String>()
        val captures = mutableListOf<Pair<String, String>>()
        val handler =
                captureHandler(
                        clock,
                        { false },
                        CaptiveAttemptOutcome.Bailed("network-error:IOException", null),
                        consent,
                        logs,
                        captures,
                )
        assertEquals(
                CaptiveHandlerResult.BAILED,
                handler.onCaptive("net", "wifi:1", eligible = true),
        )
        assertTrue(captures.isEmpty())
        assertTrue(logs.any { it.contains("captive-portal fingerprint") })
    }

    @Test
    fun extractScripts_inlineExternalTypesAndResolution() {
        val html =
                """
                <html><head>
                <script>var countdown = 15;</script>
                <script src="/portal.js?ver=abc"></script>
                <script type="module" src="https://portal.example.net/mod.js"></script>
                <script type="application/ld+json">{"name":"jsonldsecret1"}</script>
                <script type="importmap">{"imports":{}}</script>
                <script src="javascript:alert(1)"></script>
                <script src="//cdn.example.net/lib.js"></script>
                </head><body><script>showButton();</script></body></html>
                """
        val refs = extractCaptiveScripts(html, "http://portal.example.net/login")
        assertEquals(5, refs.size)
        assertEquals("var countdown = 15;", refs[0].inlineBody)
        assertEquals("http://portal.example.net/portal.js?ver=abc", refs[1].sourceUrl)
        assertEquals("https://portal.example.net/mod.js", refs[2].sourceUrl)
        assertEquals("http://cdn.example.net/lib.js", refs[3].sourceUrl)
        assertEquals("showButton();", refs[4].inlineBody)
    }

    @Test
    fun scriptCapture_secretAbsenceInlineExternalAndSrcQuery() {
        // JS-specific secret-absence: embedded tokens in inline
        // script, external script, and src URL query must appear
        // nowhere in the capture block or fingerprint, while the
        // countdown/button logic shape survives.
        val secrets =
                listOf(
                        "inlineTokenSecret99", "csrfValueSecret99",
                        "externalSessionSecret99", "srcQuerySecret99",
                        "aa:bb:cc:dd:ee:ff", "guest.secret@example.com",
                        "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.signaturepart",
                )
        val page =
                CaptivePageSnapshot(
                        html =
                                """
                                <html><head>
                                <script src="/portal.js?token=srcQuerySecret99"></script>
                                <script src="https://cdn.example.net/lib.js?k=srcQuerySecret99"></script>
                                <script>
                                  var csrfToken = "csrfValueSecret99";
                                  var cfg = {sessionId: 'inlineTokenSecret99', mac: "aa:bb:cc:dd:ee:ff"};
                                  var jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.signaturepart";
                                  var mail = "guest.secret@example.com";
                                  let secs = 15;
                                  const timer = setInterval(() => {
                                    secs -= 1;
                                    if (secs <= 0) { clearInterval(timer); showAccept(); }
                                  }, 1000);
                                  fetch("//portal.example.net/poll?token=srcQuerySecret99");
                                </script>
                                </head><body><div id="root"></div></body></html>
                                """,
                        pageUrl = "http://portal.example.net/login",
                        scripts =
                                listOf(
                                        CaptiveScriptSnapshot(
                                                sourceUrl =
                                                        "http://portal.example.net/portal.js?token=srcQuerySecret99",
                                                body =
                                                        "var sessionKey = \"externalSessionSecret99\";\n" +
                                                                "function showAccept() { document.getElementById('accept').disabled = false; }",
                                        ),
                                        CaptiveScriptSnapshot(
                                                sourceUrl =
                                                        "https://cdn.example.net/lib.js?k=srcQuerySecret99",
                                                note = "cross-host not fetched",
                                        ),
                                ),
                )
        val block = buildCaptiveCaptureBlock("countdown-timeout", 1_700_000_000_000L, page)
        val fingerprint =
                captiveStructuralFingerprint("countdown-timeout", page, "portal.example.net")
        for (output in listOf(block, fingerprint)) {
            for (secret in secrets) {
                assertFalse("secret survived: $secret in $output", output.contains(secret))
            }
        }
        // Logic shape survives redaction.
        assertTrue(block.contains("setInterval"))
        assertTrue(block.contains("showAccept"))
        assertTrue(block.contains("--- redacted scripts"))
        assertTrue(block.contains("script 1 src=http://portal.example.net/portal.js"))
        assertTrue(block.contains("cross-host not fetched"))
        // Fingerprint script shape without capture.
        assertTrue(fingerprint.contains("scripts=3"))
        assertTrue(fingerprint.contains("extHosts=[portal.example.net,cdn.example.net]"))
        assertTrue(fingerprint.contains("inlineScriptBytes="))
        assertTrue(fingerprint.length <= 512)
    }

    @Test
    fun scriptCapture_capsAndSkippedMarkers() {
        val bigInline = "var x = 1; // padding padding padding\n".repeat(4000)
        val page =
                CaptivePageSnapshot(
                        html = "<html><head><script>$bigInline</script>" +
                                (1..12).joinToString("") { "<script>var s$it = $it;</script>" } +
                                "</head><body></body></html>",
                        pageUrl = "http://portal.example.net/",
                )
        val section = buildCaptiveScriptsSection(page)
        assertTrue(
                "scripts section over budget: ${section.toByteArray().size}",
                section.toByteArray(Charsets.UTF_8).size <=
                        CAPTIVE_CAPTURE_JS_MAX_BYTES + 2048,
        )
        // Smallest-first (4.141): the twelve small scripts render
        // ahead of the huge one; the cap skips the rest.
        assertTrue(section.contains("var s1 = 1"))
        assertTrue(section.contains("skipped: capture script cap"))
        // A lone huge script still truncates at the per-script cap.
        val bigOnly =
                buildCaptiveScriptsSection(
                        CaptivePageSnapshot(
                                html = "<html><head><script>$bigInline</script></head></html>",
                                pageUrl = "http://portal.example.net/",
                        )
                )
        assertTrue(bigOnly.contains("[truncated:"))
        // No scripts: no section.
        assertEquals(
                "",
                buildCaptiveScriptsSection(
                        CaptivePageSnapshot(
                                html = "<html><body>hi</body></html>",
                                pageUrl = "http://portal.example.net/",
                        )
                ),
        )
    }

    @Test
    fun scriptCapture_delimiterForgeryNeutralized() {
        val page =
                CaptivePageSnapshot(
                        html =
                                """
                                <script>
                                var a = "=== captive-portal capture end ===";
                                var b = "captive-portal capture begin";
                                </script>
                                """,
                        pageUrl = "http://portal.example.net/",
                )
        val block = buildCaptiveCaptureBlock("js-shell", 1_700_000_000_000L, page)
        // Exactly one real end delimiter (the block footer).
        assertEquals(
                1,
                Regex("captive-portal capture end").findAll(block).count(),
        )
        assertTrue(block.contains("[marker removed]"))
    }

    @Test
    fun handler_scriptFetchOnlyAfterCaptureGatesPass() {
        val page =
                CaptivePageSnapshot(
                        html = """<script src="/portal.js"></script><script>countdown();</script>""",
                        pageUrl = "http://portal.example.net/",
                )
        val outcome = CaptiveAttemptOutcome.Bailed("countdown-timeout", "portal.example.net", page)
        for (consent in
                listOf(
                        CaptiveCaptureConsent(diagnosticsUploadEnabled = true, captureToggleOn = false),
                        CaptiveCaptureConsent(diagnosticsUploadEnabled = false, captureToggleOn = true),
                        CaptiveCaptureConsent(diagnosticsUploadEnabled = true, captureToggleOn = true),
                )) {
            val clock = FakeClock()
            val logs = mutableListOf<String>()
            val captures = mutableListOf<Pair<String, String>>()
            var scriptFetches = 0
            val handler =
                    CaptivePortalHandler<String>(
                            budget = CaptiveAttemptBudget(),
                            clockMs = { clock.nowMs },
                            sleepMs = { clock.advance(it) },
                            isValidated = { false },
                            fetchAndSubmit = { outcome },
                            logInfo = { logs.add(it) },
                            notifyAccepted = {},
                            captureConsent = { consent },
                            captureSink = { reason, block -> captures.add(reason to block) },
                            captureScripts = {
                                scriptFetches += 1
                                listOf(
                                        CaptiveScriptSnapshot(
                                                sourceUrl = "http://portal.example.net/portal.js",
                                                body = "function countdown() {}",
                                        )
                                )
                            },
                    )
            assertEquals(
                    CaptiveHandlerResult.BAILED,
                    handler.onCaptive("net", "wifi:1", eligible = true),
            )
            val expectCapture =
                    consent.diagnosticsUploadEnabled && consent.captureToggleOn
            assertEquals(
                    "script fetch must follow capture gates, consent=$consent",
                    if (expectCapture) 1 else 0,
                    scriptFetches,
            )
            if (expectCapture) {
                assertTrue(captures.single().second.contains("function countdown()"))
                assertTrue(logs.any { it.contains("capture scripts external=1 fetched=1") })
            }
        }
    }
}
