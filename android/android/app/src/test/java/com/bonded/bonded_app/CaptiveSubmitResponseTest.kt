package com.bonded.bonded_app

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/** Submit-response visibility + onclick field assignments
 * (plan 4.141), from the live LA Fitness FortiGate failure
 * 2026-12-28: JS redirect followed, accept submitted, network
 * never validated, and nothing in diagnostics said what the
 * portal answered or what the submit's onclick did. */
class CaptiveSubmitResponseTest {
    private val portalUrl = "http://172.16.60.1:1000/fgtauth"

    // The live page shape: disclaimer form posting to /, hidden
    // 4Tredir/magic/answer, submit mode_login with an onclick
    // handler (redacted in the capture that motivated this).
    private val laFitnessPage =
            """<html><head><title>LA Fitness</title></head><body>
               <form method="post" action="/">
                 <input type="hidden" name="4Tredir" value="">
                 <input type="hidden" name="magic" value="0123456789abcdef">
                 <input type="hidden" name="answer" value="">
                 <input type="submit" name="mode_login" value="Accept &amp; Connect"
                        onclick="this.form.answer.value=1;">
               </form></body></html>"""

    @Test
    fun classifier_laFitnessFixture_onclickAnswerApplied() {
        val result = classifyCaptivePage(laFitnessPage, portalUrl)
        assertTrue(result is CaptiveClassification.Accept)
        val action = (result as CaptiveClassification.Accept).action
                as CaptiveAction.FormSubmit
        assertEquals("http://172.16.60.1:1000/", action.url)
        assertEquals("POST", action.method)
        assertEquals(
                listOf(
                        "4Tredir" to "",
                        "magic" to "0123456789abcdef",
                        "answer" to "1",
                        "mode_login" to "Accept & Connect",
                ),
                action.fields,
        )
        assertEquals(listOf("answer"), action.appliedOnclickFields)
    }

    @Test
    fun onclickShapes_formsIndexGetElementByIdBracketOnsubmit() {
        fun fieldsFor(formAttrs: String, hidden: String, submitAttrs: String):
                List<Pair<String, String>> {
            val html =
                    """<form method="post" action="/accept" $formAttrs>
                         $hidden
                         <input type="submit" value="Connect" $submitAttrs>
                       </form>"""
            val result = classifyCaptivePage(html, "http://portal.example.net/")
            assertTrue("$result", result is CaptiveClassification.Accept)
            return ((result as CaptiveClassification.Accept).action
                    as CaptiveAction.FormSubmit).fields
        }
        val hidden = """<input type="hidden" name="answer" id="answerId" value="">"""
        assertEquals(
                listOf("answer" to "1"),
                fieldsFor("", hidden, """onclick="document.forms[0].answer.value='1';""""),
        )
        assertEquals(
                listOf("answer" to "yes"),
                fieldsFor(
                        "",
                        hidden,
                        """onclick="document.getElementById('answerId').value=&quot;yes&quot;;"""",
                ),
        )
        assertEquals(
                listOf("answer" to "1"),
                fieldsFor("", hidden, """onclick="this.form['answer'].value=1;""""),
        )
        assertEquals(
                listOf("answer" to "1"),
                fieldsFor(
                        """name="loginForm" onsubmit="document.forms.loginForm.answer.value=1;"""",
                        hidden,
                        "",
                ),
        )
        // onclick runs before onsubmit; the later assignment wins.
        assertEquals(
                listOf("answer" to "2"),
                fieldsFor(
                        """onsubmit="this.form.answer.value=2;"""",
                        hidden,
                        """onclick="this.form.answer.value=1;"""",
                ),
        )
    }

    @Test
    fun onclickRefusals_variableComparisonCommentUnknownCredential() {
        fun classify(submitAttrs: String, extra: String = ""): CaptiveClassification =
                classifyCaptivePage(
                        """<form method="post" action="/accept">
                             <input type="hidden" name="answer" value="">
                             $extra
                             <input type="submit" value="Connect" $submitAttrs>
                           </form>""",
                        "http://portal.example.net/",
                )
        // Variable-built value: ignored, hidden field unchanged.
        var result = classify("""onclick="this.form.answer.value=someVar;"""")
        assertTrue(result is CaptiveClassification.Accept)
        var action = (result as CaptiveClassification.Accept).action
                as CaptiveAction.FormSubmit
        assertEquals(listOf("answer" to ""), action.fields)
        assertTrue(action.appliedOnclickFields.isEmpty())
        // Literal prefix concatenated with a variable: ignored.
        result = classify("""onclick="this.form.answer.value='1'+suffix;"""")
        action = (result as CaptiveClassification.Accept).action
                as CaptiveAction.FormSubmit
        assertEquals(listOf("answer" to ""), action.fields)
        // Comparison and commented-out assignment: ignored.
        result =
                classify(
                        """onclick="if (this.form.answer.value==1) {} /* this.form.answer.value=1; */""""
                )
        action = (result as CaptiveClassification.Accept).action
                as CaptiveAction.FormSubmit
        assertEquals(listOf("answer" to ""), action.fields)
        // Unknown target field: ignored, never invented.
        result = classify("""onclick="this.form.nothere.value=1;"""")
        action = (result as CaptiveClassification.Accept).action
                as CaptiveAction.FormSubmit
        assertEquals(listOf("answer" to ""), action.fields)
        // Handler targeting a credential field: the page bails
        // credential-input exactly as before — never filled.
        result =
                classify(
                        """onclick="this.form.password.value='hunter2';"""",
                        extra = """<input type="password" name="password">""",
                )
        assertTrue(result is CaptiveClassification.Bail)
        assertEquals("credential-input", (result as CaptiveClassification.Bail).reason)
    }

    @Test
    fun runner_submitResponseLoggedAndCarried() {
        val logs = mutableListOf<String>()
        val responsePage =
                """<html><head><title>Authentication Failed</title></head><body>
                   <p>Please accept the disclaimer.</p></body></html>"""
        val runner =
                CaptiveCountdownRunner(
                        fetch = { CaptiveFetchedPage(200, portalUrl, laFitnessPage) },
                        submit = {
                            CaptiveFetchedPage(
                                    200,
                                    "http://172.16.60.1:1000/?magic=querysecret1",
                                    responsePage,
                            )
                        },
                        snapshot = { CaptivePageSnapshot(it.body, it.url) },
                        clockMs = { 0L },
                        sleepMs = {},
                        logInfo = { logs.add(it) },
                )
        val outcome = runner.run(CaptivePortalFetcher.PROBE_URL)
        assertTrue(outcome is CaptiveAttemptOutcome.Submitted)
        outcome as CaptiveAttemptOutcome.Submitted
        assertEquals(responsePage, outcome.responsePage?.html)
        assertTrue(logs.any { it.contains("onclick assignments applied fields=[answer]") })
        val responseLog = logs.single { it.contains("submit response") }
        assertTrue(responseLog, responseLog.contains("status=200"))
        assertTrue(responseLog, responseLog.contains("host=172.16.60.1"))
        assertTrue(responseLog, responseLog.contains("path=/"))
        assertTrue(responseLog, responseLog.contains("bodyBytes="))
        assertTrue(responseLog, responseLog.contains("class=bail:no-accept-action"))
        assertFalse(responseLog.contains("querysecret1"))
    }

    @Test
    fun handler_submittedNotValidated_capturesResponsePage() {
        var nowMs = 0L
        val logs = mutableListOf<String>()
        val captures = mutableListOf<Pair<String, String>>()
        val submitted =
                CaptiveAttemptOutcome.Submitted(
                        "172.16.60.1",
                        "Accept & Connect",
                        CaptivePageSnapshot(laFitnessPage, portalUrl),
                        CaptivePageSnapshot(
                                """<html><head><title>Authentication Failed</title></head>
                                   <body><p>response-marker</p>
                                   <script>var logic = 1;</script></body></html>""",
                                "http://172.16.60.1:1000/",
                        ),
                )
        val handler =
                CaptivePortalHandler<String>(
                        budget = CaptiveAttemptBudget(),
                        clockMs = { nowMs },
                        sleepMs = { nowMs += it },
                        isValidated = { false },
                        fetchAndSubmit = { submitted },
                        logInfo = { logs.add(it) },
                        notifyAccepted = {},
                        captureConsent = {
                            CaptiveCaptureConsent(
                                    diagnosticsUploadEnabled = true,
                                    captureToggleOn = true,
                            )
                        },
                        captureSink = { reason, block -> captures.add(reason to block) },
                )
        assertEquals(
                CaptiveHandlerResult.SUBMITTED_NOT_VALIDATED,
                handler.onCaptive("net", "wifi:172.16.60.92", eligible = true),
        )
        // Fingerprint and capture describe the RESPONSE page.
        val fingerprint = logs.single { it.contains("captive-portal fingerprint") }
        assertTrue(fingerprint, fingerprint.contains("title=[Authentication Failed]"))
        val block = captures.single().second
        assertTrue(block.contains("response-marker"))
        assertTrue(block.contains("var logic = 1"))
        assertFalse(block.contains("mode_login"))
    }

    @Test
    fun capture_submitOnclickKeptRedacted_otherHandlersStripped() {
        val page =
                CaptivePageSnapshot(
                        html =
                                """<html><body onload="steal('bodysecret1')">
                                   <form method="post" action="/"
                                         onsubmit="this.form.answer.value=1;">
                                     <input type="hidden" name="answer" value="">
                                     <input type="submit" name="mode_login"
                                            value="Accept &amp; Connect"
                                            onclick="this.form.answer.value=1; var token='handlersecret1';"
                                            onmouseover="hover('hoversecret1')">
                                   </form></body></html>""",
                        pageUrl = portalUrl,
                )
        val block = buildCaptiveCaptureBlock("submitted-not-validated", 1L, page)
        assertTrue(block, block.contains("this.form.answer.value=1"))
        assertFalse(block.contains("handlersecret1"))
        assertFalse(block.contains("bodysecret1"))
        assertFalse(block.contains("hoversecret1"))
        assertFalse(block.contains("steal"))
        assertFalse(block.contains("hover"))
    }

    @Test
    fun fingerprint_hiddenBucketsHandlersTitle() {
        val line =
                captiveStructuralFingerprint(
                        "submitted-not-validated",
                        CaptivePageSnapshot(laFitnessPage, portalUrl),
                        "172.16.60.1",
                )
        assertTrue(line, line.contains("hidden:4Tredir:len=empty"))
        assertTrue(line, line.contains("hidden:magic:len=long"))
        assertTrue(line, line.contains("hidden:answer:len=empty"))
        assertTrue(line, line.contains("handlers=[input:onclick]"))
        assertTrue(line, line.contains("title=[LA Fitness]"))
        assertFalse(line.contains("0123456789abcdef"))
        assertTrue(line.length <= 512)
    }

    @Test
    fun scriptCapture_smallLogicBeforeHugeLibrary() {
        val library = "var lib = 1; // packed library padding\n".repeat(800)
        val page =
                CaptivePageSnapshot(
                        html =
                                "<html><head><script>$library</script>" +
                                        "<script>function showAccept() { return 1; }</script>" +
                                        "<script>var timer = 15;</script>" +
                                        "</head><body></body></html>",
                        pageUrl = portalUrl,
                )
        val section = buildCaptiveScriptsSection(page)
        val logicAt = section.indexOf("showAccept")
        val timerAt = section.indexOf("var timer")
        val libraryAt = section.indexOf("var lib")
        assertTrue(section.take(400), logicAt >= 0 && timerAt >= 0 && libraryAt >= 0)
        assertTrue("logic before library", logicAt < libraryAt)
        assertTrue("timer before library", timerAt < libraryAt)
        // Document-order labels survive the reordering.
        assertTrue(section.contains("script 2 inline"))
        assertTrue(section.contains("script 1 inline"))
    }
}
