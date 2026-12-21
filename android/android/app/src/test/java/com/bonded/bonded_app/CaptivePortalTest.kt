package com.bonded.bonded_app

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/** Captive-portal auto-accept slice 1 (plan 4.128): classifier
 * fixtures, eligibility gate, attempt budget, and handler state
 * machine. All pure — no Android, no network. */
class CaptivePortalTest {
    private val page = "http://portal.example.net/login?mac=aa"

    private fun accept(html: String): CaptiveAction {
        val result = classifyCaptivePage(html, page)
        assertTrue("expected Accept, got $result", result is CaptiveClassification.Accept)
        return (result as CaptiveClassification.Accept).action
    }

    private fun bailReason(html: String): String {
        val result = classifyCaptivePage(html, page)
        assertTrue("expected Bail, got $result", result is CaptiveClassification.Bail)
        return (result as CaptiveClassification.Bail).reason
    }

    @Test
    fun simpleForm_hiddenFieldsOnly_accepts() {
        val action =
                accept(
                        """
                        <html><body><h1>Welcome</h1><p>Terms apply.</p>
                        <form method="post" action="/accept">
                          <input type="hidden" name="token" value="abc123">
                          <input type="hidden" name="redir" value="http://example.com/">
                          <input type="submit" value="Accept and Continue">
                        </form></body></html>
                        """
                )
        assertTrue(action is CaptiveAction.FormSubmit)
        action as CaptiveAction.FormSubmit
        assertEquals("http://portal.example.net/accept", action.url)
        assertEquals("POST", action.method)
        assertEquals(
                listOf("token" to "abc123", "redir" to "http://example.com/"),
                action.fields,
        )
    }

    @Test
    fun buttonElement_getForm_submitFieldIncluded() {
        val action =
                accept(
                        """
                        <form action="https://portal.example.net/go">
                          <input type="hidden" name="s" value="1">
                          <button type="submit" name="agree" value="yes">Connect</button>
                        </form>
                        """
                ) as CaptiveAction.FormSubmit
        assertEquals("GET", action.method)
        assertEquals("https://portal.example.net/go", action.url)
        assertEquals(listOf("s" to "1", "agree" to "yes"), action.fields)
    }

    @Test
    fun plainLink_accepts() {
        val action =
                accept(
                        """<html><body><p>Free Wi-Fi</p>
                           <a href="/online?x=1">Get Online</a>
                           <a href="/terms">Terms of use</a></body></html>"""
                )
        assertTrue(action is CaptiveAction.Link)
        assertEquals("http://portal.example.net/online?x=1", action.url)
    }

    @Test
    fun multilingualLabels_accept() {
        assertTrue(accept("""<a href="/a">Aceptar y continuar</a>""") is CaptiveAction.Link)
        assertTrue(
                accept(
                                """<form method="post" action="/a">
                                   <input type="submit" value="Ich stimme zu"></form>"""
                        ) is CaptiveAction.FormSubmit
        )
        assertTrue(accept("""<a href="/a">同意并继续</a>""") is CaptiveAction.Link)
    }

    @Test
    fun passwordForm_bails() {
        assertEquals(
                "credential-input",
                bailReason(
                        """
                        <form method="post" action="/login">
                          <input type="text" name="username">
                          <input type="password" name="password">
                          <input type="submit" value="Connect">
                        </form>
                        """
                ),
        )
    }

    @Test
    fun roomNumberForm_bails() {
        assertEquals(
                "credential-input",
                bailReason(
                        """
                        <form method="post" action="/guest">
                          <input type="number" name="room" placeholder="Room number">
                          <input type="text" name="lastname">
                          <input type="submit" value="Continue">
                        </form>
                        """
                ),
        )
    }

    @Test
    fun checkboxForm_bailsSlice1() {
        assertEquals(
                "checkbox-input",
                bailReason(
                        """
                        <form method="post" action="/accept">
                          <label><input type="checkbox" name="terms"> I agree</label>
                          <input type="submit" value="Connect">
                        </form>
                        """
                ),
        )
    }

    @Test
    fun captchaAndPayment_bail() {
        assertEquals(
                "captcha",
                bailReason(
                        """<form action="/a"><div class="g-recaptcha"></div>
                           <input type="submit" value="Connect"></form>"""
                ),
        )
        assertEquals(
                "payment",
                bailReason(
                        """<p>Enter your credit card to continue</p>
                           <a href="/pay">Continue</a>"""
                ),
        )
    }

    @Test
    fun jsShell_bails() {
        assertEquals(
                "js-shell",
                bailReason(
                        """<html><head><script src="/app.js"></script></head>
                           <body><div id="root"></div></body></html>"""
                ),
        )
    }

    @Test
    fun ambiguous_bails() {
        // Two distinct accept links.
        assertEquals(
                "ambiguous",
                bailReason("""<a href="/free">Connect</a> <a href="/fast">Get Online</a>"""),
        )
        // Accept + Decline submits in one form.
        assertEquals(
                "ambiguous",
                bailReason(
                        """
                        <form method="post" action="/a">
                          <input type="submit" name="yes" value="Accept">
                          <input type="submit" name="no" value="Decline">
                        </form>
                        """
                ),
        )
        // Form accept plus a different accept link.
        assertEquals(
                "ambiguous",
                bailReason(
                        """
                        <form method="post" action="/a">
                          <input type="submit" value="Accept">
                        </form>
                        <a href="/other">Continue</a>
                        """
                ),
        )
        // Multiple forms.
        assertEquals(
                "multiple-forms",
                bailReason(
                        """
                        <form action="/lang"><input type="hidden" name="l" value="en"></form>
                        <form method="post" action="/a">
                          <input type="submit" value="Accept">
                        </form>
                        """
                ),
        )
    }

    @Test
    fun ssoAndUnlabeled_bail() {
        assertEquals(
                "no-accept-action",
                bailReason("""<a href="/oauth">Continue with Google</a>"""),
        )
        assertEquals(
                "no-accept-action",
                bailReason(
                        """<form method="post" action="/a">
                             <input type="hidden" name="t" value="1">
                             <input type="submit" value="Submit">
                           </form>"""
                ),
        )
    }

    @Test
    fun eligibilityGate_matrix() {
        fun eligible(
                toggle: Boolean = true,
                session: Boolean = true,
                transport: CaptiveTransport = CaptiveTransport.WIFI,
                captive: Boolean = true,
                validated: Boolean = false,
                wanted: Boolean = true,
                suspended: Boolean = false,
        ) = captiveEligible(toggle, session, transport, captive, validated, wanted, suspended)

        assertTrue(eligible())
        assertTrue(eligible(transport = CaptiveTransport.ETHERNET))
        assertFalse(eligible(toggle = false))
        assertFalse(eligible(session = false))
        assertFalse(eligible(transport = CaptiveTransport.CELLULAR))
        assertFalse(eligible(captive = false))
        assertFalse(eligible(validated = true))
        assertFalse(eligible(wanted = false))
        assertFalse(eligible(suspended = true))
    }

    @Test
    fun budget_threeAttemptsFiveMinutesApart() {
        val budget = CaptiveAttemptBudget()
        assertTrue(budget.tryAcquire("wifi:1", 0L))
        assertFalse(budget.tryAcquire("wifi:1", 60_000L))
        assertFalse(budget.tryAcquire("wifi:1", 299_999L))
        assertTrue(budget.tryAcquire("wifi:1", 300_000L))
        assertTrue(budget.tryAcquire("wifi:1", 600_000L))
        assertTrue(budget.exhausted("wifi:1"))
        assertFalse(budget.tryAcquire("wifi:1", 900_000L))
        // Other networks have their own budget; reset restores.
        assertTrue(budget.tryAcquire("wifi:2", 900_000L))
        budget.reset("wifi:1")
        assertTrue(budget.tryAcquire("wifi:1", 900_000L))
    }

    private class FakeClock(var nowMs: Long = 0L) {
        fun advance(ms: Long) {
            nowMs += ms
        }
    }

    private fun handler(
            clock: FakeClock,
            validated: () -> Boolean,
            outcome: CaptiveAttemptOutcome,
            logs: MutableList<String>,
            notifications: MutableList<String>,
            budget: CaptiveAttemptBudget = CaptiveAttemptBudget(),
    ) = CaptivePortalHandler<String>(
            budget = budget,
            clockMs = { clock.nowMs },
            sleepMs = { clock.advance(it) },
            isValidated = { validated() },
            fetchAndSubmit = { outcome },
            logInfo = { logs.add(it) },
            notifyAccepted = { notifications.add(it) },
    )

    @Test
    fun handler_validatedAfterSubmit_successAndNotify() {
        val clock = FakeClock()
        val logs = mutableListOf<String>()
        val notifications = mutableListOf<String>()
        var validated = false
        val handler =
                CaptivePortalHandler<String>(
                        budget = CaptiveAttemptBudget(),
                        clockMs = { clock.nowMs },
                        sleepMs = {
                            clock.advance(it)
                            if (clock.nowMs >= 3_000L) validated = true
                        },
                        isValidated = { validated },
                        fetchAndSubmit = {
                            CaptiveAttemptOutcome.Submitted("portal.example.net", "Connect")
                        },
                        logInfo = { logs.add(it) },
                        notifyAccepted = { notifications.add(it) },
                )
        assertEquals(
                CaptiveHandlerResult.VALIDATED,
                handler.onCaptive("net", "wifi:1", eligible = true),
        )
        assertEquals(listOf("portal.example.net"), notifications)
        assertTrue(logs.any { it.contains("validated") })
    }

    @Test
    fun handler_httpSuccessWithoutValidation_isNotSuccess() {
        val clock = FakeClock()
        val logs = mutableListOf<String>()
        val notifications = mutableListOf<String>()
        val handler =
                handler(
                        clock,
                        validated = { false },
                        outcome =
                                CaptiveAttemptOutcome.Submitted(
                                        "portal.example.net",
                                        "Connect",
                                ),
                        logs = logs,
                        notifications = notifications,
                )
        assertEquals(
                CaptiveHandlerResult.SUBMITTED_NOT_VALIDATED,
                handler.onCaptive("net", "wifi:1", eligible = true),
        )
        assertTrue(notifications.isEmpty())
        assertTrue(clock.nowMs >= 30_000L)
    }

    @Test
    fun handler_bailAndToggleOffAndAlreadyValidated() {
        val clock = FakeClock()
        val logs = mutableListOf<String>()
        val notifications = mutableListOf<String>()
        val bailing =
                handler(
                        clock,
                        validated = { false },
                        outcome = CaptiveAttemptOutcome.Bailed("credential-input", "p.example"),
                        logs = logs,
                        notifications = notifications,
                )
        assertEquals(
                CaptiveHandlerResult.BAILED,
                bailing.onCaptive("net", "wifi:1", eligible = true),
        )
        assertTrue(logs.any { it.contains("reason=credential-input") })
        // Toggle off / not eligible: no attempt spent.
        assertEquals(
                CaptiveHandlerResult.NOT_ELIGIBLE,
                bailing.onCaptive("net", "wifi:1", eligible = false),
        )
        // Already validated: abort, no attempt.
        val validatedHandler =
                handler(
                        clock,
                        validated = { true },
                        outcome = CaptiveAttemptOutcome.Submitted("p.example", "Connect"),
                        logs = logs,
                        notifications = notifications,
                )
        assertEquals(
                CaptiveHandlerResult.NOT_ELIGIBLE,
                validatedHandler.onCaptive("net", "wifi:9", eligible = true),
        )
    }

    @Test
    fun handler_budgetDeniesSecondImmediateAttempt() {
        val clock = FakeClock()
        val logs = mutableListOf<String>()
        val notifications = mutableListOf<String>()
        val handler =
                handler(
                        clock,
                        validated = { false },
                        outcome = CaptiveAttemptOutcome.Bailed("js-shell", "p.example"),
                        logs = logs,
                        notifications = notifications,
                )
        assertEquals(
                CaptiveHandlerResult.BAILED,
                handler.onCaptive("net", "wifi:1", eligible = true),
        )
        assertEquals(
                CaptiveHandlerResult.BUDGET_DENIED,
                handler.onCaptive("net", "wifi:1", eligible = true),
        )
        clock.advance(300_000L)
        assertEquals(
                CaptiveHandlerResult.BAILED,
                handler.onCaptive("net", "wifi:1", eligible = true),
        )
    }
}
