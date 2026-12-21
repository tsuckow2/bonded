package com.bonded.bonded_app

import android.net.Network
import java.io.IOException
import java.net.HttpURLConnection
import java.net.URL
import java.net.URLEncoder
import javax.net.ssl.SSLException

/**
 * Captive-portal auto-accept, slice 1 (plan 4.128).
 *
 * When Android flags a wanted Wi-Fi/ethernet path
 * NET_CAPABILITY_CAPTIVE_PORTAL and the user has opted in (default
 * OFF), fetch the plain-HTTP connectivity probe bound to that exact
 * [Network] (outside the tunnel), follow the portal redirect, and —
 * only when the page is unambiguously a one-click terms accept —
 * submit it. Success is judged solely by the network gaining
 * NET_CAPABILITY_VALIDATED; an HTTP 200 from the portal proves
 * nothing.
 *
 * Deliberately conservative, deterministic, no WebView, no JS:
 * - exactly one plausible accept action (a hidden-fields-only form
 *   with a lexicon-matching submit, or a lexicon-matching link);
 * - bail on any credential/payment/CAPTCHA/checkbox/select/textarea
 *   input, multiple forms, multiple distinct accept actions, JS
 *   shells, TLS errors, or anything ambiguous. Checkbox+button
 *   portals are slice 2.
 * - HTTPS portal pages/submits are fine with a valid certificate
 *   (platform default verifier); any TLS error bails.
 * - attempt budget: 3 per network, at least 5 minutes apart.
 *
 * The classifier, eligibility gate, budget, and handler state
 * machine are pure (no Android APIs) and unit-tested with fixtures;
 * only [CaptivePortalFetcher] touches the network.
 *
 * Slice 2 (bail page capture, CaptiveCapture.kt): every bail /
 * submitted-but-never-validated outcome logs a one-line structural
 * fingerprint, and — only when diagnostics upload is enabled for
 * the record AND the separate capture opt-in is on — a redacted
 * copy of the page rides the diagnostics ring. Raw page content is
 * held in memory for the attempt only and never logged.
 */

/** Transport classes the eligibility gate reasons about, mapped from
 * NetworkCapabilities by the path manager (the android.jar stubs
 * zero the capability constants in unit tests, so the pure logic
 * never sees them). */
internal enum class CaptiveTransport {
    WIFI,
    ETHERNET,
    CELLULAR,
    OTHER,
}

/** The one-click action the classifier approved. [label] is the
 * matched button/link text, kept for the INFO log. */
internal sealed class CaptiveAction {
    abstract val url: String
    abstract val label: String

    data class FormSubmit(
            override val url: String,
            override val label: String,
            val method: String, // "GET" or "POST"
            val fields: List<Pair<String, String>>,
    ) : CaptiveAction()

    data class Link(
            override val url: String,
            override val label: String,
    ) : CaptiveAction()
}

internal sealed class CaptiveClassification {
    data class Accept(val action: CaptiveAction) : CaptiveClassification()

    /** [reason] is a stable machine-readable bail class for logs. */
    data class Bail(val reason: String) : CaptiveClassification()
}

/** Accept/agree/continue/connect lexicon, small multilingual set.
 * Matched against the normalized (lowercased, punctuation-stripped)
 * button/link label: exact match, or the phrase appears as whole
 * words inside the label. */
private val ACCEPT_PHRASES =
        listOf(
                // English
                "accept", "i accept", "agree", "i agree", "accept and continue",
                "agree and continue", "accept terms", "continue", "connect",
                "get online", "get connected", "go online", "access internet",
                "access the internet", "free wifi", "free wi fi", "start browsing",
                "proceed", "join network", "use wifi", "use wi fi", "ok",
                // Spanish / Portuguese
                "aceptar", "acepto", "aceitar", "aceito", "continuar", "conectar",
                "conectarse", "concordo", "estoy de acuerdo",
                // French
                "accepter", "j accepte", "continuer", "se connecter", "connexion",
                // German
                "akzeptieren", "ich stimme zu", "zustimmen", "weiter", "verbinden",
                "kostenlos surfen",
                // Italian
                "accetta", "accetto", "continua", "connetti", "collegati",
                // Dutch
                "accepteren", "akkoord", "doorgaan", "verbinden", "ga verder",
                // Japanese / Chinese / Korean (no word spacing; substring match)
                "同意", "接続", "同意する", "连接", "继续", "同意并继续", "동의", "연결", "계속",
        )

/** Labels that contain an accept word but mean something else —
 * SSO, account creation, payment. Never auto-click these. */
private val REJECT_LABEL_MARKERS =
        listOf(
                "google", "facebook", "apple", "microsoft", "sso", "sign in",
                "log in", "login", "register", "create account", "sign up",
                "pay", "purchase", "buy", "checkout", "voucher", "coupon",
                "member", "guest login", "room",
        )

private fun normalizeLabel(raw: String): String =
        raw.lowercase()
                .replace(Regex("[^\\p{L}\\p{N}]+"), " ")
                .trim()
                .replace(Regex("\\s+"), " ")

private fun isAcceptLabel(rawLabel: String): Boolean {
    val label = normalizeLabel(rawLabel)
    if (label.isEmpty()) return false
    if (REJECT_LABEL_MARKERS.any { marker -> " $label ".contains(" $marker ") || label == marker }) {
        return false
    }
    return ACCEPT_PHRASES.any { phrase ->
        label == phrase ||
                " $label ".contains(" $phrase ") ||
                // CJK phrases have no word boundaries to anchor on.
                (phrase.any { it.code > 0x2FFF } && label.contains(phrase))
    }
}

/** Input types that must never be auto-submitted (slice 1). Hidden
 * and submit are the only allowed types; everything else bails,
 * including checkbox/radio (slice 2) and button/image/reset. */
private fun inputBailReason(type: String, attrs: Map<String, String>): String? {
    val autocomplete = attrs["autocomplete"]?.lowercase().orEmpty()
    if (autocomplete.startsWith("cc-") || autocomplete == "one-time-code") {
        return "payment-or-code-input"
    }
    // Identity markers matter for visible fields (a room-number box
    // is type=text/number and bails below anyway); hidden fields are
    // the portal's own tokens echoed back, whatever they are named.
    if (type != "hidden") {
        val identity =
                listOf(attrs["name"], attrs["id"], attrs["placeholder"], autocomplete)
                        .joinToString(" ")
                        .lowercase()
        if (Regex("pass(word|code)?|user(name)?|e-?mail|phone|tel|room|guest|voucher|coupon|card|cc[-_]|billing|last.?name|surname|access.?code|pin\\b")
                        .containsMatchIn(identity)
        ) {
            return "credential-input"
        }
    }
    return when (type) {
        "hidden", "submit" -> null
        "password", "email", "tel", "text", "search", "url", "number" ->
                "credential-input"
        "checkbox", "radio" -> "checkbox-input"
        else -> "unsupported-input"
    }
}

private data class ParsedTag(val name: String, val attrs: Map<String, String>, val innerText: String)

internal val TAG_REGEX = Regex("""<([a-zA-Z][a-zA-Z0-9]*)\b([^>]*)>""")
private val ATTR_REGEX =
        Regex("""([a-zA-Z-]+)\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'`>]+))""")

internal fun parseAttrs(raw: String): Map<String, String> =
        ATTR_REGEX.findAll(raw).associate { match ->
            match.groupValues[1].lowercase() to
                    decodeEntities(
                            match.groupValues[2].ifEmpty {
                                match.groupValues[3].ifEmpty { match.groupValues[4] }
                            }
                    )
        }

internal fun decodeEntities(text: String): String =
        text.replace("&amp;", "&")
                .replace("&lt;", "<")
                .replace("&gt;", ">")
                .replace("&quot;", "\"")
                .replace("&#39;", "'")
                .replace("&apos;", "'")
                .replace("&nbsp;", " ")
                .replace(Regex("&#(\\d+);")) { match ->
                    match.groupValues[1].toIntOrNull()?.toChar()?.toString() ?: ""
                }
                .replace(Regex("&#x([0-9a-fA-F]+);")) { match ->
                    match.groupValues[1].toIntOrNull(16)?.toChar()?.toString() ?: ""
                }

internal fun visibleText(html: String): String =
        decodeEntities(
                        html.replace(Regex("(?is)<script\\b.*?</script>"), " ")
                                .replace(Regex("(?is)<style\\b.*?</style>"), " ")
                                .replace(Regex("(?s)<[^>]+>"), " ")
                )
                .replace(Regex("\\s+"), " ")
                .trim()

/** Resolve [href] against [baseUrl]; null unless http/https. */
private fun resolveHttpUrl(baseUrl: String, href: String): String? {
    val trimmed = href.trim()
    if (trimmed.isEmpty() || trimmed.startsWith("#")) return null
    val lower = trimmed.lowercase()
    if (lower.startsWith("javascript:") || lower.startsWith("mailto:") ||
                    lower.startsWith("tel:") || lower.startsWith("data:")
    ) {
        return null
    }
    return try {
        val resolved = URL(URL(baseUrl), trimmed)
        if (resolved.protocol == "http" || resolved.protocol == "https") {
            resolved.toString()
        } else {
            null
        }
    } catch (_: Exception) {
        null
    }
}

/**
 * Classify a portal page. Pure: HTML string + the URL it came from
 * in, Accept/Bail out. Conservative by construction — when in
 * doubt, bail and let Android's own sign-in UI handle it.
 */
internal fun classifyCaptivePage(html: String, pageUrl: String): CaptiveClassification {
    val lowerHtml = html.lowercase()
    if (lowerHtml.contains("recaptcha") || lowerHtml.contains("hcaptcha") ||
                    lowerHtml.contains("turnstile") || lowerHtml.contains("captcha")
    ) {
        return CaptiveClassification.Bail("captcha")
    }
    val text = visibleText(html).lowercase()
    if (Regex("card number|credit card|debit card|pay now|payment|checkout|billing")
                    .containsMatchIn(text)
    ) {
        return CaptiveClassification.Bail("payment")
    }
    if (html.contains("<select", ignoreCase = true) ||
                    html.contains("<textarea", ignoreCase = true)
    ) {
        return CaptiveClassification.Bail("unsupported-input")
    }

    // Split into forms; inputs outside any form still count for the
    // bail checks (a stray password field means a login page).
    val formBlocks =
            Regex("(?is)<form\\b([^>]*)>(.*?)</form>").findAll(html).toList()
    val formSpans = formBlocks.map { it.range }
    fun inForm(index: Int) = formSpans.any { index in it }

    val allInputs =
            TAG_REGEX.findAll(html)
                    .filter { it.groupValues[1].equals("input", ignoreCase = true) }
                    .toList()
    for (input in allInputs) {
        val attrs = parseAttrs(input.groupValues[2])
        val type = attrs["type"]?.lowercase()?.ifEmpty { "text" } ?: "text"
        inputBailReason(type, attrs)?.let { return CaptiveClassification.Bail(it) }
        if (type == "submit" && !inForm(input.range.first)) {
            // A submit with no form does nothing without JS.
            return CaptiveClassification.Bail("js-shell")
        }
    }
    if (formBlocks.size > 1) {
        return CaptiveClassification.Bail("multiple-forms")
    }

    val candidates = mutableListOf<CaptiveAction>()

    // Form candidate: hidden fields only + exactly one accept submit.
    formBlocks.singleOrNull()?.let { form ->
        val formAttrs = parseAttrs(form.groupValues[1])
        val enctype = formAttrs["enctype"]?.lowercase().orEmpty()
        if (enctype.isNotEmpty() && enctype != "application/x-www-form-urlencoded") {
            return CaptiveClassification.Bail("unsupported-form-encoding")
        }
        val method = formAttrs["method"]?.uppercase()?.ifEmpty { "GET" } ?: "GET"
        if (method != "GET" && method != "POST") {
            return CaptiveClassification.Bail("unsupported-form-method")
        }
        val actionUrl =
                resolveHttpUrl(pageUrl, formAttrs["action"]?.ifEmpty { pageUrl } ?: pageUrl)
                        ?: return CaptiveClassification.Bail("bad-form-action")
        val actionLower = actionUrl.lowercase()
        if (Regex("oauth|/sso|payment|checkout|billing").containsMatchIn(actionLower)) {
            return CaptiveClassification.Bail("payment-or-sso-action")
        }
        val body = form.groupValues[2]
        val hiddenFields = mutableListOf<Pair<String, String>>()
        val submitLabels = mutableListOf<Pair<String, Pair<String, String>?>>()
        for (tag in TAG_REGEX.findAll(body)) {
            val name = tag.groupValues[1].lowercase()
            val attrs = parseAttrs(tag.groupValues[2])
            when (name) {
                "input" -> {
                    val type = attrs["type"]?.lowercase()?.ifEmpty { "text" } ?: "text"
                    when (type) {
                        "hidden" ->
                                attrs["name"]?.takeIf { it.isNotEmpty() }?.let { field ->
                                    hiddenFields.add(field to (attrs["value"] ?: ""))
                                }
                        "submit" ->
                                submitLabels.add(
                                        (attrs["value"] ?: "") to
                                                attrs["name"]?.takeIf { it.isNotEmpty() }
                                                        ?.let { it to (attrs["value"] ?: "") }
                                )
                    }
                }
                "button" -> {
                    val type = attrs["type"]?.lowercase()?.ifEmpty { "submit" } ?: "submit"
                    if (type != "submit") {
                        return CaptiveClassification.Bail("unsupported-input")
                    }
                    val close = body.indexOf("</button>", tag.range.last, ignoreCase = true)
                    val inner =
                            if (close >= 0) {
                                visibleText(body.substring(tag.range.last + 1, close))
                            } else {
                                ""
                            }
                    // A <button>'s label is its inner text; the
                    // value attribute is what gets submitted.
                    val label = inner.ifBlank { attrs["value"] ?: "" }
                    submitLabels.add(
                            label to
                                    attrs["name"]?.takeIf { it.isNotEmpty() }
                                            ?.let { it to (attrs["value"] ?: "") }
                    )
                }
            }
        }
        val acceptSubmits = submitLabels.filter { isAcceptLabel(it.first) }
        if (submitLabels.size > 1 && acceptSubmits.isNotEmpty()) {
            // e.g. Accept + Decline: choosing is the user's call.
            return CaptiveClassification.Bail("ambiguous")
        }
        acceptSubmits.singleOrNull()?.let { (label, submitField) ->
            candidates.add(
                    CaptiveAction.FormSubmit(
                            url = actionUrl,
                            label = label.trim(),
                            method = method,
                            fields = hiddenFields + listOfNotNull(submitField),
                    )
            )
        }
    }

    // Link candidates.
    for (link in Regex("(?is)<a\\b([^>]*)>(.*?)</a>").findAll(html)) {
        val attrs = parseAttrs(link.groupValues[1])
        val label = visibleText(link.groupValues[2])
        if (!isAcceptLabel(label)) continue
        val href = attrs["href"] ?: continue
        val url = resolveHttpUrl(pageUrl, href) ?: continue
        val urlLower = url.lowercase()
        if (Regex("oauth|/sso|payment|checkout|billing").containsMatchIn(urlLower)) {
            return CaptiveClassification.Bail("payment-or-sso-action")
        }
        candidates.add(CaptiveAction.Link(url = url, label = label.trim()))
    }

    val distinct = candidates.distinctBy { it.url + "|" + it.javaClass.simpleName }
    return when {
        distinct.size == 1 -> CaptiveClassification.Accept(distinct.single())
        distinct.size > 1 -> CaptiveClassification.Bail("ambiguous")
        else -> {
            val scriptCount = Regex("(?i)<script\\b").findAll(html).count()
            if (scriptCount > 0 && text.length < 200) {
                CaptiveClassification.Bail("js-shell")
            } else {
                CaptiveClassification.Bail("no-accept-action")
            }
        }
    }
}

/** Eligibility gate (pure): every condition slice 1 requires
 * before spending an attempt. */
internal fun captiveEligible(
        toggleOn: Boolean,
        sessionUp: Boolean,
        transport: CaptiveTransport,
        captive: Boolean,
        validated: Boolean,
        wantedPath: Boolean,
        suspended: Boolean,
): Boolean =
        toggleOn &&
                sessionUp &&
                (transport == CaptiveTransport.WIFI ||
                        transport == CaptiveTransport.ETHERNET) &&
                captive &&
                !validated &&
                wantedPath &&
                !suspended

/** Per-network attempt budget: at most [maxAttempts], spaced at
 * least [spacingMs] apart. Keyed by a caller-supplied network
 * identity string. Pure state machine over an injected clock. */
internal class CaptiveAttemptBudget(
        private val maxAttempts: Int = 3,
        private val spacingMs: Long = 5 * 60_000L,
) {
    private data class State(var attempts: Int, var lastAttemptMs: Long)

    private val states = mutableMapOf<String, State>()

    @Synchronized
    fun tryAcquire(key: String, nowMs: Long): Boolean {
        val state = states.getOrPut(key) { State(0, Long.MIN_VALUE / 2) }
        if (state.attempts >= maxAttempts) return false
        if (nowMs - state.lastAttemptMs < spacingMs) return false
        state.attempts += 1
        state.lastAttemptMs = nowMs
        return true
    }

    @Synchronized fun attemptsUsed(key: String): Int = states[key]?.attempts ?: 0

    @Synchronized fun exhausted(key: String): Boolean = attemptsUsed(key) >= maxAttempts

    /** A validated (or lost) network earns a fresh budget if it
     * ever comes back captive. */
    @Synchronized fun reset(key: String) {
        states.remove(key)
    }
}

/** Outcome of one fetch+classify+submit pass. */
internal sealed class CaptiveAttemptOutcome {
    /** The accept action was submitted; [host] is the portal host,
     * [label] the matched button/link text. Validation is judged
     * separately — this alone is never success. */
    data class Submitted(
            val host: String,
            val label: String,
            /** Portal page as fetched (pre-submit), for the slice-2
             * fingerprint / redacted capture. Never logged raw. */
            val page: CaptivePageSnapshot? = null,
    ) : CaptiveAttemptOutcome()

    data class Bailed(
            val reason: String,
            val host: String?,
            val page: CaptivePageSnapshot? = null,
    ) : CaptiveAttemptOutcome()
}

internal enum class CaptiveHandlerResult {
    NOT_ELIGIBLE,
    BUDGET_DENIED,
    BAILED,
    SUBMITTED_NOT_VALIDATED,
    VALIDATED,
}

/**
 * Handler state machine (pure orchestration; Android glue supplies
 * the lambdas). Runs synchronously on the caller's executor thread:
 * gate → budget → fetch/submit → poll for VALIDATED (cap ~30 s).
 * Success is the validated transition only.
 */
internal class CaptivePortalHandler<N>(
        private val budget: CaptiveAttemptBudget,
        private val clockMs: () -> Long,
        private val sleepMs: (Long) -> Unit,
        private val isValidated: (N) -> Boolean,
        private val fetchAndSubmit: (N) -> CaptiveAttemptOutcome,
        private val logInfo: (String) -> Unit,
        private val notifyAccepted: (String) -> Unit,
        /** Slice-2 capture gates (b)+(c), read fresh at capture
         * time. Defaults deny capture. */
        private val captureConsent: () -> CaptiveCaptureConsent = {
            CaptiveCaptureConsent()
        },
        /** Receives (reason, delimited redacted capture block).
         * Glue writes it to the diagnostics ring only; logcat gets
         * a one-line summary. */
        private val captureSink: (String, String) -> Unit = { _, _ -> },
        private val validatedWaitMs: Long = 30_000L,
        private val validatedPollMs: Long = 1_000L,
) {
    fun onCaptive(network: N, key: String, eligible: Boolean): CaptiveHandlerResult {
        if (!eligible) return CaptiveHandlerResult.NOT_ELIGIBLE
        if (isValidated(network)) {
            // Validated on its own (user signed in, portal opened):
            // nothing to accept, fresh budget for next time.
            budget.reset(key)
            return CaptiveHandlerResult.NOT_ELIGIBLE
        }
        if (!budget.tryAcquire(key, clockMs())) {
            logInfo(
                    "captive-portal: attempt budget denied for $key " +
                            "(used=${budget.attemptsUsed(key)}, exhausted=${budget.exhausted(key)})"
            )
            return CaptiveHandlerResult.BUDGET_DENIED
        }
        logInfo(
                "captive-portal: attempt ${budget.attemptsUsed(key)} for $key; fetching probe"
        )
        // Slice 2: at most one capture per attempt, and only when
        // the attempt did not complete (the call sites below are
        // bail / submitted-but-never-validated) AND diagnostics
        // upload is enabled for the record AND the capture opt-in
        // is on. Redaction happens inside buildCaptiveCaptureBlock,
        // before anything reaches the sink.
        var captureDone = false
        fun captureOnce(reason: String, page: CaptivePageSnapshot?) {
            if (captureDone || page == null || page.html.isBlank()) return
            val consent =
                    try {
                        captureConsent()
                    } catch (_: Exception) {
                        return
                    }
            if (!captiveCaptureAllowed(
                            attemptDidNotComplete = true,
                            diagnosticsUploadEnabled = consent.diagnosticsUploadEnabled,
                            captureToggleOn = consent.captureToggleOn,
                    )
            ) {
                return
            }
            captureDone = true
            try {
                captureSink(reason, buildCaptiveCaptureBlock(reason, clockMs(), page))
            } catch (_: Exception) {
                // Capture must never break the attempt flow.
            }
        }
        return when (val outcome = fetchAndSubmit(network)) {
            is CaptiveAttemptOutcome.Bailed -> {
                logInfo(
                        "captive-portal: bailed for $key host=${outcome.host ?: "?"} " +
                                "reason=${outcome.reason}"
                )
                // Structural fingerprint rides the bail log
                // regardless of the capture toggle.
                logInfo(
                        captiveStructuralFingerprint(
                                outcome.reason,
                                outcome.page,
                                outcome.host,
                        )
                )
                captureOnce(outcome.reason, outcome.page)
                CaptiveHandlerResult.BAILED
            }
            is CaptiveAttemptOutcome.Submitted -> {
                logInfo(
                        "captive-portal: submitted accept for $key host=${outcome.host} " +
                                "label=\"${outcome.label}\"; waiting for validation"
                )
                val deadline = clockMs() + validatedWaitMs
                while (clockMs() < deadline) {
                    if (isValidated(network)) {
                        budget.reset(key)
                        logInfo(
                                "captive-portal: validated for $key host=${outcome.host} " +
                                        "after auto-accept"
                        )
                        notifyAccepted(outcome.host)
                        return CaptiveHandlerResult.VALIDATED
                    }
                    sleepMs(validatedPollMs)
                }
                if (isValidated(network)) {
                    budget.reset(key)
                    logInfo(
                            "captive-portal: validated for $key host=${outcome.host} " +
                                    "after auto-accept"
                    )
                    notifyAccepted(outcome.host)
                    return CaptiveHandlerResult.VALIDATED
                }
                logInfo(
                        "captive-portal: submitted for $key host=${outcome.host} but network " +
                                "did not validate within ${validatedWaitMs}ms"
                )
                logInfo(
                        captiveStructuralFingerprint(
                                "submitted-not-validated",
                                outcome.page,
                                outcome.host,
                        )
                )
                captureOnce("submitted-not-validated", outcome.page)
                CaptiveHandlerResult.SUBMITTED_NOT_VALIDATED
            }
        }
    }
}

/**
 * Android fetcher: probe → portal page → classify → submit, every
 * request bound to the captive [Network] via
 * [Network.openConnection] so traffic egresses that Wi-Fi/ethernet
 * outside the tunnel (protect() alone could egress via cellular).
 * Redirects capped at 5, per-attempt cookie jar, ~10 s overall
 * budget, no JS, platform-default TLS verification (any TLS error
 * bails). Never logs page content.
 */
internal class CaptivePortalFetcher(private val network: Network) {
    private data class Cookie(val name: String, val value: String, val domain: String, val path: String)

    private val cookies = mutableListOf<Cookie>()
    private val deadlineMs = System.currentTimeMillis() + ATTEMPT_BUDGET_MS

    /** Every URL requested, in order (probe + redirects; submit
     * requests append after the portal snapshot is taken). Only
     * ever emitted query/fragment-stripped, in a capture block. */
    private val redirectChain = mutableListOf<String>()

    /** Portal page as fetched, for fingerprint/capture on bail —
     * including a submit that then throws. In memory only. */
    private var portalPage: CaptivePageSnapshot? = null

    private fun snapshot(body: String, url: String): CaptivePageSnapshot =
            CaptivePageSnapshot(
                    html = body,
                    pageUrl = url,
                    redirectChain = redirectChain.toList(),
                    // Names only — cookie values are never captured.
                    cookieNames = cookies.map { it.name }.distinct(),
            )

    private data class Response(
            val status: Int,
            val url: String,
            val body: String,
            val location: String?,
    )

    fun run(): CaptiveAttemptOutcome {
        return try {
            val probe = requestFollowingRedirects("GET", PROBE_URL, null)
            val page = snapshot(probe.body, probe.url)
            portalPage = page
            when {
                probe.status == 204 ->
                    CaptiveAttemptOutcome.Bailed("probe-passed", hostOf(probe.url), page)
                probe.body.isBlank() ->
                    CaptiveAttemptOutcome.Bailed(
                            "empty-portal-page",
                            hostOf(probe.url),
                            page,
                    )
                else ->
                    when (val classification = classifyCaptivePage(probe.body, probe.url)) {
                        is CaptiveClassification.Bail ->
                            CaptiveAttemptOutcome.Bailed(
                                    classification.reason,
                                    hostOf(probe.url),
                                    page,
                            )
                        is CaptiveClassification.Accept -> {
                            submit(classification.action)
                            CaptiveAttemptOutcome.Submitted(
                                    hostOf(classification.action.url),
                                    classification.action.label,
                                    page,
                            )
                        }
                    }
            }
        } catch (e: SSLException) {
            CaptiveAttemptOutcome.Bailed("tls-error", null, portalPage)
        } catch (e: IOException) {
            CaptiveAttemptOutcome.Bailed(
                    "network-error:${e.javaClass.simpleName}",
                    null,
                    portalPage,
            )
        } catch (e: Exception) {
            CaptiveAttemptOutcome.Bailed(
                    "error:${e.javaClass.simpleName}",
                    null,
                    portalPage,
            )
        }
    }

    private fun submit(action: CaptiveAction) {
        when (action) {
            is CaptiveAction.Link -> requestFollowingRedirects("GET", action.url, null)
            is CaptiveAction.FormSubmit -> {
                val encoded =
                        action.fields.joinToString("&") { (name, value) ->
                            "${URLEncoder.encode(name, "UTF-8")}=" +
                                    URLEncoder.encode(value, "UTF-8")
                        }
                if (action.method == "POST") {
                    requestFollowingRedirects("POST", action.url, encoded)
                } else {
                    val separator = if (action.url.contains('?')) "&" else "?"
                    val url = if (encoded.isEmpty()) action.url else action.url + separator + encoded
                    requestFollowingRedirects("GET", url, null)
                }
            }
        }
    }

    private fun requestFollowingRedirects(
            method: String,
            url: String,
            body: String?,
    ): Response {
        var currentMethod = method
        var currentUrl = url
        var currentBody = body
        var redirects = 0
        while (true) {
            redirectChain.add(currentUrl)
            val response = request(currentMethod, currentUrl, currentBody)
            val location = response.location
            if (response.status in REDIRECT_STATUSES && location != null) {
                redirects += 1
                if (redirects > MAX_REDIRECTS) {
                    throw IOException("too many redirects")
                }
                currentUrl =
                        resolveHttpUrl(currentUrl, location)
                                ?: throw IOException("bad redirect location")
                if (response.status == 303 ||
                                ((response.status == 301 || response.status == 302) &&
                                        currentMethod == "POST")
                ) {
                    currentMethod = "GET"
                    currentBody = null
                }
                continue
            }
            return response
        }
    }

    private fun request(method: String, url: String, body: String?): Response {
        val remaining = deadlineMs - System.currentTimeMillis()
        if (remaining <= 0) throw IOException("attempt budget exceeded")
        val connection = network.openConnection(URL(url)) as HttpURLConnection
        try {
            connection.instanceFollowRedirects = false
            connection.connectTimeout = minOf(3_000L, remaining).toInt()
            connection.readTimeout = minOf(3_000L, remaining).toInt()
            connection.requestMethod = method
            connection.setRequestProperty("User-Agent", USER_AGENT)
            connection.setRequestProperty("Accept", "text/html, */*;q=0.1")
            cookieHeader(URL(url))?.let { connection.setRequestProperty("Cookie", it) }
            if (body != null) {
                val bytes = body.toByteArray(Charsets.UTF_8)
                connection.doOutput = true
                connection.setRequestProperty(
                        "Content-Type",
                        "application/x-www-form-urlencoded",
                )
                connection.setFixedLengthStreamingMode(bytes.size)
                connection.outputStream.use { it.write(bytes) }
            }
            val status = connection.responseCode
            storeCookies(
                    URL(url),
                    connection.headerFields.entries
                            .firstOrNull { it.key?.equals("Set-Cookie", ignoreCase = true) == true }
                            ?.value
                            .orEmpty(),
            )
            val charset =
                    connection.contentType
                            ?.substringAfter("charset=", "")
                            ?.trim()
                            ?.takeIf { it.isNotEmpty() }
                            ?: "UTF-8"
            val stream =
                    try {
                        connection.inputStream
                    } catch (_: IOException) {
                        connection.errorStream
                    }
            val text =
                    stream?.use { input ->
                        val buffer = ByteArray(MAX_BODY_BYTES)
                        var total = 0
                        while (total < buffer.size) {
                            val read = input.read(buffer, total, buffer.size - total)
                            if (read < 0) break
                            total += read
                        }
                        String(buffer, 0, total, charset(charset))
                    }
                            ?: ""
            return Response(status, url, text, connection.getHeaderField("Location"))
        } finally {
            connection.disconnect()
        }
    }

    private fun storeCookies(url: URL, setCookieHeaders: List<String>) {
        for (header in setCookieHeaders) {
            val parts = header.split(';').map { it.trim() }
            val nameValue = parts.firstOrNull()?.split('=', limit = 2) ?: continue
            if (nameValue.size != 2 || nameValue[0].isEmpty()) continue
            var domain = url.host.lowercase()
            var path = "/"
            for (attr in parts.drop(1)) {
                val kv = attr.split('=', limit = 2)
                if (kv.size != 2) continue
                when (kv[0].lowercase()) {
                    "domain" -> domain = kv[1].trim().removePrefix(".").lowercase()
                    "path" -> path = kv[1].trim().ifEmpty { "/" }
                }
            }
            cookies.removeAll { it.name == nameValue[0] && it.domain == domain && it.path == path }
            cookies.add(Cookie(nameValue[0], nameValue[1], domain, path))
        }
    }

    private fun cookieHeader(url: URL): String? {
        val host = url.host.lowercase()
        val path = url.path.ifEmpty { "/" }
        val matching =
                cookies.filter { cookie ->
                    (host == cookie.domain || host.endsWith(".${cookie.domain}")) &&
                            path.startsWith(cookie.path)
                }
        if (matching.isEmpty()) return null
        return matching.joinToString("; ") { "${it.name}=${it.value}" }
    }

    private fun hostOf(url: String): String =
            try {
                URL(url).host
            } catch (_: Exception) {
                "?"
            }

    companion object {
        /** Android's standard plain-HTTP connectivity probe; a
         * captive portal intercepts it with a redirect or a page. */
        const val PROBE_URL = "http://connectivitycheck.gstatic.com/generate_204"
        const val MAX_REDIRECTS = 5
        const val ATTEMPT_BUDGET_MS = 10_000L
        const val MAX_BODY_BYTES = 512 * 1024
        const val USER_AGENT = "Mozilla/5.0 (Linux; Android) Bonded captive-portal check"
        private val REDIRECT_STATUSES = setOf(301, 302, 303, 307, 308)
    }
}
