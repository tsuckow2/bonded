package com.bonded.bonded_app

import android.net.Network
import java.io.BufferedInputStream
import java.io.ByteArrayOutputStream
import java.io.IOException
import java.io.InputStream
import java.net.HttpURLConnection
import java.net.InetSocketAddress
import java.net.Socket
import java.net.URL
import java.net.URLEncoder
import java.util.zip.GZIPInputStream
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
 * Countdown portals (plan 4.133): many portals show a timer before
 * the accept button appears or enables. We never emulate the
 * timer or run JS; we wait real time and re-fetch (same cookie
 * jar, full re-classification on every poll, ~90 s cap, 5 s poll).
 * Waiting happens only when the page is otherwise portal-plausible:
 * no accept action yet and no disqualifying content
 * (no-accept-action / js-shell / meta-refresh), or the one accept
 * action is present but disabled/hidden. Any disqualifying page —
 * including one that gains a password field mid-wait — bails
 * immediately, exactly as before. A disabled accept is submitted
 * anyway (HTTP ignores `disabled`; a server-side minimum wait may
 * reject early submits) and re-submitted on each poll until it
 * enables or the cap expires. Exhausting the wait with no accept
 * action bails `countdown-timeout`, distinct from
 * `no-accept-action`.
 *
 * JS redirects (plan 4.140): some portals' whole probe response
 * is a script navigating to the real portal page
 * (`window.location="http://<gw>:1000/fgtauth"`). Simple inline
 * navigation assignments/calls are parsed (never executed) and
 * followed like a meta-refresh — setTimeout delay waited in real
 * time, cookie jar preserved, target fully reclassified, follow
 * cap shared across meta/JS. Anything more complex bails as
 * before, with capture showing the shape.
 *
 * Submit response + onclick assignments (plan 4.141): a submitted
 * accept that never validates now logs the response status,
 * final host/path, body size, and response classification, and
 * the response page (not just the pre-submit page) is what gets
 * fingerprinted/captured. Simple literal field assignments in
 * the submit's onclick / form's onsubmit (`this.form.answer
 * .value=1`, the classic FortiGate disclaimer shape) are parsed
 * — never executed — and applied to existing hidden fields only;
 * anything complex is ignored exactly as before.
 *
 * Cleartext (plan 4.133 root-cause fix): the app network security
 * config permits cleartext only for a few named domains, so
 * HttpURLConnection throws on the plain-HTTP probe and on
 * arbitrary portal hosts — auto-accept could never fetch a real
 * portal page. Plain-HTTP requests therefore go over a hand-rolled
 * HTTP/1.1 client on a raw socket bound to the captive Network
 * (scoped to this fetcher only; the app-wide cleartext policy is
 * unchanged), while HTTPS keeps HttpURLConnection with the
 * platform verifier and TLS-error bail.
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

    /** Present in the DOM but disabled/hidden, typically pending a
     * countdown timer. Still submittable over HTTP. */
    abstract val disabled: Boolean

    data class FormSubmit(
            override val url: String,
            override val label: String,
            val method: String, // "GET" or "POST"
            val fields: List<Pair<String, String>>,
            override val disabled: Boolean = false,
            /** Hidden field names whose values came from a parsed
             * onclick/onsubmit literal assignment (plan 4.141);
             * names only, for the INFO log. */
            val appliedOnclickFields: List<String> = emptyList(),
    ) : CaptiveAction()

    data class Link(
            override val url: String,
            override val label: String,
            override val disabled: Boolean = false,
    ) : CaptiveAction()
}

internal sealed class CaptiveClassification {
    data class Accept(val action: CaptiveAction) : CaptiveClassification()

    /** No accept action yet, but the page asks the browser to
     * refresh to [refreshUrl] (null = same URL) after
     * [refreshDelayMs] — the classic countdown/interstitial shape.
     * Only produced when nothing disqualifying is on the page. */
    data class Wait(
            val reason: String,
            val refreshUrl: String?,
            val refreshDelayMs: Long,
    ) : CaptiveClassification()

    /** [reason] is a stable machine-readable bail class for logs. */
    data class Bail(val reason: String) : CaptiveClassification()
}

/** True when the element is disabled or hidden pending a timer:
 * `disabled`/`hidden` boolean attributes, aria-disabled, or an
 * inline display:none / visibility:hidden style. [rawAttrs] is
 * the unparsed attribute string (boolean attributes have no
 * value for [parseAttrs] to capture). */
internal fun isDisabledOrHidden(rawAttrs: String, attrs: Map<String, String>): Boolean {
    if (Regex("(?i)(?:^|\\s)(?:disabled|hidden)(?:\\s|=|$)").containsMatchIn(rawAttrs)) {
        return true
    }
    if (attrs["aria-disabled"]?.lowercase() == "true") return true
    val style = attrs["style"]?.lowercase()?.replace(" ", "").orEmpty()
    return style.contains("display:none") || style.contains("visibility:hidden")
}

/** Parse a meta-refresh directive: (delayMs, targetUrl?) or null.
 * Target is resolved against [pageUrl]; an unresolvable or
 * non-http(s) target yields a null target (re-fetch same URL). */
internal fun parseMetaRefresh(html: String, pageUrl: String): Pair<Long, String?>? {
    for (meta in TAG_REGEX.findAll(html)) {
        if (!meta.groupValues[1].equals("meta", ignoreCase = true)) continue
        val attrs = parseAttrs(meta.groupValues[2])
        if (attrs["http-equiv"]?.equals("refresh", ignoreCase = true) != true) continue
        val content = attrs["content"]?.trim().orEmpty()
        val match =
                Regex("^(\\d+(?:\\.\\d+)?)\\s*(?:;\\s*url\\s*=\\s*(.+))?$", RegexOption.IGNORE_CASE)
                        .find(content)
                        ?: continue
        val delayMs = ((match.groupValues[1].toDoubleOrNull() ?: 0.0) * 1000).toLong()
        val target =
                match.groupValues[2]
                        .trim()
                        .trim('"', '\'')
                        .takeIf { it.isNotEmpty() }
                        ?.let { resolveHttpUrl(pageUrl, it) }
        return delayMs to target
    }
    return null
}

/**
 * Parse a simple JS navigation redirect from inline scripts
 * (plan 4.140): (delayMs, targetUrl) or null.
 *
 * Live shape (FortiGate-style, Tom 2026-12-28): the whole probe
 * response is `<script>window.location="http://<gw>:1000/fgtauth"
 * </script>` — no meta-refresh, no accept action, classifier
 * bailed js-shell and the real portal page was never fetched.
 *
 * Supported, deliberately narrow: assignment to `location` /
 * `location.href` and `location.replace(...)` /
 * `location.assign(...)`, with optional `window.` / `document.` /
 * `self.` / `top.` / `parent.` prefix, a string-literal URL
 * (single/double/backtick quotes, trivial literal concatenation
 * like `"/auth" + "?x=1"`), resolved against [pageUrl],
 * http/https only. Variable-built URLs, template interpolation,
 * and non-http(s) schemes yield null (bail as before; capture
 * shows the shape). A navigation inside `setTimeout(..., N)`
 * carries delay N — the runner waits it in real time, capped by
 * the attempt budget (4.133 rule: support the countdown, never
 * emulate it); anything else is immediate. External scripts are
 * not parsed (a script element with `src` has no inline body in
 * a browser either).
 */
internal fun parseJsRedirect(html: String, pageUrl: String): Pair<Long, String>? {
    data class Nav(val index: Int, val delayMs: Long, val url: String)

    val navs = mutableListOf<Nav>()
    val scriptRegex = Regex("""(?is)<script\b([^>]*)>(.*?)(?:</script\s*>|$)""")
    val jsTypes =
            setOf(
                    "", "text/javascript", "application/javascript",
                    "text/ecmascript", "application/ecmascript", "module",
            )
    // String literal, optionally concatenated with more literals.
    val literal = """(?:'[^'\\]*(?:\\.[^'\\]*)*'|"[^"\\]*(?:\\.[^"\\]*)*"|`[^`\\]*(?:\\.[^`\\]*)*`)"""
    val literalExpr = """($literal(?:\s*\+\s*$literal)*)"""
    val prefix = """(?:(?:window|document|self|top|parent)\s*\.\s*)?"""
    val assignRegex =
            Regex(
                    """(?<![\w$.])${prefix}location(?:\s*\.\s*href)?\s*=(?!=)\s*$literalExpr"""
            )
    val callRegex =
            Regex(
                    """(?<![\w$.])${prefix}location\s*\.\s*(?:replace|assign)\s*\(\s*$literalExpr\s*\)"""
            )

    for (script in scriptRegex.findAll(html)) {
        val attrs = parseAttrs(script.groupValues[1])
        if (attrs.containsKey("src")) continue
        if ((attrs["type"]?.lowercase()?.trim() ?: "") !in jsTypes) continue
        val body = stripJsComments(script.groupValues[2])
        val timeouts = setTimeoutSpans(body)
        for (regex in listOf(assignRegex, callRegex)) {
            for (match in regex.findAll(body)) {
                // `location = "/x" + someVar` builds the URL at
                // runtime; the literal prefix alone is not the
                // target. Bail on that match, keep looking.
                val tail = body.substring(match.range.last + 1).trimStart()
                if (tail.startsWith("+")) continue
                val raw = jsLiteralValue(match.groupValues[1]) ?: continue
                val url = resolveHttpUrl(pageUrl, raw) ?: continue
                // Innermost enclosing setTimeout wins.
                val delay =
                        timeouts
                                .filter { match.range.first in it.first }
                                .minByOrNull { it.first.last - it.first.first }
                                ?.second ?: 0L
                navs.add(Nav(match.range.first, delay, url))
            }
        }
    }
    if (navs.isEmpty()) return null
    // Browser order: an immediate navigation beats a delayed one;
    // among equals the last assignment wins (navigation is async,
    // later scripts override). Among delayed, earliest timer.
    val chosen =
            navs.filter { it.delayMs == 0L }.maxByOrNull { it.index }
                    ?: navs.minWithOrNull(
                            compareBy<Nav> { it.delayMs }.thenByDescending { it.index }
                    )
                    ?: return null
    return chosen.delayMs to chosen.url
}

/** Value of a JS string-literal expression (one literal, or
 * literals joined by `+`), unescaped; null on template
 * interpolation or anything unparseable. */
private fun jsLiteralValue(expr: String): String? {
    val parts =
            Regex("""'([^'\\]*(?:\\.[^'\\]*)*)'|"([^"\\]*(?:\\.[^"\\]*)*)"|`([^`\\]*(?:\\.[^`\\]*)*)`""")
                    .findAll(expr)
                    .toList()
    if (parts.isEmpty()) return null
    val out = StringBuilder()
    for (part in parts) {
        val raw =
                part.groupValues[1].ifEmpty {
                    part.groupValues[2].ifEmpty { part.groupValues[3] }
                }
        if (raw.contains("\${")) return null
        out.append(unescapeJsString(raw))
    }
    return out.toString()
}

private fun unescapeJsString(raw: String): String =
        raw.replace(Regex("""\\x([0-9a-fA-F]{2})""")) {
                    it.groupValues[1].toInt(16).toChar().toString()
                }
                .replace(Regex("""\\u([0-9a-fA-F]{4})""")) {
                    it.groupValues[1].toInt(16).toChar().toString()
                }
                .replace("\\/", "/")
                .replace("\\'", "'")
                .replace("\\\"", "\"")
                .replace("\\`", "`")
                .replace("\\\\", "\\")

/** Remove // and block comments outside string literals, so a
 * commented-out `location = ...` is not followed. Length is
 * preserved (comment chars become spaces) so match indices and
 * setTimeout spans stay aligned. */
private fun stripJsComments(body: String): String {
    val out = StringBuilder(body)
    var i = 0
    var quote: Char? = null
    while (i < body.length) {
        val c = body[i]
        if (quote != null) {
            if (c == '\\') i += 2
            else {
                if (c == quote) quote = null
                i += 1
            }
            continue
        }
        when {
            c == '\'' || c == '"' || c == '`' -> {
                quote = c
                i += 1
            }
            c == '/' && i + 1 < body.length && body[i + 1] == '/' -> {
                while (i < body.length && body[i] != '\n') {
                    out.setCharAt(i, ' ')
                    i += 1
                }
            }
            c == '/' && i + 1 < body.length && body[i + 1] == '*' -> {
                out.setCharAt(i, ' ')
                out.setCharAt(i + 1, ' ')
                i += 2
                while (i < body.length &&
                        !(body[i] == '*' && i + 1 < body.length && body[i + 1] == '/')) {
                    if (body[i] != '\n') out.setCharAt(i, ' ')
                    i += 1
                }
                if (i + 1 < body.length) {
                    out.setCharAt(i, ' ')
                    out.setCharAt(i + 1, ' ')
                    i += 2
                }
            }
            else -> i += 1
        }
    }
    return out.toString()
}

/** Spans of `setTimeout(...)` calls with a parseable numeric
 * delay argument: (call span, delayMs). The delay is the last
 * top-level comma argument when it is a plain number; string-form
 * callbacks (`setTimeout("location=...", 5000)`) work too because
 * the navigation match sits inside the span either way. */
private fun setTimeoutSpans(body: String): List<Pair<IntRange, Long>> {
    val spans = mutableListOf<Pair<IntRange, Long>>()
    for (match in Regex("""(?<![\w$.])(?:window\s*\.\s*)?setTimeout\s*\(""")
            .findAll(body)) {
        val open = match.range.last
        var depth = 0
        var quote: Char? = null
        var lastTopComma = -1
        var i = open
        var close = -1
        while (i < body.length) {
            val c = body[i]
            if (quote != null) {
                if (c == '\\') i += 1
                else if (c == quote) quote = null
            } else {
                when (c) {
                    '\'', '"', '`' -> quote = c
                    '(', '[', '{' -> depth += 1
                    ')', ']', '}' -> {
                        depth -= 1
                        if (depth == 0) {
                            close = i
                            break
                        }
                    }
                    ',' -> if (depth == 1) lastTopComma = i
                }
            }
            i += 1
        }
        if (close < 0 || lastTopComma < 0) continue
        val delay =
                body.substring(lastTopComma + 1, close).trim().toLongOrNull() ?: continue
        if (delay < 0) continue
        spans.add(match.range.first..close to delay)
    }
    return spans
}


/** One hidden field of the candidate form, with its element id
 * (for `getElementById` onclick assignments). */
internal data class CaptiveHiddenField(
        val name: String,
        val value: String,
        val id: String? = null,
)

/**
 * Apply simple literal field assignments from submit onclick /
 * form onsubmit handlers to existing hidden fields (plan 4.141).
 * Parsed, never executed. Supported targets:
 * `this.form.<field>.value`, `this.form['<field>'].value`,
 * `this.form.elements.<field>.value` (and bracket form),
 * `document.forms[0].<field>.value`,
 * `document.forms['<formname>'].<field>.value` /
 * `document.forms.<formname>.<field>.value` (name/id must match
 * this form), and `document.getElementById('<id>').value` (id
 * must match a hidden field's id). Values must be literals:
 * a string literal (or literal concatenation), a number, or
 * true/false. Variable/function-built values, comparisons,
 * `+=`, commented-out assignments, and targets that are not
 * existing hidden fields are ignored — the handler then behaves
 * exactly as it did before this slice. A page carrying a
 * credential/payment field bails in the classifier before this
 * ever runs, so an assignment can never fill one. Later
 * assignments win, matching browser order (onclick, then
 * onsubmit). Returns the fields to submit plus the names whose
 * values were set this way.
 */
internal fun applyOnclickFieldAssignments(
        handlers: List<String?>,
        hiddenFields: List<CaptiveHiddenField>,
        formName: String? = null,
        formId: String? = null,
): Pair<List<Pair<String, String>>, List<String>> {
    val values = hiddenFields.map { it.name to it.value }.toMutableList()
    if (hiddenFields.isEmpty()) return values to emptyList()
    val byName = hiddenFields.map { it.name }.toSet()
    val byId = hiddenFields.mapNotNull { field -> field.id?.let { it to field.name } }.toMap()
    val applied = mutableListOf<String>()

    val literal =
            """(?:'[^'\\]*(?:\\.[^'\\]*)*'|"[^"\\]*(?:\\.[^"\\]*)*"|`[^`\\]*(?:\\.[^`\\]*)*`)"""
    val valueExpr = """($literal(?:\s*\+\s*$literal)*|-?\d+(?:\.\d+)?|true|false)"""
    val ident = """([A-Za-z_$][\w$]*)"""
    val quoted = """(?:'([^']*)'|"([^"]*)")"""
    // (regex, field group indices, value group index, target is id)
    data class Shape(
            val regex: Regex,
            val fieldGroups: List<Int>,
            val valueGroup: Int,
            val targetIsId: Boolean = false,
            val formGroups: List<Int> = emptyList(),
    )
    val shapes =
            listOf(
                    // this.form.field.value / this.form.elements.field.value
                    Shape(
                            Regex(
                                    """(?<![\w$.])this\s*\.\s*form\s*\.\s*(?:elements\s*\.\s*)?$ident\s*\.\s*value\s*=(?!=)\s*$valueExpr"""
                            ),
                            listOf(1), 2,
                    ),
                    // this.form['field'].value / elements['field']
                    Shape(
                            Regex(
                                    """(?<![\w$.])this\s*\.\s*form\s*(?:\.\s*elements)?\s*\[\s*$quoted\s*\]\s*\.\s*value\s*=(?!=)\s*$valueExpr"""
                            ),
                            listOf(1, 2), 3,
                    ),
                    // document.forms[0].field.value (+ elements.)
                    Shape(
                            Regex(
                                    """(?<![\w$.])document\s*\.\s*forms\s*\[\s*0\s*\]\s*\.\s*(?:elements\s*\.\s*)?$ident\s*\.\s*value\s*=(?!=)\s*$valueExpr"""
                            ),
                            listOf(1), 2,
                    ),
                    // document.forms[0]['field'].value
                    Shape(
                            Regex(
                                    """(?<![\w$.])document\s*\.\s*forms\s*\[\s*0\s*\]\s*(?:\.\s*elements)?\s*\[\s*$quoted\s*\]\s*\.\s*value\s*=(?!=)\s*$valueExpr"""
                            ),
                            listOf(1, 2), 3,
                    ),
                    // document.forms['formname'].field.value
                    Shape(
                            Regex(
                                    """(?<![\w$.])document\s*\.\s*forms\s*\[\s*$quoted\s*\]\s*\.\s*(?:elements\s*\.\s*)?$ident\s*\.\s*value\s*=(?!=)\s*$valueExpr"""
                            ),
                            listOf(3), 4, formGroups = listOf(1, 2),
                    ),
                    // document.forms.formname.field.value
                    Shape(
                            Regex(
                                    """(?<![\w$.])document\s*\.\s*forms\s*\.\s*$ident\s*\.\s*(?:elements\s*\.\s*)?$ident\s*\.\s*value\s*=(?!=)\s*$valueExpr"""
                            ),
                            listOf(2), 3, formGroups = listOf(1),
                    ),
                    // document.getElementById('id').value
                    Shape(
                            Regex(
                                    """(?<![\w$.])document\s*\.\s*getElementById\s*\(\s*$quoted\s*\)\s*\.\s*value\s*=(?!=)\s*$valueExpr"""
                            ),
                            listOf(1, 2), 3, targetIsId = true,
                    ),
            )

    for (handler in handlers) {
        if (handler.isNullOrBlank()) continue
        val body = stripJsComments(handler)
        data class Assignment(val index: Int, val field: String, val value: String)
        val assignments = mutableListOf<Assignment>()
        for (shape in shapes) {
            for (match in shape.regex.findAll(body)) {
                // `= "1" + someVar` / `= 1 + x` builds the value
                // at runtime; the literal alone is not it.
                val tail = body.substring(match.range.last + 1).trimStart()
                if (tail.startsWith("+")) continue
                if (shape.formGroups.isNotEmpty()) {
                    val namedForm =
                            shape.formGroups.firstNotNullOfOrNull {
                                match.groupValues[it].takeIf { v -> v.isNotEmpty() }
                            }
                    if (namedForm != formName && namedForm != formId) continue
                }
                val target =
                        shape.fieldGroups.firstNotNullOfOrNull {
                            match.groupValues[it].takeIf { v -> v.isNotEmpty() }
                        } ?: continue
                val field =
                        if (shape.targetIsId) byId[target] else target.takeIf { it in byName }
                if (field == null) continue
                val rawValue = match.groupValues[shape.valueGroup]
                val value =
                        when {
                            rawValue.startsWith("'") || rawValue.startsWith("\"") ||
                                    rawValue.startsWith("`") ->
                                    jsLiteralValue(rawValue) ?: continue
                            rawValue == "true" || rawValue == "false" -> rawValue
                            else -> {
                                // Browser converts the number to its
                                // shortest string form (1.0 -> "1").
                                val number = rawValue.toDoubleOrNull() ?: continue
                                if (number == number.toLong().toDouble()) {
                                    number.toLong().toString()
                                } else {
                                    number.toString()
                                }
                            }
                        }
                if (value.length > 4096) continue
                assignments.add(Assignment(match.range.first, field, value))
            }
        }
        for (assignment in assignments.sortedBy { it.index }) {
            val at = values.indexOfFirst { it.first == assignment.field }
            if (at >= 0) {
                values[at] = assignment.field to assignment.value
                if (assignment.field !in applied) applied.add(assignment.field)
            }
        }
    }
    return values to applied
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
internal fun resolveHttpUrl(baseUrl: String, href: String): String? {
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
        val hiddenFields = mutableListOf<CaptiveHiddenField>()
        data class SubmitCandidate(
                val label: String,
                val field: Pair<String, String>?,
                val disabled: Boolean,
                val onclick: String?,
        )
        val submitLabels = mutableListOf<SubmitCandidate>()
        for (tag in TAG_REGEX.findAll(body)) {
            val name = tag.groupValues[1].lowercase()
            val attrs = parseAttrs(tag.groupValues[2])
            when (name) {
                "input" -> {
                    val type = attrs["type"]?.lowercase()?.ifEmpty { "text" } ?: "text"
                    when (type) {
                        "hidden" ->
                                attrs["name"]?.takeIf { it.isNotEmpty() }?.let { field ->
                                    hiddenFields.add(
                                            CaptiveHiddenField(
                                                    field,
                                                    attrs["value"] ?: "",
                                                    attrs["id"]?.takeIf { it.isNotEmpty() },
                                            )
                                    )
                                }
                        "submit" ->
                                submitLabels.add(
                                        SubmitCandidate(
                                                attrs["value"] ?: "",
                                                attrs["name"]?.takeIf { it.isNotEmpty() }
                                                        ?.let { it to (attrs["value"] ?: "") },
                                                isDisabledOrHidden(tag.groupValues[2], attrs),
                                                attrs["onclick"],
                                        )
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
                            SubmitCandidate(
                                    label,
                                    attrs["name"]?.takeIf { it.isNotEmpty() }
                                            ?.let { it to (attrs["value"] ?: "") },
                                    isDisabledOrHidden(tag.groupValues[2], attrs),
                                    attrs["onclick"],
                            )
                    )
                }
            }
        }
        val acceptSubmits = submitLabels.filter { isAcceptLabel(it.label) }
        if (submitLabels.size > 1 && acceptSubmits.isNotEmpty()) {
            // e.g. Accept + Decline: choosing is the user's call.
            return CaptiveClassification.Bail("ambiguous")
        }
        acceptSubmits.singleOrNull()?.let { submit ->
            // Plan 4.141: literal onclick/onsubmit assignments to
            // existing hidden fields (FortiGate answer=1 shape),
            // parsed never executed. Browser order: the submit's
            // onclick runs before the form's onsubmit.
            val (fields, applied) =
                    applyOnclickFieldAssignments(
                            listOf(submit.onclick, formAttrs["onsubmit"]),
                            hiddenFields,
                            formName = formAttrs["name"]?.takeIf { it.isNotEmpty() },
                            formId = formAttrs["id"]?.takeIf { it.isNotEmpty() },
                    )
            candidates.add(
                    CaptiveAction.FormSubmit(
                            url = actionUrl,
                            label = submit.label.trim(),
                            method = method,
                            fields = fields + listOfNotNull(submit.field),
                            disabled = submit.disabled,
                            appliedOnclickFields = applied,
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
        candidates.add(
                    CaptiveAction.Link(
                            url = url,
                            label = label.trim(),
                            disabled = isDisabledOrHidden(link.groupValues[1], attrs),
                    )
            )
    }

    val distinct = candidates.distinctBy { it.url + "|" + it.javaClass.simpleName }
    return when {
        distinct.size == 1 -> CaptiveClassification.Accept(distinct.single())
        distinct.size > 1 -> CaptiveClassification.Bail("ambiguous")
        else -> {
            // No accept action and nothing disqualifying (every
            // bail above already fired): a meta-refresh or a
            // simple JS navigation (4.140) means the portal
            // itself will present the next step — follow it
            // (waiting any stated delay) instead of bailing.
            // The target page is fully reclassified, so a JS
            // redirect onto a password form bails there.
            val meta = parseMetaRefresh(html, pageUrl)
            val js = parseJsRedirect(html, pageUrl)
            if (meta != null || js != null) {
                return if (js != null && (meta == null || js.first <= meta.first)) {
                    CaptiveClassification.Wait("js-redirect", js.second, js.first)
                } else {
                    CaptiveClassification.Wait("meta-refresh", meta!!.second, meta.first)
                }
            }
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
            /** Page the submit itself returned (plan 4.141), after
             * redirects. On submitted-not-validated this — not the
             * pre-submit page — is fingerprinted/captured: it is
             * the portal's answer, and discarding it made the
             * 2026-12-28 LA Fitness failure undiagnosable. */
            val responsePage: CaptivePageSnapshot? = null,
    ) : CaptiveAttemptOutcome()

    data class Bailed(
            val reason: String,
            val host: String?,
            val page: CaptivePageSnapshot? = null,
            /** Sanitized exception detail for network/TLS bails
             * (see [sanitizeCaptiveErrorDetail]); never a URL with
             * a query, never page content. */
            val detail: String? = null,
    ) : CaptiveAttemptOutcome()

    /** The network validated while we were waiting out a
     * countdown (user signed in, or an early disabled-submit
     * landed). Judged exactly like a validated submit. */
    data class AlreadyValidated(
            val host: String?,
            val page: CaptivePageSnapshot? = null,
    ) : CaptiveAttemptOutcome()
}


/**
 * One-line summary of a submit response for the INFO log
 * (plan 4.141): status, final host+path (never the query —
 * tokens ride portal URLs), body size, and how the response
 * page itself classifies. Logged for every submit, validated
 * or not, so the next submitted-not-validated is diagnosable
 * from diagnostics alone, capture toggle or not.
 */
internal fun captiveSubmitResponseLog(response: CaptiveFetchedPage): String {
    val parsed =
            try {
                URL(response.url)
            } catch (_: Exception) {
                null
            }
    val host = parsed?.host?.takeIf { it.isNotEmpty() } ?: "?"
    val path = redactSecrets(parsed?.path?.takeIf { it.isNotEmpty() } ?: "/")
    val classification =
            when {
                response.status == 204 -> "probe-passed"
                response.body.isBlank() -> "empty"
                else ->
                        when (val result = classifyCaptivePage(response.body, response.url)) {
                            is CaptiveClassification.Accept ->
                                    "accept label=\"" +
                                            redactSecrets(result.action.label)
                                                    .replace(Regex("""[\r\n"]+"""), " ")
                                                    .take(48) + "\""
                            is CaptiveClassification.Wait -> "wait:${result.reason}"
                            is CaptiveClassification.Bail -> "bail:${result.reason}"
                        }
            }
    return "captive-portal: submit response status=${response.status} " +
            "host=$host path=$path " +
            "bodyBytes=${response.body.toByteArray(Charsets.UTF_8).size} " +
            "class=$classification"
}

/** Make an exception message safe and useful for the INFO log:
 * URLs dropped whole (they can carry query tokens), long
 * token-like runs redacted, whitespace collapsed, capped. The
 * point is diagnosability from diagnostics alone — e.g. the
 * cleartext-policy IOException that silently broke 4.128. */
internal fun sanitizeCaptiveErrorDetail(error: Throwable): String? {
    val raw = error.message?.takeIf { it.isNotBlank() } ?: return null
    val cleaned =
            raw.replace(Regex("(?i)\\b[a-z][a-z0-9+.-]*://\\S+"), "<url>")
                    .replace(Regex("[A-Za-z0-9_\\-]{24,}"), "<redacted>")
                    .replace(Regex("\\s+"), " ")
                    .trim()
    return cleaned.take(160).takeIf { it.isNotEmpty() }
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
        /** Fetches external scripts for a capture (plan 4.136).
         * Called only after all capture gates pass, with the
         * final page; returns snapshots to attach. Default:
         * inline scripts only. */
        private val captureScripts: (CaptivePageSnapshot) -> List<CaptiveScriptSnapshot> =
                { emptyList() },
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
                val scripts =
                        try {
                            captureScripts(page)
                        } catch (_: Exception) {
                            emptyList()
                        }
                val captured = scripts.count { it.body != null }
                if (scripts.isNotEmpty()) {
                    logInfo(
                            "captive-portal: capture scripts external=${scripts.size} " +
                                    "fetched=$captured skippedOrFailed=${scripts.size - captured}"
                    )
                }
                captureSink(
                        reason,
                        buildCaptiveCaptureBlock(
                                reason,
                                clockMs(),
                                page.copy(scripts = scripts),
                        ),
                )
            } catch (_: Exception) {
                // Capture must never break the attempt flow.
            }
        }
        return when (val outcome = fetchAndSubmit(network)) {
            is CaptiveAttemptOutcome.AlreadyValidated -> {
                budget.reset(key)
                logInfo(
                        "captive-portal: validated for $key host=${outcome.host ?: "?"} " +
                                "during countdown wait"
                )
                notifyAccepted(outcome.host ?: "?")
                CaptiveHandlerResult.VALIDATED
            }
            is CaptiveAttemptOutcome.Bailed -> {
                logInfo(
                        "captive-portal: bailed for $key host=${outcome.host ?: "?"} " +
                                "reason=${outcome.reason}" +
                                (outcome.detail?.let { " detail=\"$it\"" } ?: "")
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
                // Plan 4.141: fingerprint/capture the submit
                // RESPONSE page — the portal's answer — falling
                // back to the pre-submit page only when the
                // response carried no body to capture.
                val evidencePage =
                        outcome.responsePage?.takeIf { it.html.isNotBlank() }
                                ?: outcome.page
                logInfo(
                        captiveStructuralFingerprint(
                                "submitted-not-validated",
                                evidencePage,
                                outcome.host,
                        )
                )
                captureOnce("submitted-not-validated", evidencePage)
                CaptiveHandlerResult.SUBMITTED_NOT_VALIDATED
            }
        }
    }
}

/** One fetched page as the countdown runner sees it. */
internal data class CaptiveFetchedPage(val status: Int, val url: String, val body: String)

/**
 * Countdown wait/poll orchestration (plan 4.133), pure: transport,
 * clock, and sleeper are injected, so tests run on a fake clock.
 *
 * Wait predicate — wait only when the page is otherwise
 * portal-plausible:
 * - the one accept action is present but disabled/hidden, or
 * - no accept action yet and no disqualifying content
 *   (`no-accept-action` / `js-shell` bails, or a meta-refresh
 *   [CaptiveClassification.Wait]).
 * Every other bail returns immediately, on the first fetch and on
 * every poll: a page that gains a password field mid-wait bails.
 *
 * Budget: [waitCapMs] total (90 s — countdowns are commonly
 * 5–30 s, occasionally 60 s), polling every [pollMs] (5 s: soon
 * after the button enables, at trivial load — one small GET per
 * poll on the captive network). Meta-refresh waits follow the
 * page's own delay, capped by the remaining budget. Sleeping is
 * sliced at 1 s so validation-by-other-means or network loss
 * aborts promptly. The outer budget (3 attempts/network, ≥5 min
 * apart) is unchanged and lives in the handler/budget.
 *
 * A disabled accept is submitted immediately and re-submitted on
 * each poll (HTTP ignores `disabled`; only a server-side minimum
 * wait can reject it, and re-submitting is how that wait is
 * satisfied). If it is still disabled at the cap, the final
 * submit stands and validation is judged by the handler as usual.
 * Exhausting the cap with no accept action at all bails
 * `countdown-timeout` with the last fetched page for
 * fingerprint/capture.
 */
internal class CaptiveCountdownRunner(
        private val fetch: (String) -> CaptiveFetchedPage,
        /** Submits the action and returns the response page
         * (plan 4.141: status/final URL/body are logged and, on
         * submitted-not-validated, captured). */
        private val submit: (CaptiveAction) -> CaptiveFetchedPage,
        private val snapshot: (CaptiveFetchedPage) -> CaptivePageSnapshot,
        private val isValidated: () -> Boolean = { false },
        private val isNetworkAlive: () -> Boolean = { true },
        private val clockMs: () -> Long,
        private val sleepMs: (Long) -> Unit,
        private val logInfo: (String) -> Unit = {},
        /** Fired once when a countdown wait begins (notification
         * text update); auto-cancel rules stay with the caller. */
        private val onWaiting: () -> Unit = {},
        private val waitCapMs: Long = WAIT_CAP_MS,
        private val pollMs: Long = POLL_MS,
) {
    private enum class WaitResult {
        ELAPSED,
        VALIDATED,
        NETWORK_LOST,
    }

    fun run(probeUrl: String): CaptiveAttemptOutcome {
        val startMs = clockMs()
        val deadlineMs = startMs + waitCapMs
        var nextUrl = probeUrl
        var lastPage: CaptivePageSnapshot? = null
        var lastHost: String? = null
        var waiting = false
        // Meta-refresh / JS-redirect follows to a different URL,
        // capped shared (4.140): HTTP redirects already cap at 5
        // per fetch in the fetcher, but a JS/meta loop across
        // fetches (A -> B -> A) needs its own bound. Same-URL
        // meta-refresh polling is the countdown shape and does
        // not count.
        var redirectFollows = 0
        // Unchanged js-shell tracking (4.140): a script shell
        // with no parseable redirect that serves byte-identical
        // pages poll after poll will not grow an accept button
        // server-side the way a no-accept-action countdown page
        // can; bail early instead of burning the full 90 s.
        var jsShellBody: String? = null
        var jsShellUrl: String? = null
        var jsShellSinceMs = 0L

        fun beginWait(host: String?, reason: String) {
            if (!waiting) {
                waiting = true
                logInfo(
                        "captive-portal: countdown wait start host=${host ?: "?"} " +
                                "reason=$reason capMs=$waitCapMs pollMs=$pollMs"
                )
                try {
                    onWaiting()
                } catch (_: Exception) {
                    // Notification update must never break the wait.
                }
            }
        }

        fun waitSlice(durationMs: Long): WaitResult {
            var remaining = durationMs
            while (remaining > 0) {
                val slice = minOf(1_000L, remaining)
                sleepMs(slice)
                remaining -= slice
                if (isValidated()) return WaitResult.VALIDATED
                if (!isNetworkAlive()) return WaitResult.NETWORK_LOST
            }
            return WaitResult.ELAPSED
        }

        fun bailFromError(error: Exception): CaptiveAttemptOutcome.Bailed {
            val reason =
                    when (error) {
                        is SSLException -> "tls-error"
                        is IOException -> "network-error:${error.javaClass.simpleName}"
                        else -> "error:${error.javaClass.simpleName}"
                    }
            return CaptiveAttemptOutcome.Bailed(
                    reason,
                    lastHost,
                    lastPage,
                    sanitizeCaptiveErrorDetail(error),
            )
        }

        while (true) {
            lastHost = hostOf(nextUrl) ?: lastHost
            val page =
                    try {
                        fetch(nextUrl)
                    } catch (e: Exception) {
                        return bailFromError(e)
                    }
            lastHost = hostOf(page.url) ?: lastHost
            val pageSnapshot = snapshot(page)
            lastPage = pageSnapshot
            val elapsedMs = clockMs() - startMs
            when {
                page.status == 204 -> {
                    return if (isValidated()) {
                        CaptiveAttemptOutcome.AlreadyValidated(lastHost, pageSnapshot)
                    } else {
                        CaptiveAttemptOutcome.Bailed("probe-passed", lastHost, pageSnapshot)
                    }
                }
                page.body.isBlank() ->
                    return CaptiveAttemptOutcome.Bailed(
                            "empty-portal-page",
                            lastHost,
                            pageSnapshot,
                    )
            }
            when (val classification = classifyCaptivePage(page.body, page.url)) {
                is CaptiveClassification.Accept -> {
                    val action = classification.action
                    if (action is CaptiveAction.FormSubmit &&
                                    action.appliedOnclickFields.isNotEmpty()
                    ) {
                        logInfo(
                                "captive-portal: onclick assignments applied " +
                                        "fields=${action.appliedOnclickFields}"
                        )
                    }
                    val submitResponse =
                            try {
                                submit(action)
                            } catch (e: Exception) {
                                return bailFromError(e)
                            }
                    logInfo(captiveSubmitResponseLog(submitResponse))
                    if (!action.disabled || clockMs() >= deadlineMs) {
                        if (waiting) {
                            logInfo(
                                    "captive-portal: countdown poll host=${lastHost ?: "?"} " +
                                            "elapsedMs=$elapsedMs outcome=" +
                                            if (action.disabled) {
                                                "disabled-accept-final-submit"
                                            } else {
                                                "accept"
                                            }
                            )
                        }
                        return CaptiveAttemptOutcome.Submitted(
                                hostOf(action.url) ?: lastHost ?: "?",
                                action.label,
                                pageSnapshot,
                                snapshot(submitResponse),
                        )
                    }
                    // Disabled pending a timer: the submit above may
                    // already satisfy a server that only enforces
                    // its own minimum wait; otherwise wait and
                    // re-fetch/re-submit on the poll schedule.
                    beginWait(lastHost, "disabled-accept")
                    logInfo(
                            "captive-portal: countdown poll host=${lastHost ?: "?"} " +
                                    "elapsedMs=$elapsedMs outcome=disabled-accept"
                    )
                    when (waitSlice(minOf(pollMs, deadlineMs - clockMs()))) {
                        WaitResult.VALIDATED ->
                            return CaptiveAttemptOutcome.AlreadyValidated(
                                    lastHost,
                                    pageSnapshot,
                            )
                        WaitResult.NETWORK_LOST ->
                            return CaptiveAttemptOutcome.Bailed(
                                    "network-lost",
                                    lastHost,
                                    pageSnapshot,
                            )
                        WaitResult.ELAPSED -> nextUrl = page.url
                    }
                }
                is CaptiveClassification.Wait -> {
                    if (clockMs() >= deadlineMs) {
                        return CaptiveAttemptOutcome.Bailed(
                                "countdown-timeout",
                                lastHost,
                                pageSnapshot,
                                "last=${classification.reason}",
                        )
                    }
                    val target = classification.refreshUrl
                    if (target != null && target != page.url) {
                        redirectFollows += 1
                        if (redirectFollows > MAX_REDIRECT_FOLLOWS) {
                            return CaptiveAttemptOutcome.Bailed(
                                    "redirect-loop",
                                    lastHost,
                                    pageSnapshot,
                                    "last=${classification.reason}",
                            )
                        }
                    }
                    beginWait(lastHost, classification.reason)
                    if (classification.reason == "js-redirect") {
                        // Host only, never the query (tokens ride
                        // portal URLs).
                        logInfo(
                                "captive-portal: js redirect host=" +
                                        "${hostOf(target ?: page.url) ?: "?"} " +
                                        "delayMs=${classification.refreshDelayMs}"
                        )
                    }
                    logInfo(
                            "captive-portal: countdown poll host=${lastHost ?: "?"} " +
                                    "elapsedMs=$elapsedMs outcome=${classification.reason} " +
                                    "refreshDelayMs=${classification.refreshDelayMs}"
                    )
                    // Follow the page's own delay, capped by the
                    // remaining budget. Meta-refresh floors at
                    // 1 s so a 0-delay refresh loop cannot spin
                    // fetches; an immediate JS navigation follows
                    // immediately (the follow cap bounds loops).
                    val floorMs =
                            if (classification.reason == "js-redirect") 0L else 1_000L
                    val waitMs =
                            minOf(
                                    maxOf(classification.refreshDelayMs, floorMs),
                                    deadlineMs - clockMs(),
                            )
                    when (waitSlice(waitMs)) {
                        WaitResult.VALIDATED ->
                            return CaptiveAttemptOutcome.AlreadyValidated(
                                    lastHost,
                                    pageSnapshot,
                            )
                        WaitResult.NETWORK_LOST ->
                            return CaptiveAttemptOutcome.Bailed(
                                    "network-lost",
                                    lastHost,
                                    pageSnapshot,
                            )
                        WaitResult.ELAPSED ->
                            nextUrl = classification.refreshUrl ?: page.url
                    }
                }
                is CaptiveClassification.Bail -> {
                    val waitable =
                            classification.reason == "no-accept-action" ||
                                    classification.reason == "js-shell"
                    if (!waitable) {
                        return CaptiveAttemptOutcome.Bailed(
                                classification.reason,
                                lastHost,
                                pageSnapshot,
                        )
                    }
                    if (clockMs() >= deadlineMs) {
                        return CaptiveAttemptOutcome.Bailed(
                                "countdown-timeout",
                                lastHost,
                                pageSnapshot,
                                "last=${classification.reason}",
                        )
                    }
                    if (classification.reason == "js-shell") {
                        if (page.body == jsShellBody && page.url == jsShellUrl) {
                            if (clockMs() - jsShellSinceMs >= JS_SHELL_UNCHANGED_MS) {
                                return CaptiveAttemptOutcome.Bailed(
                                        "js-shell",
                                        lastHost,
                                        pageSnapshot,
                                        "unchangedMs=${clockMs() - jsShellSinceMs}",
                                )
                            }
                        } else {
                            jsShellBody = page.body
                            jsShellUrl = page.url
                            jsShellSinceMs = clockMs()
                        }
                    }
                    beginWait(lastHost, classification.reason)
                    logInfo(
                            "captive-portal: countdown poll host=${lastHost ?: "?"} " +
                                    "elapsedMs=$elapsedMs outcome=${classification.reason}"
                    )
                    when (waitSlice(minOf(pollMs, deadlineMs - clockMs()))) {
                        WaitResult.VALIDATED ->
                            return CaptiveAttemptOutcome.AlreadyValidated(
                                    lastHost,
                                    pageSnapshot,
                            )
                        WaitResult.NETWORK_LOST ->
                            return CaptiveAttemptOutcome.Bailed(
                                    "network-lost",
                                    lastHost,
                                    pageSnapshot,
                            )
                        WaitResult.ELAPSED -> nextUrl = page.url
                    }
                }
            }
        }
    }

    companion object {
        const val WAIT_CAP_MS = 90_000L
        const val POLL_MS = 5_000L

        /** Meta/JS follows to a different URL per attempt. */
        const val MAX_REDIRECT_FOLLOWS = 5

        /** Byte-identical js-shell polls tolerated before
         * bailing early (4.140). 30 s still covers a server-side
         * timer that swaps the shell for a real page; the
         * no-accept-action countdown shape keeps the full cap. */
        const val JS_SHELL_UNCHANGED_MS = 30_000L
    }
}

internal fun hostOf(url: String): String? =
        try {
            URL(url).host.takeIf { it.isNotEmpty() }
        } catch (_: Exception) {
            null
        }

/** Per-attempt cookie jar, preserved across countdown polls and
 * redirects. Domain/path scoped; values never logged or captured
 * (names only, for the slice-2 snapshot). */
internal class CaptiveCookieJar {
    private data class Cookie(
            val name: String,
            val value: String,
            val domain: String,
            val path: String,
    )

    private val cookies = mutableListOf<Cookie>()

    fun store(url: URL, setCookieHeaders: List<String>) {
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

    fun headerFor(url: URL): String? {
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

    fun names(): List<String> = cookies.map { it.name }.distinct()
}

/** Plain-HTTP captive requests use the raw-socket client (the app
 * network security config blocks cleartext HttpURLConnection to
 * arbitrary portal hosts); HTTPS keeps HttpURLConnection. */
internal fun captiveUsesRawSocket(url: String): Boolean =
        url.startsWith("http://", ignoreCase = true)

internal data class CaptiveRawResponse(
        val status: Int,
        val headers: List<Pair<String, String>>,
        val body: ByteArray,
) {
    fun header(name: String): String? =
            headers.firstOrNull { it.first.equals(name, ignoreCase = true) }?.second

    fun headersNamed(name: String): List<String> =
            headers.filter { it.first.equals(name, ignoreCase = true) }.map { it.second }
}

/**
 * Minimal HTTP/1.1 over an already-connected [socket] (the caller
 * binds it to the captive Network). Sends `Accept-Encoding:
 * identity` and `Connection: close`; parses status line, headers,
 * and a chunked / content-length / read-to-EOF body, capped at
 * [maxBodyBytes]. Gzip is decoded if a server sends it anyway.
 * Pure JVM — unit-tested against a loopback server fixture.
 */
internal fun captiveHttpOverSocket(
        socket: Socket,
        method: String,
        url: URL,
        body: String?,
        headers: List<Pair<String, String>>,
        maxBodyBytes: Int,
        deadlineMs: Long = Long.MAX_VALUE,
): CaptiveRawResponse {
    val target = url.file.ifEmpty { "/" }
    val bareHost = if (url.host.contains(':')) "[${url.host}]" else url.host
    val hostHeader =
            if (url.port != -1 && url.port != 80) {
                "$bareHost:${url.port}"
            } else {
                bareHost
            }
    val request = StringBuilder()
    request.append("$method $target HTTP/1.1\r\n")
    request.append("Host: $hostHeader\r\n")
    for ((name, value) in headers) {
        request.append("$name: $value\r\n")
    }
    request.append("Accept-Encoding: identity\r\n")
    request.append("Connection: close\r\n")
    val bodyBytes = body?.toByteArray(Charsets.UTF_8)
    if (bodyBytes != null) {
        request.append("Content-Type: application/x-www-form-urlencoded\r\n")
        request.append("Content-Length: ${bodyBytes.size}\r\n")
    }
    request.append("\r\n")
    val out = socket.getOutputStream()
    out.write(request.toString().toByteArray(Charsets.US_ASCII))
    if (bodyBytes != null) out.write(bodyBytes)
    out.flush()
    // Deadline-checking wrapper: soTimeout alone resets on every
    // read, so a slow-drip body could outlive the fetch budget.
    val rawInput = socket.getInputStream()
    val deadlineInput =
            object : InputStream() {
                override fun read(): Int {
                    checkDeadline()
                    return rawInput.read()
                }

                override fun read(buffer: ByteArray, offset: Int, length: Int): Int {
                    checkDeadline()
                    return rawInput.read(buffer, offset, length)
                }

                private fun checkDeadline() {
                    if (System.currentTimeMillis() > deadlineMs) {
                        throw IOException("fetch budget exceeded")
                    }
                }
            }
    return parseCaptiveHttpResponse(BufferedInputStream(deadlineInput), maxBodyBytes)
}

internal fun parseCaptiveHttpResponse(
        input: InputStream,
        maxBodyBytes: Int,
): CaptiveRawResponse {
    // Skip interim 1xx responses (100 Continue etc.).
    var status: Int
    var headers: List<Pair<String, String>>
    while (true) {
        val statusLine = readHttpLine(input) ?: throw IOException("empty HTTP response")
        val match =
                Regex("^HTTP/\\d+(?:\\.\\d+)?\\s+(\\d{3})\\b").find(statusLine)
                        ?: throw IOException("malformed HTTP status line")
        status = match.groupValues[1].toInt()
        headers = mutableListOf()
        var headerBytes = 0
        while (true) {
            val line = readHttpLine(input) ?: break
            if (line.isEmpty()) break
            headerBytes += line.length
            if (headerBytes > MAX_HEADER_BYTES) throw IOException("HTTP headers too large")
            val colon = line.indexOf(':')
            if (colon > 0) {
                headers.add(line.substring(0, colon).trim() to line.substring(colon + 1).trim())
            }
        }
        if (status !in 100..199 || status == 101) break
    }
    val response = CaptiveRawResponse(status, headers, ByteArray(0))
    if (status == 204 || status == 304 || status in 100..199) return response
    val transferEncoding = response.header("Transfer-Encoding")?.lowercase().orEmpty()
    val contentLength = response.header("Content-Length")?.toLongOrNull()
    val rawBody =
            when {
                transferEncoding.contains("chunked") -> readChunkedBody(input, maxBodyBytes)
                contentLength != null ->
                    readExactlyUpTo(input, minOf(contentLength, maxBodyBytes.toLong()).toInt())
                else -> readToEofUpTo(input, maxBodyBytes)
            }
    val body =
            if (response.header("Content-Encoding")?.lowercase()?.contains("gzip") == true &&
                            rawBody.isNotEmpty()
            ) {
                try {
                    GZIPInputStream(rawBody.inputStream()).use { gzip ->
                        readToEofUpTo(gzip, maxBodyBytes)
                    }
                } catch (_: IOException) {
                    rawBody
                }
            } else {
                rawBody
            }
    return CaptiveRawResponse(status, headers, body)
}

private const val MAX_HEADER_BYTES = 64 * 1024

private fun readHttpLine(input: InputStream): String? {
    val buffer = ByteArrayOutputStream()
    while (true) {
        val byte = input.read()
        if (byte < 0) {
            return if (buffer.size() == 0) null else buffer.toString("ISO-8859-1")
        }
        if (byte == '\n'.code) break
        if (byte != '\r'.code) buffer.write(byte)
        if (buffer.size() > MAX_HEADER_BYTES) throw IOException("HTTP line too long")
    }
    return buffer.toString("ISO-8859-1")
}

private fun readExactlyUpTo(input: InputStream, count: Int): ByteArray {
    val buffer = ByteArray(count)
    var total = 0
    while (total < count) {
        val read = input.read(buffer, total, count - total)
        if (read < 0) break
        total += read
    }
    return buffer.copyOf(total)
}

private fun readToEofUpTo(input: InputStream, maxBytes: Int): ByteArray {
    val out = ByteArrayOutputStream()
    val chunk = ByteArray(8192)
    while (out.size() < maxBytes) {
        val read = input.read(chunk, 0, minOf(chunk.size, maxBytes - out.size()))
        if (read < 0) break
        out.write(chunk, 0, read)
    }
    return out.toByteArray()
}

private fun readChunkedBody(input: InputStream, maxBytes: Int): ByteArray {
    val out = ByteArrayOutputStream()
    while (true) {
        val sizeLine = readHttpLine(input) ?: break
        val size =
                sizeLine.substringBefore(';').trim().toIntOrNull(16)
                        ?: throw IOException("malformed chunk size")
        if (size == 0) {
            // Trailers until the blank line.
            while (true) {
                val trailer = readHttpLine(input)
                if (trailer.isNullOrEmpty()) break
            }
            break
        }
        val wanted = minOf(size, maxBytes - out.size()).coerceAtLeast(0)
        val chunk = readExactlyUpTo(input, wanted)
        out.write(chunk)
        if (out.size() >= maxBytes) break // connection closes anyway
        // Skip any unread remainder of this chunk plus its CRLF.
        var skip = (size - wanted).toLong() + 2
        while (skip > 0) {
            val skipped = input.skip(skip)
            if (skipped <= 0) {
                if (input.read() < 0) break
                skip -= 1
            } else {
                skip -= skipped
            }
        }
    }
    return out.toByteArray()
}

/**
 * Android fetcher: probe → portal page → classify → submit, every
 * request bound to the captive [Network] so traffic egresses that
 * Wi-Fi/ethernet outside the tunnel (protect() alone could egress
 * via cellular). Plain HTTP goes over a raw socket bound with
 * [Network.bindSocket] and DNS via [Network.getAllByName] — the
 * app network security config blocks cleartext HttpURLConnection
 * to arbitrary portal hosts, which is how 4.128 silently never
 * fetched a real portal (plan 4.133). HTTPS keeps
 * [Network.openConnection] with platform-default TLS verification
 * (any TLS error bails). Redirects capped at 5, per-attempt
 * cookie jar preserved across countdown polls, ~10 s budget per
 * fetch (the countdown wait itself is capped separately by
 * [CaptiveCountdownRunner]), no JS. Never logs page content.
 */
internal class CaptivePortalFetcher(
        private val network: Network,
        private val isValidated: () -> Boolean = { false },
        private val isNetworkAlive: () -> Boolean = { true },
        private val logInfo: (String) -> Unit = {},
        private val onWaiting: () -> Unit = {},
) {
    private val cookies = CaptiveCookieJar()

    /** Deadline for the fetch currently in flight (one probe/poll/
     * submit redirect chain), refreshed per fetch so countdown
     * polls each get their own budget. */
    private var fetchDeadlineMs = 0L

    /** Every URL requested, in order (probe + redirects + polls;
     * submit requests append after the portal snapshot is taken).
     * Only ever emitted query/fragment-stripped, in a capture
     * block. */
    private val redirectChain = mutableListOf<String>()

    private fun snapshot(body: String, url: String): CaptivePageSnapshot =
            CaptivePageSnapshot(
                    html = body,
                    pageUrl = url,
                    redirectChain = redirectChain.toList(),
                    // Names only — cookie values are never captured.
                    cookieNames = cookies.names(),
            )

    private data class Response(
            val status: Int,
            val url: String,
            val body: String,
            val location: String?,
    )

    fun run(): CaptiveAttemptOutcome {
        val runner =
                CaptiveCountdownRunner(
                        fetch = { url ->
                            val response = requestFollowingRedirects("GET", url, null)
                            CaptiveFetchedPage(response.status, response.url, response.body)
                        },
                        submit = { action -> submit(action) },
                        snapshot = { page -> snapshot(page.body, page.url) },
                        isValidated = isValidated,
                        isNetworkAlive = isNetworkAlive,
                        clockMs = { System.currentTimeMillis() },
                        sleepMs = { Thread.sleep(it) },
                        logInfo = logInfo,
                        onWaiting = onWaiting,
                )
        return runner.run(PROBE_URL)
    }

    private fun submit(action: CaptiveAction): CaptiveFetchedPage {
        val response =
                when (action) {
                    is CaptiveAction.Link ->
                            requestFollowingRedirects("GET", action.url, null)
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
                            val url =
                                    if (encoded.isEmpty()) action.url
                                    else action.url + separator + encoded
                            requestFollowingRedirects("GET", url, null)
                        }
                    }
                }
        // Plan 4.141: the response is evidence, not exhaust —
        // the runner logs it and the handler captures it when
        // the network never validates.
        return CaptiveFetchedPage(response.status, response.url, response.body)
    }

    private fun requestFollowingRedirects(
            method: String,
            url: String,
            body: String?,
            budgetMs: Long = FETCH_BUDGET_MS,
            maxBodyBytes: Int = MAX_BODY_BYTES,
    ): Response {
        fetchDeadlineMs = System.currentTimeMillis() + budgetMs
        var currentMethod = method
        var currentUrl = url
        var currentBody = body
        var redirects = 0
        while (true) {
            redirectChain.add(currentUrl)
            val response = request(currentMethod, currentUrl, currentBody, maxBodyBytes)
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

    private fun request(method: String, url: String, body: String?, maxBodyBytes: Int): Response {
        val remaining = fetchDeadlineMs - System.currentTimeMillis()
        if (remaining <= 0) throw IOException("fetch budget exceeded")
        val timeoutMs = minOf(3_000L, remaining).toInt()
        val parsed = URL(url)
        val headers = mutableListOf(
                "User-Agent" to USER_AGENT,
                "Accept" to "text/html, */*;q=0.1",
        )
        cookies.headerFor(parsed)?.let { headers.add("Cookie" to it) }
        return if (captiveUsesRawSocket(url)) {
            requestRawHttp(method, parsed, body, headers, timeoutMs, maxBodyBytes)
        } else {
            requestHttps(method, parsed, body, headers, timeoutMs, maxBodyBytes)
        }
    }

    /** Plain HTTP over a socket bound to the captive network,
     * bypassing the cleartext policy that blocks
     * HttpURLConnection to arbitrary portal hosts. DNS resolves
     * on that network too (portal names often only resolve
     * there). */
    private fun requestRawHttp(
            method: String,
            url: URL,
            body: String?,
            headers: List<Pair<String, String>>,
            timeoutMs: Int,
            maxBodyBytes: Int,
    ): Response {
        val port = if (url.port != -1) url.port else 80
        val addresses = network.getAllByName(url.host)
        if (addresses.isEmpty()) throw IOException("no addresses for portal host")
        var lastError: IOException? = null
        var connected: Socket? = null
        for (address in addresses) {
            val socket = Socket()
            try {
                network.bindSocket(socket)
                socket.connect(InetSocketAddress(address, port), timeoutMs)
                socket.soTimeout = timeoutMs
                connected = socket
                break
            } catch (e: IOException) {
                lastError = e
                try {
                    socket.close()
                } catch (_: IOException) {}
            }
        }
        val socket = connected ?: throw lastError
                ?: IOException("could not connect to portal host")
        try {
            val raw =
                    captiveHttpOverSocket(
                            socket,
                            method,
                            url,
                            body,
                            headers,
                            maxBodyBytes,
                            fetchDeadlineMs,
                    )
            cookies.store(url, raw.headersNamed("Set-Cookie"))
            return Response(
                    raw.status,
                    url.toString(),
                    String(raw.body, charset(charsetOf(raw.header("Content-Type")))),
                    raw.header("Location"),
            )
        } finally {
            try {
                socket.close()
            } catch (_: IOException) {}
        }
    }

    private fun requestHttps(
            method: String,
            url: URL,
            body: String?,
            headers: List<Pair<String, String>>,
            timeoutMs: Int,
            maxBodyBytes: Int,
    ): Response {
        val connection = network.openConnection(url) as HttpURLConnection
        try {
            connection.instanceFollowRedirects = false
            connection.connectTimeout = timeoutMs
            connection.readTimeout = timeoutMs
            connection.requestMethod = method
            for ((name, value) in headers) {
                connection.setRequestProperty(name, value)
            }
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
            cookies.store(
                    url,
                    connection.headerFields.entries
                            .firstOrNull { it.key?.equals("Set-Cookie", ignoreCase = true) == true }
                            ?.value
                            .orEmpty(),
            )
            val stream =
                    try {
                        connection.inputStream
                    } catch (_: IOException) {
                        connection.errorStream
                    }
            val text =
                    stream?.use { input ->
                        val buffer = ByteArray(maxBodyBytes)
                        var total = 0
                        while (total < buffer.size) {
                            val read = input.read(buffer, total, buffer.size - total)
                            if (read < 0) break
                            total += read
                        }
                        String(buffer, 0, total, charset(charsetOf(connection.contentType)))
                    }
                            ?: ""
            return Response(status, url.toString(), text, connection.getHeaderField("Location"))
        } finally {
            connection.disconnect()
        }
    }

    /**
     * Fetch external scripts of the final page for capture
     * (plan 4.136). Called only after the capture gates pass.
     * Same-host only: cross-host scripts are listed as skipped
     * (CDN bundles are huge and low-value; portal logic is
     * inline or same-host). Same network-bound fetcher and
     * cookie jar as the attempt, so a script behind the
     * portal's session cookie still loads; HTTPS keeps platform
     * TLS verification — a TLS error skips that script, never
     * the capture. Caps: [CAPTIVE_CAPTURE_JS_MAX_EXTERNAL_FETCHES]
     * fetches, [SCRIPT_FETCH_MAX_BYTES] raw per script,
     * [SCRIPT_FETCH_TOTAL_BUDGET_MS] overall. Failures return a
     * note snapshot, never throw.
     */
    fun fetchCaptureScripts(page: CaptivePageSnapshot): List<CaptiveScriptSnapshot> {
        val pageHost = hostOf(page.pageUrl)?.lowercase()
        val externalUrls =
                extractCaptiveScripts(page.html, page.pageUrl)
                        .mapNotNull { it.sourceUrl }
                        .distinct()
        val deadlineMs = System.currentTimeMillis() + SCRIPT_FETCH_TOTAL_BUDGET_MS
        var fetches = 0
        return externalUrls.map { url ->
            val host = hostOf(url)?.lowercase()
            when {
                host == null || pageHost == null || host != pageHost ->
                        CaptiveScriptSnapshot(url, note = "cross-host not fetched")
                fetches >= CAPTIVE_CAPTURE_JS_MAX_EXTERNAL_FETCHES ->
                        CaptiveScriptSnapshot(url, note = "external fetch cap")
                else -> {
                    fetches += 1
                    val remaining = deadlineMs - System.currentTimeMillis()
                    if (remaining <= 0) {
                        CaptiveScriptSnapshot(url, note = "fetch budget exceeded")
                    } else {
                        try {
                            val response =
                                    requestFollowingRedirects(
                                            "GET",
                                            url,
                                            null,
                                            budgetMs = minOf(SCRIPT_FETCH_BUDGET_MS, remaining),
                                            maxBodyBytes = SCRIPT_FETCH_MAX_BYTES,
                                    )
                            if (response.status in 200..299) {
                                CaptiveScriptSnapshot(
                                        sourceUrl = url,
                                        body = response.body,
                                        truncatedAtFetch =
                                                response.body.toByteArray(Charsets.UTF_8)
                                                        .size >= SCRIPT_FETCH_MAX_BYTES,
                                )
                            } else {
                                CaptiveScriptSnapshot(
                                        url,
                                        note = "fetch failed http-${response.status}",
                                )
                            }
                        } catch (e: Exception) {
                            val detail = sanitizeCaptiveErrorDetail(e)
                            CaptiveScriptSnapshot(
                                    url,
                                    note =
                                            "fetch failed ${e.javaClass.simpleName}" +
                                                    (detail?.let { ": $it" } ?: ""),
                            )
                        }
                    }
                }
            }
        }
    }

    private fun charsetOf(contentType: String?): String =
            contentType
                    ?.substringAfter("charset=", "")
                    ?.substringBefore(';')
                    ?.trim()
                    ?.takeIf { it.isNotEmpty() }
                    ?: "UTF-8"

    companion object {
        /** Android's standard plain-HTTP connectivity probe; a
         * captive portal intercepts it with a redirect or a page. */
        const val PROBE_URL = "http://connectivitycheck.gstatic.com/generate_204"
        const val MAX_REDIRECTS = 5
        const val FETCH_BUDGET_MS = 10_000L
        const val MAX_BODY_BYTES = 512 * 1024
        /** Raw cap per captured external script: capture keeps
         * 32 KiB after redaction, so downloading a megabyte
         * bundle to truncate it is waste; 128 KiB of raw JS
         * still shows whether the head is library or logic. */
        const val SCRIPT_FETCH_MAX_BYTES = 128 * 1024
        const val SCRIPT_FETCH_BUDGET_MS = 5_000L
        const val SCRIPT_FETCH_TOTAL_BUDGET_MS = 15_000L
        const val USER_AGENT = "Mozilla/5.0 (Linux; Android) Bonded captive-portal check"
        private val REDIRECT_STATUSES = setOf(301, 302, 303, 307, 308)
    }
}
