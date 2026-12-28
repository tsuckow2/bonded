package com.bonded.bonded_app

import java.net.URL

/**
 * Captive-portal bail page capture, slice 2 (plan 4.128).
 *
 * When an auto-accept attempt does not complete (classifier bail or
 * submitted-but-never-validated), a redacted copy of the portal page
 * can ride the diagnostics log so detection can be improved from
 * real pages. This is a separate opt-in from auto-accept and from
 * diagnostics upload, default OFF, and capture fires only when all
 * three gates hold (see [captiveCaptureAllowed]):
 *
 *  (a) an auto-accept attempt ran and did not complete,
 *  (b) diagnostics upload is enabled for the active record,
 *  (c) the capture toggle is on.
 *
 * Redaction is a pure function ([redactCaptivePage]) applied before
 * anything is stored or logged, biased to over-redact: a miss is a
 * privacy bug, an over-redacted class name is not. Rules:
 *
 *  - every input/button/option `value` stripped (hidden tokens and
 *    pre-filled room/name/email alike); name/type kept;
 *  - URL query strings and fragments stripped everywhere (href,
 *    action, src, redirect chain, URLs in text); scheme+host+path
 *    kept, userinfo dropped, javascript:/data:/mailto: URLs dropped;
 *  - cookie values never captured (names only); Cookie/Set-Cookie
 *    header text in a page has its values stripped;
 *  - MAC addresses, IPv4/IPv6 addresses, and email addresses
 *    replaced;
 *  - long token-like strings replaced: alphanumeric/base64 runs of
 *    16+ chars, hyphen/underscore-joined runs of 16+ chars carrying
 *    a digit or mixed case, JWTs, UUIDs, percent-encoded runs, and
 *    sensitive `key=value` assignments (token/session/password/...);
 *  - script bodies are captured separately (plan 4.136, below)
 *    under the same triple gate, redacted and capped; in the page
 *    copy itself script/style bodies are stripped, tags kept with
 *    redacted attributes; inline style, srcdoc, srcset, and
 *    data-* values stripped; event handlers stripped EXCEPT
 *    form onsubmit and submit onclick (plan 4.141 — they are
 *    portal logic on the same consent surface as scripts, e.g.
 *    the FortiGate handler that sets the disclaimer answer
 *    field; captured redacted and capped, all other handlers
 *    still stripped); textarea/option bodies (pre-filled values)
 *    stripped;
 *    HTML comments stripped;
 *  - size-capped after redaction with a truncation marker.
 *
 * Scripts (plan 4.136): a JS-injected accept button is invisible
 * in the page copy, so inline script bodies and same-host
 * external scripts ride the capture as their own section, same
 * triple gate, redacted with [redactCaptiveScript]. Cross-host
 * scripts are listed but not fetched (CDN library bundles are
 * huge and low-value; portal logic is inline or same-host).
 * Style bodies stay stripped. Event handlers stay stripped
 * except form onsubmit / submit onclick (plan 4.141, above).
 * Scripts render smallest-first (plan 4.141): a 28 KB packed
 * library must not starve the 1 KB logic scripts behind it in
 * document order — the LA Fitness capture lost exactly those.
 *
 * Transport: the diagnostics upload envelope is a single `log_text`
 * field tail-capped at 512 KiB — there is no attachment mechanism —
 * so the capture rides the diagnostics ring as a delimited block,
 * capped at [CAPTIVE_CAPTURE_MAX_BYTES] (32 KiB) of page so one
 * capture cannot evict the rest of the ring/upload. Logcat only
 * ever gets a one-line summary, never the capture itself.
 */

/** Page cap for one capture, after redaction. Ring-only transport
 * (see above): 32 KiB is ~6% of the 512 KiB upload tail cap. */
internal const val CAPTIVE_CAPTURE_MAX_BYTES = 32 * 1024

/** Total budget for the scripts section of one capture, after
 * redaction. Portal countdown/button logic is usually a few KiB
 * inline; 64 KiB leaves room for a same-host bundle head while
 * keeping page+scripts (~96 KiB worst case) under a fifth of the
 * 512 KiB upload tail cap. */
internal const val CAPTIVE_CAPTURE_JS_MAX_BYTES = 64 * 1024

/** Per-script cap after redaction, so one bundle cannot starve
 * the inline logic that usually matters. */
internal const val CAPTIVE_CAPTURE_JS_PER_SCRIPT_MAX_BYTES = 32 * 1024

/** Scripts rendered in one capture (inline + external, document
 * order); the rest are counted in a skipped line. */
internal const val CAPTIVE_CAPTURE_JS_MAX_SCRIPTS = 10

/** Per-handler cap after redaction (plan 4.141): submit/form
 * handlers are glue, usually a line; 2 KiB shows the logic
 * without letting one handler eat the page budget. */
internal const val CAPTIVE_CAPTURE_HANDLER_MAX_CHARS = 2048

/** External scripts fetched for one capture (same-host only). */
internal const val CAPTIVE_CAPTURE_JS_MAX_EXTERNAL_FETCHES = 6

internal const val CAPTIVE_CAPTURE_TRUNCATION_MARKER =
        "\n[truncated: redacted capture capped at $CAPTIVE_CAPTURE_MAX_BYTES bytes]\n"

/** The portal page as fetched, before any redaction. Held in memory
 * only for the attempt; never logged raw. [cookieNames] carries
 * names only — cookie values are never captured. */
internal data class CaptivePageSnapshot(
        val html: String,
        val pageUrl: String,
        val redirectChain: List<String> = emptyList(),
        val cookieNames: List<String> = emptyList(),
        /** External scripts fetched for capture (plan 4.136),
         * filled only after the capture gates pass. Inline
         * scripts are extracted from [html] at block build. */
        val scripts: List<CaptiveScriptSnapshot> = emptyList(),
)

/** One external script as fetched for capture, before redaction.
 * [body] null means not captured; [note] says why (cross-host
 * skip, fetch failure) in sanitized form. */
internal data class CaptiveScriptSnapshot(
        val sourceUrl: String,
        val body: String? = null,
        val note: String? = null,
        /** Fetch hit its raw body cap; [body] is a prefix. */
        val truncatedAtFetch: Boolean = false,
)

/** The two user-controlled capture gates, read fresh at capture
 * time. Both default OFF. */
internal data class CaptiveCaptureConsent(
        val diagnosticsUploadEnabled: Boolean = false,
        val captureToggleOn: Boolean = false,
)

/** Capture gate: all three conditions, no exceptions. Gate (a) is
 * the attempt outcome itself — the handler only reaches a capture
 * call site on bail or submitted-but-never-validated — and is
 * spelled out here so the matrix is testable in one place. */
internal fun captiveCaptureAllowed(
        attemptDidNotComplete: Boolean,
        diagnosticsUploadEnabled: Boolean,
        captureToggleOn: Boolean,
): Boolean = attemptDidNotComplete && diagnosticsUploadEnabled && captureToggleOn

private const val REDACTED = "[redacted]"

private val URL_ATTRS =
        setOf(
                "href", "action", "src", "poster", "background", "formaction",
                "cite", "data", "longdesc", "manifest", "codebase", "dynsrc",
                "lowsrc", "xlink:href", "usemap", "profile", "xmlns",
        )

/**
 * Strip a URL to scheme+host+path: query, fragment, and userinfo
 * dropped; javascript:/data:/vbscript:/mailto:/tel: URLs (which can
 * embed arbitrary payloads or an email address) dropped whole. The
 * remainder still passes secret redaction (an IP-literal host or a
 * token-like path segment must not survive).
 */
internal fun stripUrlQueryAndFragment(rawUrl: String): String {
    val url = decodeEntities(rawUrl).trim()
    if (url.isEmpty()) return url
    val lower = url.lowercase()
    if (lower.startsWith("javascript:") || lower.startsWith("data:") ||
                    lower.startsWith("vbscript:") || lower.startsWith("mailto:") ||
                    lower.startsWith("tel:")
    ) {
        return REDACTED
    }
    var end = url.length
    val queryAt = url.indexOf('?')
    if (queryAt >= 0) end = minOf(end, queryAt)
    val fragmentAt = url.indexOf('#')
    if (fragmentAt >= 0) end = minOf(end, fragmentAt)
    var stripped = url.substring(0, end)
    // Drop userinfo: scheme://user:pass@host -> scheme://host, and
    // the protocol-relative //user:pass@host form.
    val authorityStart =
            when {
                stripped.contains("://") -> stripped.indexOf("://") + 3
                stripped.startsWith("//") -> 2
                else -> -1
            }
    if (authorityStart >= 0) {
        val authorityEnd =
                stripped.indexOf('/', authorityStart).let { if (it < 0) stripped.length else it }
        val authority = stripped.substring(authorityStart, authorityEnd)
        val at = authority.lastIndexOf('@')
        if (at >= 0) {
            stripped =
                    stripped.substring(0, authorityStart) +
                            authority.substring(at + 1) +
                            stripped.substring(authorityEnd)
        }
    }
    return redactSecrets(stripped, stripUrls = false)
}

/** Secret-pattern redaction for text and attribute values. Order
 * matters: structured headers/assignments first, then addresses,
 * then generic token runs. */
internal fun redactSecrets(text: String, stripUrls: Boolean = true): String {
    var out = text
    // Cookie / Set-Cookie header text: keep names, strip values.
    out =
            Regex("""(?i)\b(set-cookie|cookie)(\s*:\s*)([^\r\n<]+)""").replace(out) { match ->
                val names =
                        match.groupValues[3].split(';').mapNotNull { part ->
                            val name = part.trim().substringBefore('=').trim()
                            name.takeIf { it.isNotEmpty() && it.length <= 64 }
                        }
                val rendered =
                        if (names.isEmpty()) {
                            REDACTED
                        } else {
                            names.joinToString("; ") { "$it=$REDACTED" }
                        }
                "${match.groupValues[1]}${match.groupValues[2]}$rendered"
            }
    // Authorization headers, any scheme.
    out =
            Regex("""(?i)\b(authorization)(\s*:\s*)\S+(?:\s+\S+)?""")
                    .replace(out, "$1$2$REDACTED")
    // Sensitive key=value / key: value assignments.
    out =
            Regex(
                            """(?i)\b(password|passwd|pwd|secret|token|access[_-]?token|refresh[_-]?token|id[_-]?token|session(?:id)?|sid|csrf|xsrf|api[_-]?key|auth|credential|private[_-]?key|mac(?:[_-]?address)?|device[_-]?id|client[_-]?id|user[_-]?id|username|e-?mail|room|guest|last[_-]?name|surname|phone)(\s*[:=]\s*)("[^"]*"|'[^']*'|[^\s&;<>]+)"""
                    )
                    .replace(out, "$1$2$REDACTED")
    // Room/unit numbers in prose ("your room: 412").
    out =
            Regex("""(?i)\b(room|unit)(\s*(?:#|number|no\.?)?\s*[:#]?\s*)\d{1,6}\b""")
                    .replace(out, "$1$2$REDACTED")
    // JWTs and UUIDs (their dot/hyphen segments can each be short).
    out =
            Regex("""\beyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\b""")
                    .replace(out, REDACTED)
    out =
            Regex(
                            """\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b"""
                    )
                    .replace(out, REDACTED)
    // Email addresses.
    out =
            Regex("""\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b""")
                    .replace(out, REDACTED)
    // MAC addresses: colon, hyphen, Cisco dot, and bare 12-hex with
    // at least one digit and one a-f letter.
    out =
            Regex("""\b(?:[0-9a-fA-F]{2}[:-]){5}[0-9a-fA-F]{2}\b""").replace(out, REDACTED)
    out =
            Regex("""\b(?:[0-9a-fA-F]{4}\.){2}[0-9a-fA-F]{4}\b""").replace(out, REDACTED)
    out =
            Regex("""\b(?=[0-9a-fA-F]*\d)(?=[0-9a-fA-F]*[a-fA-F])[0-9a-fA-F]{12}\b""")
                    .replace(out, REDACTED)
    // IPv6: full form, and any form containing "::" (a bare
    // colon-group run without "::" and fewer than 8 groups is a
    // time or a MAC, handled above / left alone).
    out =
            Regex("""\b(?:[0-9a-fA-F]{1,4}:){7}[0-9a-fA-F]{1,4}\b""")
                    .replace(out, REDACTED)
    out =
            Regex(
                            """\b(?:[0-9a-fA-F]{1,4}:){1,7}:(?:[0-9a-fA-F]{1,4}(?::[0-9a-fA-F]{1,4})*)?(?:%[A-Za-z0-9]+)?\b"""
                    )
                    .replace(out, REDACTED)
    out =
            Regex("""::(?:[0-9a-fA-F]{1,4}(?::[0-9a-fA-F]{1,4})*)?(?:%[A-Za-z0-9]+)?\b""")
                    .replace(out, REDACTED)
    // IPv4 (with optional CIDR suffix). Version strings like
    // 1.2.3.4 are redacted too — over-redaction is the safe side.
    out = Regex("""\b\d{1,3}(?:\.\d{1,3}){3}(?:/\d{1,2})?\b""").replace(out, REDACTED)
    // URLs in text: query/fragment/userinfo stripped. (Skipped
    // when called from stripUrlQueryAndFragment itself.)
    if (stripUrls) {
        out =
                Regex("""(?i)\bhttps?://[^\s"'<>]+""").replace(out) { match ->
                    stripUrlQueryAndFragment(match.value)
                }
    }
    // Relative URLs in text/attribute values: query stripped.
    out = Regex("""(/[A-Za-z0-9._~/-]*)\?[^\s"'<>]*""").replace(out, "$1")
    // Percent-encoded runs.
    out = Regex("""(?:%[0-9a-fA-F]{2}){6,}""").replace(out, REDACTED)
    // Hyphen/underscore-joined token runs (base64url, snake-case
    // tokens): 16+ chars carrying a digit or mixed case. Plain
    // lowercase kebab-case class names survive.
    out =
            Regex("""[A-Za-z0-9]+(?:[-_]+[A-Za-z0-9]+)+""").replace(out) { match ->
                val value = match.value
                val tokenLike =
                        value.length >= 16 &&
                                (value.any { it.isDigit() } ||
                                        (value.any { it.isUpperCase() } &&
                                                value.any { it.isLowerCase() }))
                if (tokenLike) REDACTED else value
            }
    // Alphanumeric / standard-base64 runs of 16+ chars (hex tokens,
    // session ids, long digit runs). Long plain words are redacted
    // too — the spec's bias is to over-redact.
    out = Regex("""[A-Za-z0-9+/]{16,}={0,2}""").replace(out, REDACTED)
    return out
}

private val TAG_PARSE_REGEX =
        Regex("""<(/?)([a-zA-Z][a-zA-Z0-9:-]*)((?:\s+(?:[^<>"']|"[^"]*"|'[^']*')*?)?)(/?)>""")
private val ATTR_PARSE_REGEX =
        Regex("""([a-zA-Z_:][a-zA-Z0-9_:.-]*)(\s*=\s*("[^"]*"|'[^']*'|[^\s"'`=<>]+))?""")

private fun escapeAttrValue(value: String): String =
        value.replace("&", "&amp;")
                .replace("<", "&lt;")
                .replace(">", "&gt;")
                .replace("\"", "&quot;")

private fun redactAttrValue(
        tag: String,
        attr: String,
        rawValue: String,
        siblingAttrs: Map<String, String>,
): String {
    val value = decodeEntities(rawValue)
    return when {
        // Event handlers are JS: can embed anything. Exception
        // (plan 4.141): form onsubmit and submit onclick are
        // portal logic on the same consent surface as captured
        // scripts — keep them, redacted like a script body and
        // capped. Every other handler stays stripped.
        attr.length > 2 && attr.startsWith("on") ->
                if ((tag == "form" && attr == "onsubmit") ||
                                (attr == "onclick" &&
                                        ((tag == "input" &&
                                                siblingAttrs["type"]?.lowercase() ==
                                                        "submit") ||
                                                (tag == "button" &&
                                                        (siblingAttrs["type"]?.lowercase()
                                                                .let {
                                                                    it.isNullOrEmpty() ||
                                                                            it == "submit"
                                                                }))))
                ) {
                    redactCaptiveScript(value)
                            .take(CAPTIVE_CAPTURE_HANDLER_MAX_CHARS)
                } else {
                    REDACTED
                }
        attr == "style" || attr == "srcdoc" || attr == "srcset" ||
                attr == "imagesrcset" -> REDACTED
        attr.startsWith("data-") -> REDACTED
        // ALL form values stripped, hidden and pre-filled alike.
        attr == "value" && (tag == "input" || tag == "button" || tag == "option") -> ""
        tag == "meta" && attr == "content" -> {
            val metaName =
                    (siblingAttrs["name"] ?: siblingAttrs["http-equiv"] ?: "")
                            .lowercase()
            if (Regex("token|csrf|xsrf|session|auth|secret|key").containsMatchIn(metaName)) {
                REDACTED
            } else {
                redactSecrets(value)
            }
        }
        attr == "ping" ->
                value.split(Regex("\\s+"))
                        .filter { it.isNotEmpty() }
                        .joinToString(" ") { stripUrlQueryAndFragment(it) }
        attr in URL_ATTRS ||
                attr.endsWith(":href") || attr.endsWith(":action") ||
                attr.endsWith(":src") -> stripUrlQueryAndFragment(value)
        else -> redactSecrets(value)
    }
}

private fun redactTags(html: String): String =
        TAG_PARSE_REGEX.replace(html) { match ->
            val closing = match.groupValues[1]
            val tag = match.groupValues[2].lowercase()
            val rawAttrs = match.groupValues[3]
            val selfClosing = match.groupValues[4]
            if (closing == "/") {
                return@replace "</$tag>"
            }
            val parsed =
                    ATTR_PARSE_REGEX.findAll(rawAttrs).map { attrMatch ->
                        val name = attrMatch.groupValues[1].lowercase()
                        val rawValue =
                                attrMatch.groupValues[3].let { quoted ->
                                    when {
                                        quoted.length >= 2 &&
                                                (quoted.first() == '"' ||
                                                        quoted.first() == '\'') ->
                                                quoted.substring(1, quoted.length - 1)
                                        else -> quoted
                                    }
                                }
                        val hasValue = attrMatch.groupValues[2].isNotEmpty()
                        Triple(name, rawValue, hasValue)
                    }.toList()
            val siblingAttrs = parsed.associate { it.first to decodeEntities(it.second) }
            val renderedAttrs =
                    parsed.joinToString("") { (name, rawValue, hasValue) ->
                        if (!hasValue) {
                            " $name"
                        } else {
                            val redacted = redactAttrValue(tag, name, rawValue, siblingAttrs)
                            " $name=\"${escapeAttrValue(redacted)}\""
                        }
                    }
            "<$tag$renderedAttrs$selfClosing>"
        }

/** Cap [text] at [maxBytes] UTF-8 bytes, ending with the
 * truncation marker when anything was cut. Cuts on a char
 * boundary; the marker counts against the cap. */
internal fun capCaptureBytes(text: String, maxBytes: Int): String {
    val bytes = text.toByteArray(Charsets.UTF_8)
    if (bytes.size <= maxBytes) return text
    val markerBytes = CAPTIVE_CAPTURE_TRUNCATION_MARKER.toByteArray(Charsets.UTF_8).size
    val budget = (maxBytes - markerBytes).coerceAtLeast(0)
    var end = budget
    // Back off to a UTF-8 char boundary.
    while (end > 0 && (bytes[end].toInt() and 0xC0) == 0x80) {
        end -= 1
    }
    return String(bytes, 0, end, Charsets.UTF_8) + CAPTIVE_CAPTURE_TRUNCATION_MARKER
}

/**
 * Redact a captured portal page. Pure. Script/style bodies are
 * stripped (tags kept, attributes redacted) — they can embed
 * tokens and identifiers and are not needed to improve form/link
 * detection. Comments, textarea/option bodies likewise. The result
 * is capped at [maxBytes] with a truncation marker.
 */
internal fun redactCaptivePage(
        html: String,
        maxBytes: Int = CAPTIVE_CAPTURE_MAX_BYTES,
): String {
    var out = html
    out = out.replace(Regex("""(?s)<!--.*?-->"""), "")
    out = out.replace(Regex("""(?s)<!\[CDATA\[.*?\]\]>"""), "")
    // Script/style/textarea/option bodies: keep the tags (structure
    // for detection), drop the bodies (secrets / pre-filled values).
    for (tag in listOf("script", "style", "textarea", "option")) {
        out =
                out.replace(
                        Regex("""(?is)(<$tag\b[^>]*>).*?(</$tag\s*>)"""),
                        "$1$2",
                )
        // Unclosed element running to end of page: truncate from
        // the first opening tag with no closing tag after it.
        // (A plain regex would match the first, already-closed
        // element and eat the rest of the page.)
        val opening = Regex("""(?is)<$tag\b[^>]*>""")
        for (match in opening.findAll(out)) {
            if (!out.substring(match.range.last + 1)
                            .contains("</$tag", ignoreCase = true)
            ) {
                out = out.substring(0, match.range.last + 1) + "</$tag>"
                break
            }
        }
    }
    out = redactTags(out)
    out = redactSecrets(out)
    // A page must not be able to forge the capture delimiters.
    out =
            out.replace(
                    Regex("""(?i)captive-portal capture (begin|end)"""),
                    "captive-portal capture [marker removed]",
            )
    return capCaptureBytes(out, maxBytes)
}


/** One script element on the final page: inline body, or an
 * external [sourceUrl] resolved against the page URL. */
internal data class CaptiveScriptRef(
        val sourceUrl: String?,
        val inlineBody: String?,
)

private val JS_SCRIPT_TYPES =
        setOf(
                "", "text/javascript", "application/javascript",
                "text/ecmascript", "application/ecmascript", "module",
        )

/**
 * Script elements of [html] in document order. Only JavaScript
 * types (absent type, text/application javascript/ecmascript,
 * module); JSON-LD, import maps, and templates are skipped —
 * they are data, not logic, and can carry identifiers. External
 * srcs resolve against [pageUrl]; javascript:/data: srcs drop.
 * An unclosed final script yields its body to end of page.
 */
internal fun extractCaptiveScripts(html: String, pageUrl: String): List<CaptiveScriptRef> {
    val refs = mutableListOf<CaptiveScriptRef>()
    val tagRegex = Regex("""(?is)<script\b([^>]*)>(.*?)(?:</script\s*>|$)""")
    for (match in tagRegex.findAll(html)) {
        val attrs = parseAttrs(match.groupValues[1])
        val type = attrs["type"]?.trim()?.lowercase().orEmpty()
                .substringBefore(';').trim()
        if (type !in JS_SCRIPT_TYPES) continue
        val src = attrs["src"]?.trim().orEmpty()
        if (src.isNotEmpty()) {
            val resolved = resolveHttpUrl(pageUrl, src) ?: continue
            refs.add(CaptiveScriptRef(sourceUrl = resolved, inlineBody = null))
        } else {
            refs.add(CaptiveScriptRef(sourceUrl = null, inlineBody = match.groupValues[2]))
        }
    }
    return refs
}

/**
 * Redact one script body for capture. [redactSecrets] plus the
 * JS-shaped holes it misses: assignments to identifiers merely
 * containing a sensitive word (`csrfToken = "..."`,
 * `sessionId: '...'` — the generic assignment rule needs a word
 * boundary the camelCase name doesn't have), and
 * protocol-relative URLs carrying query tokens. Capture
 * delimiters and script-section markers are neutralized so a
 * page cannot forge framing. Over-redaction is the safe side:
 * long string literals and identifiers die to the token-run
 * rules, the logic shape survives.
 */
internal fun redactCaptiveScript(js: String): String {
    var out = js
    out =
            Regex(
                            """(?i)\b([A-Za-z_$][\w$]*(?:token|secret|password|passwd|csrf|xsrf|session|auth|credential|api[_-]?key|private[_-]?key)[\w$]*)(\s*[:=]\s*)("[^"]*"|'[^']*'|`[^`]*`|[^\s,;}\]]+)"""
                    )
                    .replace(out, "$1$2$REDACTED")
    // Protocol-relative URLs in strings: strip query/fragment.
    out =
            Regex("""//[A-Za-z0-9.-]+(?::\d+)?/[^\s"'<>`]*""").replace(out) { match ->
                stripUrlQueryAndFragment(match.value)
            }
    out = redactSecrets(out)
    out =
            out.replace(
                    Regex("""(?i)captive-portal capture (begin|end)"""),
                    "captive-portal capture [marker removed]",
            )
    out =
            out.replace(
                    Regex("""(?im)^--- script \d+.*$"""),
                    "--- script [marker removed]",
            )
    return out
}

private fun sanitizeFingerprintText(raw: String, maxChars: Int = 32): String =
        redactSecrets(decodeEntities(raw))
                .replace(Regex("""[\[\],|\r\n]+"""), " ")
                .replace(Regex("\\s+"), " ")
                .trim()
                .take(maxChars)

private fun fingerprintList(items: List<String>, cap: Int): String {
    if (items.isEmpty()) return "[]"
    val shown = items.take(cap).joinToString(",")
    val extra = items.size - cap
    return if (extra > 0) "[$shown,+$extra]" else "[$shown]"
}

/**
 * One-line structural fingerprint for the bail log, logged
 * regardless of the capture toggle (it rides the existing
 * diagnostics INFO line, which the native side caps at 512 chars —
 * this stays under that). Bail reason, portal host, form count,
 * input types/names (never values), button/link texts, JS-shell
 * flag, page size. All free text passes secret redaction.
 */
internal fun captiveStructuralFingerprint(
        reason: String,
        page: CaptivePageSnapshot?,
        host: String?,
): String {
    val html = page?.html ?: ""
    val rawHost =
            host
                    ?: page?.let {
                        try {
                            URL(it.pageUrl).host
                        } catch (_: Exception) {
                            null
                        }
                    }
                    ?: "?"
    val safeHost = redactSecrets(rawHost).ifEmpty { "?" }
    val formCount = Regex("""(?i)<form\b""").findAll(html).count()
    val inputs =
            TAG_REGEX.findAll(html)
                    .filter { it.groupValues[1].equals("input", ignoreCase = true) }
                    .map { tag ->
                        val attrs = parseAttrs(tag.groupValues[2])
                        val type =
                                (attrs["type"]?.lowercase()?.ifEmpty { "text" } ?: "text")
                                        .take(16)
                        val name = sanitizeFingerprintText(attrs["name"] ?: "")
                        // Plan 4.141: hidden value LENGTH bucket,
                        // never the value — empty-vs-token was
                        // undiagnosable in the LA Fitness capture.
                        val bucket =
                                if (type == "hidden") {
                                    val length = (attrs["value"] ?: "").length
                                    ":len=" +
                                            when {
                                                length == 0 -> "empty"
                                                length < 16 -> "short"
                                                else -> "long"
                                            }
                                } else {
                                    ""
                                }
                        "$type:${name.ifEmpty { "-" }}$bucket"
                    }
                    .toList()
    val buttons = mutableListOf<String>()
    for (tag in TAG_REGEX.findAll(html)) {
        val attrs = parseAttrs(tag.groupValues[2])
        when (tag.groupValues[1].lowercase()) {
            "input" -> {
                val type = attrs["type"]?.lowercase().orEmpty()
                if (type == "submit" || type == "button") {
                    sanitizeFingerprintText(attrs["value"] ?: "")
                            .takeIf { it.isNotEmpty() }
                            ?.let { buttons.add(it) }
                }
            }
            "button" -> {
                val close = html.indexOf("</button>", tag.range.last, ignoreCase = true)
                val inner =
                        if (close >= 0) {
                            visibleText(html.substring(tag.range.last + 1, close))
                        } else {
                            ""
                        }
                sanitizeFingerprintText(inner.ifBlank { attrs["value"] ?: "" })
                        .takeIf { it.isNotEmpty() }
                        ?.let { buttons.add(it) }
            }
        }
    }
    val links =
            Regex("""(?is)<a\b[^>]*>(.*?)</a>""").findAll(html)
                    .map { sanitizeFingerprintText(visibleText(it.groupValues[1])) }
                    .filter { it.isNotEmpty() }
                    .toList()
    // Plan 4.141: form/submit handler presence + page title —
    // both cheap, both were missing when diagnosing LA Fitness.
    val handlers =
            TAG_REGEX.findAll(html)
                    .flatMap { tag ->
                        val tagName = tag.groupValues[1].lowercase()
                        parseAttrs(tag.groupValues[2]).keys
                                .filter { it.length > 2 && it.startsWith("on") }
                                .filter {
                                    tagName == "form" || tagName == "input" ||
                                            tagName == "button"
                                }
                                .map { "$tagName:$it" }
                    }
                    .toList()
    val title =
            Regex("(?is)<title[^>]*>(.*?)</title>").find(html)?.let {
                sanitizeFingerprintText(visibleText(it.groupValues[1]), 48)
            } ?: ""
    val scriptRefs = extractCaptiveScripts(html, page?.pageUrl ?: "")
    val scriptCount = scriptRefs.size
    val extHosts =
            scriptRefs.mapNotNull { it.sourceUrl?.let(::hostOf) }
                    .map { redactSecrets(it) }
                    .distinct()
    val scriptBytes =
            scriptRefs.sumOf { it.inlineBody?.toByteArray(Charsets.UTF_8)?.size ?: 0 }
    val jsShell = reason == "js-shell" || (scriptCount > 0 && visibleText(html).length < 200)
    val pageBytes = html.toByteArray(Charsets.UTF_8).size
    val line =
            "captive-portal fingerprint reason=$reason host=$safeHost forms=$formCount " +
                    "inputs=${fingerprintList(inputs, 12)} " +
                    "buttons=${fingerprintList(buttons, 6)} " +
                    "links=${fingerprintList(links, 6)} " +
                    "handlers=${fingerprintList(handlers, 6)} " +
                    "title=[$title] " +
                    "scripts=$scriptCount extHosts=${fingerprintList(extHosts, 4)} " +
                    "inlineScriptBytes=$scriptBytes " +
                    "jsShell=$jsShell pageBytes=$pageBytes"
    return if (line.length <= 500) line else line.take(497) + "..."
}

/**
 * The delimited capture block for the diagnostics ring: bail
 * reason + timestamp header, redacted page URL / redirect chain /
 * cookie names (never values), then the redacted page. The whole
 * block stays within [maxBytes] plus the fixed header/footer
 * lines. One block per attempt — the handler owns that.
 */
internal fun buildCaptiveCaptureBlock(
        reason: String,
        timestampMs: Long,
        page: CaptivePageSnapshot,
        maxBytes: Int = CAPTIVE_CAPTURE_MAX_BYTES,
): String {
    val host =
            try {
                URL(page.pageUrl).host
            } catch (_: Exception) {
                "?"
            }
    val safeReason = reason.replace(Regex("""[^A-Za-z0-9:._-]"""), "-")
    val header = StringBuilder()
    header.append(
            "=== captive-portal capture begin reason=$safeReason ts=$timestampMs " +
                    "host=${redactSecrets(host)} ===\n"
    )
    header.append("page: ${stripUrlQueryAndFragment(page.pageUrl)}\n")
    if (page.redirectChain.isNotEmpty()) {
        val chain =
                page.redirectChain.take(6)
                        .joinToString(" -> ") { stripUrlQueryAndFragment(it) }
        header.append("redirects: $chain\n")
    }
    if (page.cookieNames.isNotEmpty()) {
        val names =
                page.cookieNames.distinct().take(12)
                        .joinToString(",") { sanitizeFingerprintText(it, 64) }
        header.append("cookies: $names\n")
    }
    header.append("--- redacted page (script/style bodies and form values stripped) ---\n")
    val footer = "\n=== captive-portal capture end ===\n"
    val overhead =
            header.toString().toByteArray(Charsets.UTF_8).size +
                    footer.toByteArray(Charsets.UTF_8).size
    val redacted = redactCaptivePage(page.html, (maxBytes - overhead).coerceAtLeast(0))
    return header.toString() + redacted + buildCaptiveScriptsSection(page) + footer
}

/**
 * The scripts section of a capture block (plan 4.136): inline
 * bodies extracted from the final page and external bodies
 * fetched after the gates passed ([CaptivePageSnapshot.scripts]),
 * each redacted and per-script capped, the section total capped
 * at [CAPTIVE_CAPTURE_JS_MAX_BYTES] with explicit
 * truncation/skipped markers. Empty when the page has no
 * scripts. Cross-host and fetch-failed externals render as
 * one-line notes (source URL query-stripped), never bodies.
 *
 * Render order is smallest body first (plan 4.141), labels keep
 * the document-order script number: portal logic is small,
 * packed libraries are huge, and document order let a 28 KB
 * library consume the budget before the logic scripts behind
 * it. Unknown-size externals (not fetched) render last.
 */
internal fun buildCaptiveScriptsSection(page: CaptivePageSnapshot): String {
    val refs = extractCaptiveScripts(page.html, page.pageUrl)
    if (refs.isEmpty()) return ""
    val fetchedByUrl = page.scripts.associateBy { it.sourceUrl }
    fun bodyOf(ref: CaptiveScriptRef): String? =
            ref.inlineBody ?: ref.sourceUrl?.let { fetchedByUrl[it]?.body }
    val ordered =
            refs.withIndex()
                    .sortedBy { (_, ref) ->
                        bodyOf(ref)?.toByteArray(Charsets.UTF_8)?.size ?: Int.MAX_VALUE
                    }
    val out = StringBuilder()
    out.append(
            "\n--- redacted scripts (inline + same-host external; " +
                    "cross-host not fetched; smallest first) ---\n"
    )
    var budget = CAPTIVE_CAPTURE_JS_MAX_BYTES
    var rendered = 0
    for ((position, indexed) in ordered.withIndex()) {
        val (index, ref) = indexed
        if (rendered >= CAPTIVE_CAPTURE_JS_MAX_SCRIPTS || budget <= 0) {
            val skipped =
                    ordered.drop(position).map { it.index + 1 }.joinToString(",")
            out.append(
                    "--- scripts [$skipped] skipped: capture script cap ---\n"
            )
            break
        }
        rendered += 1
        val external = ref.sourceUrl?.let { fetchedByUrl[it] }
        val body = bodyOf(ref)
        val label =
                if (ref.sourceUrl == null) {
                    "inline"
                } else {
                    "src=${stripUrlQueryAndFragment(ref.sourceUrl)}"
                }
        if (body == null) {
            val note = external?.note ?: "not fetched"
            out.append("--- script ${index + 1} $label skipped: $note ---\n")
            continue
        }
        val rawBytes = body.toByteArray(Charsets.UTF_8).size
        val fetchNote = if (external?.truncatedAtFetch == true) " fetchTruncated=true" else ""
        out.append("--- script ${index + 1} $label bytes=$rawBytes$fetchNote ---\n")
        val capped =
                capCaptureBytes(
                        redactCaptiveScript(body),
                        minOf(CAPTIVE_CAPTURE_JS_PER_SCRIPT_MAX_BYTES, budget),
                )
        out.append(capped)
        if (!capped.endsWith("\n")) out.append("\n")
        budget -= capped.toByteArray(Charsets.UTF_8).size
    }
    return out.toString()
}
