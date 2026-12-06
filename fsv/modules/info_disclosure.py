"""
FSV Module — Information Disclosure

What a response gives away that it should not:
  • credentials and keys in an HTML/JSON/text response (provider formats + entropy-gated generic rule — the shared
    detector `fsv.core.secrets`, never the crude `password = "…"` regex that matched i18n strings like
    `password:"Password"`); inline <script> and comments are left to js_analysis / html_leaks so nothing is reported twice
  • stack traces and framework error output — matched by their *structure* (`Traceback (most recent call last):`
    followed by a `File "…", line N` frame, `at com.x.Y(Y.java:42)`, PHP's `in /path on line N`), and only outside
    <pre>/<code> blocks, so a blog post that *shows* a traceback, or a page that mentions "Ruby on Rails", is not an error page
  • private IP addresses in response headers, or in JSON/plain-text bodies — not CIDR notation (10.0.0.0/8) and not
    four-part version numbers (release 10.12.3.4)
"""

from __future__ import annotations
import ipaddress
import re

from fsv.core.models import Confidence, Finding, Severity
from fsv.core.scanner import BaseScanner
from fsv.core.secrets import find_secrets

MAX_SCAN = 600_000

# Blocks whose text is content, not output: code samples, scripts and styles (other modules read those), comments.
_OPEN = re.compile(r"(?i)<(pre|code|script|style|textarea|template|noscript)\b|<!--")


def strip_blocks(html: str) -> str:
    """
    `html` without <pre>/<code>/<script>/<style>/<textarea>/<template>/<noscript> blocks and comments — in one linear
    pass. (A lazy `<pre>.*?</pre>` regex is quadratic on a body full of unclosed tags: each one rescans to the end.)
    An unclosed block swallows the rest of the document, which is what a browser does too.
    """
    low = html.lower()
    out, i = [], 0
    while True:
        m = _OPEN.search(html, i)
        if not m:
            out.append(html[i:])
            break
        out.append(html[i:m.start()])
        close = "-->" if m.group(0) == "<!--" else "</" + m.group(1).lower()
        j = low.find(close, m.end())
        if j == -1:
            break
        k = j + 2 if close == "-->" else html.find(">", j)
        i = len(html) if k == -1 else k + 1
        out.append(" ")
    return "".join(out)

# Stack traces / framework errors by structure. Each is specific enough not to match prose about errors.
_TRACES: list[tuple[str, re.Pattern]] = [
    ("Python traceback", re.compile(r"Traceback \(most recent call last\):\s*(?:<[^>]+>\s*)*File \"[^\"]+\", line \d+")),
    ("Java stack trace", re.compile(r"\bat (?:[a-zA-Z_$][\w$]*\.){2,}[\w$<>]+\([\w$]+\.java:\d+\)")),
    (".NET stack trace", re.compile(r"\bat [\w.`<>]+\(.*?\) in [A-Za-z]:\\[^\n<]+:line \d+")),
    ("PHP error", re.compile(r"<b>(?:Fatal error|Parse error|Warning|Notice|Deprecated)</b>:\s.{0,300}? in <b>[^<]+</b> on line <b>\d+</b>", re.S)),
    ("PHP error", re.compile(r"\b(?:Fatal error|Parse error|Warning): .{0,300}? in /[\w./-]+\.php on line \d+")),
    ("Node.js stack trace", re.compile(r"\n\s+at [\w.<>$ ]+ \((?:/|[A-Za-z]:\\)[^)\n]+\.(?:js|ts|mjs|cjs):\d+:\d+\)")),
    # starts at the literal ".rb:" — a leading `[\w/.-]+` backtracked quadratically on a long run of letters
    ("Ruby stack trace", re.compile(r"\.rb:\d+:in `[^'\n]{1,120}'")),
    ("SQL error text", re.compile(r"(?i)(?:you have an error in your sql syntax|unclosed quotation mark after the character string|"
                                  r"pg::syntaxerror|sqlite3?::(?:sql)?exception|ORA-\d{5}:)")),
]

_IP = re.compile(r"(?<![\d.])(10\.\d{1,3}\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3}|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3})(?![\d.]|/\d)")
_VERSION_BEFORE = re.compile(r"(?i)(?:v|version|release|build|rev|ver\.?)\s*$")
# headers whose job is to carry an internal address are still worth reporting; standard ones that never do are skipped
_SKIP_HEADERS = {"date", "content-length", "etag", "last-modified", "expires", "content-security-policy", "set-cookie"}


def _private_ips(text: str) -> list[str]:
    out = []
    for m in _IP.finditer(text):
        if _VERSION_BEFORE.search(text[max(0, m.start() - 12): m.start()]):
            continue
        try:
            if ipaddress.ip_address(m.group(1)).is_private:
                out.append(m.group(1))
        except ValueError:
            continue
    return list(dict.fromkeys(out))


class InfoDisclosureScanner(BaseScanner):
    name = "info_disclosure"
    category    = "passive"
    scope       = "url"
    description = "Leaked credentials in responses, real stack traces / framework errors, private IPs in headers and API bodies"

    async def scan(self, url: str) -> list[Finding]:
        resp = await self.fetch_response(url)
        if not resp.ok or resp.status == -1:
            return []
        headers, body = resp.headers, (resp.body or "")[:MAX_SCAN]
        ctype = (self._header(headers, "Content-Type") or "").lower()
        if "javascript" in ctype or "css" in ctype:
            return []                                           # first-party JS is js_analysis's job
        is_html = "html" in ctype or body.lstrip()[:15].lower().startswith(("<!doctype", "<html"))
        visible = strip_blocks(body) if is_html else body
        findings: list[Finding] = []

        # ── credentials ──
        hits = find_secrets(visible, max_hits=5)
        if hits:
            worst = max(hits, key=lambda h: ["info", "low", "medium", "high", "critical"].index(h.rule.severity.value))
            findings.append(Finding(
                title=f"Possible Information Disclosure: {worst.rule.label[0].upper()}{worst.rule.label[1:]}",
                severity=worst.rule.severity, confidence=worst.rule.confidence, url=url, module=self.name,
                description=("The response contains what looks like a credential. Anything in a response is readable by whoever can request it, "
                             "and is kept by caches, proxies and archives." + (f" {worst.rule.note}" if worst.rule.note else "")),
                evidence="\n".join(f"{h.rule.label}: {h.masked}" for h in hits),
                recommendation=("Remove it from the response and rotate it. Keep secrets server-side (environment / secrets manager); "
                                "send the browser only short-lived, scoped tokens."),
                references=["https://cwe.mitre.org/data/definitions/200.html"], cwe="CWE-200"))

        # ── stack traces / framework errors ──
        for label, rx in _TRACES:
            m = rx.search(visible)
            if not m:
                continue
            snippet = re.sub(r"<[^>]+>", "", m.group(0))[:240]
            findings.append(Finding(
                title="Verbose Error Message / Stack Trace Disclosure", severity=Severity.MEDIUM,
                confidence=Confidence.CERTAIN if resp.status >= 500 else Confidence.FIRM, url=url, module=self.name,
                description=(f"The response contains a {label} (HTTP {resp.status}). Error output reveals file paths, framework and library "
                             "versions and code structure — a map for the next attack — and often fragments of data or queries."),
                evidence=f"HTTP {resp.status} — {label}:\n{snippet}",
                recommendation="Turn off debug/verbose errors in production; show a generic error page and log details server-side only.",
                references=["https://cwe.mitre.org/data/definitions/209.html"], cwe="CWE-209", extra={"kind": label}))
            break

        # ── private addresses ──
        header_ips = []
        for k, v in headers.items():
            if k.lower() not in _SKIP_HEADERS:
                header_ips += [f"{k}: {ip}" for ip in _private_ips(str(v))]
        body_ips = [] if is_html else _private_ips(body)        # HTML prose and comments: html_leaks reads comments
        if header_ips or body_ips:
            where = "response headers" if header_ips else "the response body"
            findings.append(Finding(
                title="Internal IP Address Disclosure", severity=Severity.LOW, confidence=Confidence.FIRM, url=url, module=self.name,
                description=(f"A private (RFC 1918) address appears in {where}, revealing internal network layout — typically a proxy, load "
                             "balancer or backend that adds its own address."),
                evidence="\n".join((header_ips + [f"body: {ip}" for ip in body_ips])[:6]),
                recommendation="Strip internal addresses from headers at the edge (Via, X-Backend-Server, X-Forwarded-*) and from API responses.",
                references=["https://cwe.mitre.org/data/definitions/200.html"], cwe="CWE-200"))
        return findings
