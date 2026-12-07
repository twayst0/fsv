"""FSV — Base scanner class every module extends."""

from __future__ import annotations
import re
from abc import ABC, abstractmethod
from dataclasses import dataclass, field, replace
from urllib.parse import urlparse

from fsv.core.models import Finding, ScanConfig
from fsv.core.http_client import HTTPClient, Response
from fsv.core.netsafety import registrable_domain


# Bumped only when the module contract changes incompatibly (name/category/scope/description/scan()).
# A plugin may pin the version it was written for with a class attribute `fsv_api = 1`; FSV then refuses it
# with a clear message instead of letting it fail in odd ways after an upgrade. No attribute = no promise.
PLUGIN_API_VERSION = 1


@dataclass
class ScanContext:
    """
    What the engine knows when modules run, shared by all of them. Before this existed every module worked blind —
    content discovery reported pages "nothing links to" that the crawler had just fetched from the menu.
    """
    urls: list[str] = field(default_factory=list)          # every URL the crawl reached (same origin)

    def crawled_paths(self) -> set[str]:
        out = set()
        for u in self.urls:
            p = (urlparse(u).path or "/").rstrip("/") or "/"
            out.add(p)
        return out


class BaseScanner(ABC):
    """
    Abstract base for all FSV scan modules.

    Subclasses set these class attributes — they are the single source of truth
    (the registry derives its catalogue from them):
        name        — unique module id (str)
        category    — "passive" (no payloads) or "active" (sends test payloads)
        scope       — "site" (run once on base target) or "url" (run per crawled URL)
        description — one-line summary of what the module checks
        external    — True if it sends requests to hosts other than the target

    and implement async scan(url) -> list[Finding].
    """

    name:        str  = "base"
    category:    str  = "passive"   # "passive" (no crafted payloads) | "active"
    scope:       str  = "url"       # "site" (once per scan) | "url" (per crawled URL)
    description: str  = ""          # one line, shown in CLI / dashboard / MCP
    external:    bool = False       # contacts hosts other than the target (e.g. cloud storage)

    def __init__(self, http: HTTPClient, scan_config: ScanConfig) -> None:
        self.http = http
        self.scan_config = scan_config
        self.context = ScanContext()            # filled in by the engine after the crawl

    @property
    def deep(self) -> bool:
        """True under the `deep` and `full` profiles: a module may then widen its own search (more paths, parameters, payload shapes)."""
        return self.scan_config.deep

    @property
    def full(self) -> bool:
        """True only under `full`: exhaustive extras (long wordlists, backup-file probing, boolean SQLi, higher limits)."""
        return self.scan_config.full

    @abstractmethod
    async def scan(self, url: str) -> list[Finding]:
        ...

    async def recheck(self, finding: Finding) -> list[Finding] | None:
        """
        Re-test just this finding, as cheaply as the module can (used by fsv.core.verify). None = "no shortcut, run
        scan() again". Site-wide modules that test many things at once (the exposed-file list) override this so
        verifying `/.env` does not re-request a hundred other paths.
        """
        return None

    # ── helpers (unchanged interface for modules) ─────────────────────────

    async def fetch(
        self,
        url: str,
        method: str = "GET",
        params: dict | None = None,
        data: dict | None = None,
        headers: dict | None = None,
        allow_redirects: bool = True,
    ) -> tuple[int, dict, str]:
        """Fetch a URL. Returns (status_code, headers_dict, body_text)."""
        r = await self.fetch_response(url, method, params, data, headers, allow_redirects)
        return r.status, r.headers, r.body

    async def fetch_response(
        self,
        url: str,
        method: str = "GET",
        params: dict | None = None,
        data: dict | None = None,
        headers: dict | None = None,
        allow_redirects: bool = True,
    ) -> Response:
        """
        Like fetch() but returns the full Response (all Set-Cookie headers, timing…).

        A followed redirect that leaves the site (an in-scope `/auth/googleLogin` that lands on accounts.google.com)
        comes back as an error response: the page at the end belongs to someone else, and judging its headers, forms
        and CSP as the target's was a false positive. Modules that study redirects ask with allow_redirects=False.
        """
        # The session already carries scan_config.headers; only per-call
        # overrides are passed so plain GETs stay cacheable.
        resp = await self.http.request(
            url, method=method, params=params, data=data,
            headers=headers or None, allow_redirects=allow_redirects,
        )
        if allow_redirects and resp.ok and resp.url and not same_site(resp.url, url):
            return replace(resp, status=-1, headers={}, body="", set_cookies=[], error=f"redirected off-site to {resp.url[:120]}")
        if resp.status == 429:
            return replace(resp, status=-1, headers={}, body="", set_cookies=[], error="rate limited (HTTP 429)")
        if resp.ok and is_bot_challenge(resp):
            # A CDN's bot check answered instead of the site: its headers, CSP and markup are the CDN's, not the
            # target's. Judging them produced findings about a page the site never served.
            return replace(resp, status=-1, headers={}, body="", set_cookies=[], error="answered by a bot challenge")
        return resp

    async def fetch_with_redirect_chain(self, url: str) -> list[tuple[int, str]]:
        return await self.http.redirect_chain(url)

    def _header(self, headers: dict, name: str) -> str | None:
        """Case-insensitive header lookup."""
        nl = name.lower()
        for k, v in headers.items():
            if k.lower() == nl:
                return v
        return None


def mask_secret(value: str, keep_start: int = 4, keep_end: int = 2) -> str:
    """
    'AKIAIOSFODNN7EXAMPLE'   → 'AKIA…************LE'
    "password = 'hunter22'"  → "password = 'hu******'"   (key kept, value masked)
    Enough to locate the leak, not to reuse it.
    """
    value = value.strip()
    kv = re.match(r"^([\w\-]+\s*[=:]\s*['\"]?)(.+?)(['\"]?)$", value)
    if kv and len(kv.group(2)) >= 4:
        return kv.group(1) + mask_secret(kv.group(2), 2, 0) + kv.group(3)
    if len(value) <= keep_start + keep_end + 2:
        return value[:2] + "*" * max(0, len(value) - 2)
    hidden = len(value) - keep_start - keep_end
    tail = value[-keep_end:] if keep_end else ""
    return f"{value[:keep_start]}…{'*' * min(hidden, 12)}{tail}"


def same_site(a: str, b: str) -> bool:
    """Same registrable domain (subdomains count), or — for IPs/localhost — the same host."""
    ha, hb = (urlparse(a).hostname or "").lower(), (urlparse(b).hostname or "").lower()
    ra, rb = registrable_domain(ha), registrable_domain(hb)
    return ra == rb if ra and rb else ha == hb


def is_bot_challenge(resp: Response) -> bool:
    """A CDN/WAF bot challenge (Cloudflare managed challenge / JS challenge, Akamai, Imperva) instead of the page."""
    h = {k.lower(): str(v).lower() for k, v in resp.headers.items()}
    if h.get("cf-mitigated") == "challenge":
        return True
    if resp.status in (403, 429, 503):
        head = (resp.body or "")[:4000].lower()
        return any(s in head for s in ("challenges.cloudflare.com", "cf-chl-", "just a moment...", "_incapsula_resource",
                                       "/_sec/cp_challenge", "ak-challenge"))
    return False
