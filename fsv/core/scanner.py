"""FSV — Base scanner class every module extends."""

from __future__ import annotations
import re
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from urllib.parse import urlparse

from fsv.core.models import Finding, ScanConfig
from fsv.core.http_client import HTTPClient, Response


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
        """Like fetch() but returns the full Response (all Set-Cookie headers, timing…)."""
        # The session already carries scan_config.headers; only per-call
        # overrides are passed so plain GETs stay cacheable.
        return await self.http.request(
            url, method=method, params=params, data=data,
            headers=headers or None, allow_redirects=allow_redirects,
        )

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
