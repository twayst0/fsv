"""
FSV — one way to open a scan's HTTP client.

The engine, the dashboard's "verify" button and the MCP tools that let an AI look closer (fetch a page, probe one
parameter, re-test a finding) all need the same thing: an aiohttp session behind the guarded connector (address
policy on every lookup and redirect hop), the scan's headers/cookies/proxy, and FSV's rate-limited, cached
HTTPClient. Before, only the engine could build one, so anything outside a full scan had to re-implement it or go
without the safety rules. Now there is exactly one place.
"""

from __future__ import annotations
from contextlib import asynccontextmanager
from typing import AsyncIterator
from urllib.parse import urlparse

import aiohttp

from fsv.config import BLOCK_PRIVATE, USER_AGENT
from fsv.core.http_client import HTTPClient
from fsv.core.models import ScanConfig
from fsv.core.netsafety import check_target, make_connector, make_trace_config


def resolve_proxy(cfg: ScanConfig) -> str | None:
    """
    The proxy for this scan, or None. "env" reads HTTPS_PROXY / HTTP_PROXY (by the target's scheme)
    and honours NO_PROXY. Refused on shared deployments: the proxy resolves the target itself, so
    FSV's private-address guard could no longer see where requests really go.
    """
    raw = (cfg.proxy or "").strip()
    if not raw:
        return None
    if raw.lower() == "env":
        import os
        from urllib.request import proxy_bypass_environment
        scheme = urlparse(cfg.target).scheme
        raw = (os.environ.get(f"{scheme}_proxy") or os.environ.get(f"{scheme.upper()}_PROXY")
               or os.environ.get("https_proxy") or os.environ.get("HTTPS_PROXY")
               or os.environ.get("http_proxy") or os.environ.get("HTTP_PROXY") or "")
        if not raw or proxy_bypass_environment(urlparse(cfg.target).hostname or ""):
            return None
    if urlparse(raw).scheme not in ("http", "https") or not urlparse(raw).hostname:
        raise ValueError(f"proxy must be an http(s)://host:port URL, got {raw!r}")
    if BLOCK_PRIVATE:
        raise ValueError("a proxy cannot be used while FSV_BLOCK_PRIVATE is set (shared deployment): "
                         "the address guard could not see where requests go")
    return raw


@asynccontextmanager
async def open_http(cfg: ScanConfig, *, rate: float | None = None, threads: int | None = None,
                    check: bool = True) -> AsyncIterator[HTTPClient]:
    """
    An HTTPClient for `cfg.target` with every safety rule a scan has. `check=False` only when the caller has already
    run `check_target` for this target (the engine does it before its own time limit starts).
    """
    threads = threads or cfg.threads
    if check:
        await check_target(cfg.target, allow_private=not BLOCK_PRIVATE)
    proxy = resolve_proxy(cfg)
    connector = make_connector(max(20, threads * 2), allow_private=not BLOCK_PRIVATE)
    hdrs = {"User-Agent": cfg.user_agent or USER_AGENT, **cfg.headers}
    async with aiohttp.ClientSession(
        connector=connector, cookie_jar=aiohttp.CookieJar(unsafe=True),
        headers=hdrs, cookies=cfg.cookies, trace_configs=[make_trace_config(not BLOCK_PRIVATE)],
    ) as session:
        yield HTTPClient(
            session,
            rate_per_sec=rate or cfg.rate_per_sec,
            max_retries=cfg.max_retries,
            timeout=cfg.timeout,
            rotate_ua=cfg.rotate_ua,
            default_ua=cfg.user_agent or USER_AGENT,
            proxy=proxy,
        )
