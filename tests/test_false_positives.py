"""
The false-positive gate: scan a well-built site that has NO vulnerabilities (tests/benign_site.py) with every profile,
through the real engine, and fail on anything that is not true about it.

The corpus is served over plain HTTP, so the transport findings it produces are *correct* and are the only ones above
INFO that may appear. Everything else — DOM XSS from unrelated minified statements, a traceback inside a blog's <pre>,
"Ruby on Rails" read as an error page, SRI demanded for Google Tag Manager, analytics cookies, a CIDR or version
number read as a leaked IP, "unlinked" pages that the menu links to, a public API's `*` CORS — used to be reported
and must never come back.
"""
import pytest
from aiohttp import web

import benign_site
from fsv.core import engine
from fsv.core.models import ScanConfig, ScanProfile, Severity

# Correct on an HTTP-only site (they disappear on HTTPS): the absence of TLS and what follows from it.
EXPECTED_ON_HTTP = {
    "Site Not Using HTTPS",
    "Password Form Submitted Over HTTP",
    "Cookie Missing Secure Flag: `session`",
    "Attack Path: Session Cookie Exposed to Network Attackers",
}
# Also true of the corpus: aiohttp answers some routes with `Server: Python/3.x aiohttp/3.x`.
ALSO_TRUE = {"Server Version Disclosure"}


@pytest.fixture
async def site():
    runner = web.AppRunner(benign_site.make_app())
    await runner.setup()
    s = web.TCPSite(runner, "127.0.0.1", 0)
    await s.start()
    yield f"http://127.0.0.1:{list(runner.addresses)[0][1]}"
    await runner.cleanup()


@pytest.mark.parametrize("profile", [ScanProfile.BALANCED, ScanProfile.DEEP, ScanProfile.FULL])
async def test_a_clean_site_produces_no_false_positives(site, profile):
    r = await engine.run_scan(ScanConfig(target=site, profile=profile, max_urls=40, timeout=5,
                                         rate_per_sec=300, allow_external=False))
    assert not r.module_errors, r.module_errors
    wrong = [f"{f.severity.value} {f.module}: {f.title}" for f in r.findings
             if f.severity != Severity.INFO and f.title not in EXPECTED_ON_HTTP | ALSO_TRUE]
    assert wrong == [], "false positives on the benign corpus:\n" + "\n".join(wrong)


async def test_the_corpus_really_exercises_the_modules_that_used_to_misfire(site):
    """Guard against the gate going green because the noisy pages stopped being crawled."""
    r = await engine.run_scan(ScanConfig(target=site, profile=ScanProfile.BALANCED, max_urls=40, timeout=5,
                                         rate_per_sec=300, allow_external=False))
    paths = {u.split(site, 1)[-1] or "/" for u in r.urls}
    for p in ("/blog/debugging-python", "/about", "/api/products", "/login", "/contact"):
        assert any(x.startswith(p) for x in paths), f"{p} not crawled: {sorted(paths)}"
