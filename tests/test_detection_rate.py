"""
The detection gate — the other half of tests/test_false_positives.py. tests/vuln_lab.py implements 17 issues the way
real code gets them wrong (string-built SQL on a real SQLite, a real Jinja2 render of user input, an Origin-reflecting
API with credentials…). Each profile must find at least what it found when this gate was written; a class that
silently stops being detected fails the build. (Written after a cloud test run caught a missed SQLite error message
and a JWT lost in a second Set-Cookie.)
"""
import pytest
from aiohttp import web

import vuln_lab
from fsv.core import engine
from fsv.core.models import ScanConfig, ScanProfile

# ground-truth key → (title substring, where)
EXPECT = {
    "xss-html": ("Cross-Site Scripting", "/search"), "xss-attr": ("Cross-Site Scripting", "/profile"),
    "xss-js": ("Cross-Site Scripting", "/greet"), "sqli-error": ("SQL Injection (Error", "/product"),
    "sqli-boolean": ("SQL Injection (Boolean", "/items"), "ssti": ("Template Injection", "/hello"),
    "open-redirect": ("Open Redirect", "/out"), "env-exposed": ("/.env", ""), "git-exposed": ("/.git/HEAD", ""),
    "backup-source": ("config.php.bak", ""), "dom-xss": ("DOM-Based XSS", ""), "cors-creds": ("CORS Arbitrary Origin", "/api/me"),
    "stack-trace": ("Stack Trace", "/crash"), "dir-listing": ("Directory Listing", "/files"), "jwt-none": ("alg: none", ""),
    "session-cookie": ("HttpOnly Flag: `session`", ""), "csp-missing": ("Content-Security-Policy", ""),
}
MUST_FIND = {
    ScanProfile.BALANCED: set(EXPECT) - {"sqli-boolean"},          # blind SQLi is deep/full by design
    ScanProfile.DEEP: set(EXPECT),
    ScanProfile.FULL: set(EXPECT),
}
NEVER = ("/safe",)                                                 # correctly escaped page: nothing may be reported there


@pytest.fixture
async def lab():
    runner = web.AppRunner(vuln_lab.make_app())
    await runner.setup()
    s = web.TCPSite(runner, "127.0.0.1", 0)
    await s.start()
    yield f"http://127.0.0.1:{list(runner.addresses)[0][1]}"
    await runner.cleanup()


def found(r, title, where):
    for f in r.findings:
        if title.lower() in f.title.lower():
            hay = " ".join([f.url, f.title, *f.affected_urls])
            if where in hay:
                return True
    return False


@pytest.mark.parametrize("profile", list(MUST_FIND))
async def test_every_known_issue_is_found(lab, profile):
    r = await engine.run_scan(ScanConfig(target=lab, profile=profile, max_urls=60, timeout=5, rate_per_sec=300, allow_external=False))
    assert not r.module_errors, r.module_errors
    missed = sorted(k for k in MUST_FIND[profile] if not found(r, *EXPECT[k]))
    assert missed == [], f"{profile.value} no longer finds: {missed}"
    on_safe = [f.title for f in r.findings if f.module in ("xss", "sqli", "ssti") and any(n in f.url for n in NEVER)]
    assert on_safe == [], f"false positive on the escaped page: {on_safe}"
