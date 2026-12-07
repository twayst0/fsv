"""Unit-level guards for each false positive the benign corpus found (one test per former misfire)."""
from fsv.core.models import ScanConfig, Severity
from fsv.core.scanner import ScanContext
from helpers import HTML, DynamicHTTP, FakeHTTP, query


def cfg(**kw):
    return ScanConfig(target="https://x.test", **kw)


async def test_sri_is_not_demanded_for_dynamic_third_party_loaders():
    from fsv.modules.sri_checker import SRIScanner
    page = ('<html><script src="https://www.googletagmanager.com/gtag/js?id=G-1"></script>'
            '<script src="https://js.stripe.com/v3/"></script>'
            '<link rel="stylesheet" href="https://fonts.googleapis.com/css2?family=Inter">'
            '<script src="https://cdn.jsdelivr.net/npm/lodash@4.17.21/lodash.min.js"></script></html>')
    out = await SRIScanner(FakeHTTP({"https://x.test/": (200, page, HTML)}), cfg()).scan("https://x.test/")
    assert len(out) == 1 and out[0].extra["resources"] == ["https://cdn.jsdelivr.net/npm/lodash@4.17.21/lodash.min.js"]


async def test_cors_wildcard_without_credentials_is_only_a_note():
    from fsv.modules.cors_checker import CORSScanner
    http = FakeHTTP({"https://x.test/api": (200, "[]", {"Access-Control-Allow-Origin": "*"})})
    out = await CORSScanner(http, cfg()).scan("https://x.test/api")
    assert [(f.title, f.severity) for f in out] == [("CORS Allows Any Origin (no credentials)", Severity.INFO)]


async def test_cors_reflection_with_credentials_is_still_high():
    from fsv.modules.cors_checker import CORSScanner

    class Reflect(FakeHTTP):
        async def request(self, url, method="GET", headers=None, **kw):
            from fsv.core.http_client import Response
            o = (headers or {}).get("Origin", "")
            return Response(status=200, url=url, body="{}", headers={"Access-Control-Allow-Origin": o,
                                                                      "Access-Control-Allow-Credentials": "true"})
    out = await CORSScanner(Reflect(), cfg()).scan("https://x.test/api")
    assert {f.title: f.severity for f in out}["CORS Arbitrary Origin Reflection"] in (Severity.HIGH, Severity.CRITICAL)


async def test_clickjacking_only_for_html_pages_and_milder_without_forms():
    from fsv.modules.clickjacking import ClickjackingScanner
    http = FakeHTTP({"https://x.test/api": (200, "{}", {"Content-Type": "application/json"}),
                     "https://x.test/a": (200, "<html><p>article</p></html>", HTML),
                     "https://x.test/b": (200, "<html><form><button>Pay</button></form></html>", HTML)})
    s = ClickjackingScanner(http, cfg())
    assert await s.scan("https://x.test/api") == []
    assert (await s.scan("https://x.test/a"))[0].severity == Severity.LOW
    assert (await s.scan("https://x.test/b"))[0].severity == Severity.MEDIUM


def _host_app(template):
    def handler(url):
        return 200, template, HTML
    return handler


async def test_host_header_in_canonical_link_is_info_but_in_script_src_is_medium():
    from fsv.modules.host_header import EVIL, HostHeaderScanner

    class App(FakeHTTP):
        def __init__(self, body):
            super().__init__({})
            self.body = body

        async def request(self, url, method="GET", headers=None, **kw):
            from fsv.core.http_client import Response
            host = (headers or {}).get("Host", "x.test")
            return Response(status=200, url=url, headers=HTML, body=self.body.replace("{host}", host))
    canon = await HostHeaderScanner(App('<link rel="canonical" href="https://{host}/">'), cfg()).scan("https://x.test/")
    assert [(f.title, f.severity) for f in canon] == [("Host Header Reflected in Links", Severity.INFO)]
    script = await HostHeaderScanner(App('<script src="https://{host}/app.js"></script>'), cfg()).scan("https://x.test/")
    assert [(f.title, f.severity) for f in script] == [("Host Header Injection — Controls Loaded Resources", Severity.MEDIUM)]
    assert EVIL in script[0].evidence


async def test_cookie_advice_only_for_session_cookies():
    from fsv.modules.cookie_analyzer import CookieScanner
    from fsv.core.http_client import Response

    class C(FakeHTTP):
        async def request(self, url, method="GET", **kw):
            return Response(status=200, url=url, headers=HTML, body="<html></html>",
                            set_cookies=["_ga=GA1.1; Path=/", "theme=dark; Path=/", "sessionid=abc; Path=/"])
    titles = [f.title for f in await CookieScanner(C(), cfg()).scan("https://x.test/")]
    assert titles and all("sessionid" in t for t in titles)


async def test_content_discovery_ignores_crawled_pages_and_login_is_not_log():
    from fsv.core.models import ScanProfile
    from fsv.modules.content_discovery import ContentDiscoveryScanner, _sensitive

    assert not _sensitive("/login") and not _sensitive("/blog") and not _sensitive("/devices")
    assert _sensitive("/admin") and _sensitive("/logs/") and _sensitive("/db-backup.zip")

    def handler(url):
        path = url.split("x.test", 1)[1]
        return (200, "<html>About us " + "x" * 200 + "</html>", HTML) if path in ("/about", "/about/") else (404, "nope")
    http = DynamicHTTP(handler)
    s = ContentDiscoveryScanner(http, cfg(profile=ScanProfile.FULL))
    s.context = ScanContext(urls=["https://x.test/", "https://x.test/about"])
    assert await s.scan("https://x.test/") == []
    assert not any(u.endswith("/about") for u in http.requested)
    assert query("https://x.test/?a=1") == {"a": "1"}


async def test_jwt_in_a_second_set_cookie_is_found():
    """Found by a cloud test run: the headers dict keeps one Set-Cookie, so a JWT in the second cookie was never seen."""
    from fsv.core.http_client import Response
    from fsv.modules.jwt_analysis import JWTScanner
    none_jwt = "eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0.eyJzdWIiOiIxIiwicm9sZSI6InVzZXIifQ."

    class C(FakeHTTP):
        async def request(self, url, method="GET", **kw):
            return Response(status=200, url=url, headers={**HTML, "Set-Cookie": "session=abc; Path=/"}, body="<html></html>",
                            set_cookies=["session=abc; Path=/", f"token={none_jwt}; Path=/; HttpOnly"])
    out = await JWTScanner(C(), cfg()).scan("https://x.test/")
    assert any(f.title == "JWT Uses 'alg: none'" for f in out)


async def test_http_client_reads_the_whole_chunked_body():
    """StreamReader.read(n) returns one buffered chunk, not n bytes: a 390 KB page used to arrive as ~50 KB and a
    40 KB composer.lock as 8 KB (found scanning a real site). The client must read until EOF or its limit."""
    from aiohttp import web
    from fsv.core.models import ScanConfig
    from fsv.core.session import open_http

    big = "".join(f'{{"name": "vendor/pkg{i}", "version": "1.{i}.0"}},\n' for i in range(4000))

    async def h(request):
        resp = web.StreamResponse(headers={"Content-Type": "application/octet-stream"})
        await resp.prepare(request)
        for i in range(0, len(big), 4096):                       # many small chunks
            await resp.write(big[i:i + 4096].encode())
        await resp.write_eof()
        return resp

    app = web.Application()
    app.router.add_get("/composer.lock", h)
    runner = web.AppRunner(app)
    await runner.setup()
    site = web.TCPSite(runner, "127.0.0.1", 0)
    await site.start()
    base = f"http://127.0.0.1:{list(runner.addresses)[0][1]}"
    try:
        async with open_http(ScanConfig(target=base)) as http:
            r = await http.request(base + "/composer.lock")
        assert r.status == 200 and len(r.body) == len(big) and not r.truncated
    finally:
        await runner.cleanup()


def test_composer_installed_json_validator():
    from fsv.modules.path_scanner import _composer_installed
    assert _composer_installed('{"packages": [{"name": "a/b", "version": "1.0"}]}', "")
    assert _composer_installed('[{"name": "a/b", "version": "1.0"}]', "")
    assert not _composer_installed('{"packages": []}', "")
    assert not _composer_installed("<html>not found</html>", "text/html")


async def _serve(routes):
    from aiohttp import web
    app = web.Application()
    for path, h in routes.items():
        app.router.add_route("*", path, h)
    runner = web.AppRunner(app)
    await runner.setup()
    site = web.TCPSite(runner, "127.0.0.1", 0)
    await site.start()
    return runner, f"http://127.0.0.1:{list(runner.addresses)[0][1]}"


async def test_a_redirect_off_site_is_not_judged_as_the_target():
    """/auth/googleLogin → accounts.google.com: Google's CSP, forms and headers are not the target's (real-site FP)."""
    from aiohttp import web
    from fsv.core.models import ScanConfig
    from fsv.core.session import open_http
    from fsv.modules.headers import HeadersScanner

    other, other_base = await _serve({"/signin": lambda r: web.Response(text="<form method=post><input type=password></form>",
                                                                         content_type="text/html")})
    other_base = other_base.replace("127.0.0.1", "localhost")          # a different host
    async def login(r):
        raise web.HTTPFound(other_base + "/signin")
    runner, base = await _serve({"/auth/googleLogin": login})
    try:
        async with open_http(ScanConfig(target=base)) as http:
            s = HeadersScanner(http, ScanConfig(target=base))
            r = await s.fetch_response(base + "/auth/googleLogin")
            assert r.status == -1 and "off-site" in r.error
            assert await s.scan(base + "/auth/googleLogin") == []
    finally:
        await runner.cleanup()
        await other.cleanup()


async def test_csrf_sees_samesite_session_cookie_set_on_the_home_page():
    from aiohttp import web
    from fsv.core.models import ScanConfig
    from fsv.core.session import open_http
    from fsv.modules.csrf_checker import CSRFScanner

    async def home(r):
        resp = web.Response(text="<html>home</html>", content_type="text/html")
        resp.headers["Set-Cookie"] = "sess=abc; path=/; secure; HttpOnly; SameSite=Lax"
        return resp
    async def login(r):
        return web.Response(text='<form action="/auth/loginRequest" method="POST"><input name=email><input type=password name=pw></form>',
                            content_type="text/html")
    runner, base = await _serve({"/": home, "/login": login})
    try:
        async with open_http(ScanConfig(target=base)) as http:
            assert await CSRFScanner(http, ScanConfig(target=base)).scan(base + "/login") == []
    finally:
        await runner.cleanup()


def test_vendored_library_source_maps_are_not_the_sites_source():
    from fsv.modules.js_analysis import _is_vendored_library as v
    assert v("https://s/assets-front/js/bootstrap.bundle.min.js?v=1", "")
    assert v("https://s/js/toastr.min.js", "")
    assert v("https://s/js/sweetalert2@11.min.js", "")
    assert not v("https://s/js/main.js", "") and not v("https://s/static/app.3f2a.js", "")


async def test_csrf_sees_samesite_cookie_already_in_the_jar():
    """PHP sends the session Set-Cookie once; after the crawl it is only in the jar (real-site FP)."""
    from aiohttp import web
    from fsv.core.models import ScanConfig
    from fsv.core.session import open_http
    from fsv.modules.csrf_checker import CSRFScanner

    async def home(r):
        resp = web.Response(text="<html>home</html>", content_type="text/html")
        if "sess" not in r.cookies:
            resp.headers["Set-Cookie"] = "sess=abc; path=/; HttpOnly; SameSite=Lax"
        return resp
    async def login(r):
        return web.Response(text='<form action="/auth/loginRequest" method="POST"><input type=password name=pw></form>',
                            content_type="text/html")
    runner, base = await _serve({"/": home, "/login": login})
    try:
        async with open_http(ScanConfig(target=base)) as http:
            await http.request(base + "/", cache=False)             # the crawl got the cookie
            assert await CSRFScanner(http, ScanConfig(target=base)).scan(base + "/login") == []
    finally:
        await runner.cleanup()


def test_waf_cookie_signatures_match_names_not_values():
    import re
    from fsv.modules.waf_detect import WAF_SIGNATURES
    f5 = WAF_SIGNATURES["F5 BIG-IP ASM"][2]
    hit = lambda name: any(re.match(rf"(?i){p}", name) for p in f5)
    assert hit("TS01a2b3c4") and hit("BIGipServerpool_web")
    assert not hit("XSRF-TOKEN") and not hit("app_session") and not hit("tsession")


async def test_a_bot_challenge_is_not_judged_as_the_site():
    from aiohttp import web
    from fsv.core.models import ScanConfig
    from fsv.core.session import open_http
    from fsv.modules.headers import HeadersScanner

    async def chal(r):
        return web.Response(status=403, text="<html><title>Just a moment...</title><script src='https://challenges.cloudflare.com/x'></script></html>",
                            content_type="text/html", headers={"cf-mitigated": "challenge"})
    runner, base = await _serve({"/": chal})
    try:
        async with open_http(ScanConfig(target=base)) as http:
            s = HeadersScanner(http, ScanConfig(target=base))
            r = await s.fetch_response(base + "/")
            assert r.status == -1 and "challenge" in r.error
            assert await s.scan(base + "/") == []
    finally:
        await runner.cleanup()


async def test_admin_redirecting_to_the_ordinary_login_is_not_an_admin_interface():
    from aiohttp import web
    from fsv.core.models import ScanConfig
    from fsv.core.session import open_http
    from fsv.modules.path_scanner import PathScanner

    async def admin(r):
        raise web.HTTPFound("/login")
    async def login(r):
        return web.Response(text="<html><form method=post><input type=password></form>" + "x" * 3000 + "</html>", content_type="text/html")
    async def other(r):
        return web.Response(status=404, text="nope")
    runner, base = await _serve({"/admin": admin, "/admin/": admin, "/login": login, "/{t:.*}": other})
    try:
        async with open_http(ScanConfig(target=base)) as http:
            s = PathScanner(http, ScanConfig(target=base))
            bl = await s._calibrate(base)
            assert await s._probe(base, "/admin", bl) is None
            assert await s._probe(base, "/admin/", bl) is None
    finally:
        await runner.cleanup()


async def test_http_429_slows_down_retries_and_is_never_judged_as_a_page():
    from aiohttp import web
    from fsv.core.models import ScanConfig
    from fsv.core.session import open_http
    from fsv.modules.headers import HeadersScanner

    hits = {"n": 0}
    async def limited(r):
        hits["n"] += 1
        if hits["n"] == 1:
            return web.Response(status=429, text="slow down", headers={"Retry-After": "0"})
        return web.Response(text="<html>ok</html>", content_type="text/html")
    async def always(r):
        return web.Response(status=429, text="slow down", headers={"Retry-After": "0"})
    runner, base = await _serve({"/": limited, "/always": always})
    try:
        cfg = ScanConfig(target=base, rate_per_sec=50)
        async with open_http(cfg) as http:
            r = await http.request(base + "/")
            assert r.status == 200 and http.stats.throttled == 1 and http.bucket.rate < 50
            s = HeadersScanner(http, cfg)
            assert (await s.fetch_response(base + "/always")).status == -1
            assert await s.scan(base + "/always") == []
    finally:
        await runner.cleanup()


def test_ssr_placeholder_localhost_is_not_an_internal_host():
    from fsv.modules.js_analysis import _is_placeholder_base
    code = "d=new URL(t.toString(),typeof window>`u`?`http://localhost`:window.location.toString())"
    assert _is_placeholder_base(code, code.index("http://localhost"))
    code2 = 'const API = "http://localhost:8080/api"; fetch(API + "/users")'
    assert not _is_placeholder_base(code2, code2.index("http://localhost"))
