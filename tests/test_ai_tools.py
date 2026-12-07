"""
The tools that let an AI assistant work *with* the scanner: verify a finding with a fresh client, read a page,
see the attack surface, aim a probe at one parameter. Driven end to end against a local app through the real engine
and the MCP tool functions.
"""
import html
import json

import pytest
from aiohttp import web

import fsv.mcp.server as m
from fsv.core import engine, database as db
from fsv.core.models import ScanConfig, ScanProfile

STATE = {"fixed": False}


@pytest.fixture
async def site():
    STATE["fixed"] = False

    async def handler(request):
        p, q = request.path, request.query
        if p == "/":
            return web.Response(text='<html><title>Home</title><a href="/s?q=x">search</a><a href="/about">about</a>'
                                     '<form method="get" action="/s"><input name="q"><input type="hidden" name="lang" value="en"></form>'
                                     '<script src="/app.js"></script><!-- token sk_' + 'live_51H8abcdefghijklmnopqrstuv --></html>',
                                content_type="text/html")
        if p == "/s":
            v = q.get("q", "")
            shown = html.escape(v) if STATE["fixed"] else v                     # the "fix" switches on output encoding
            return web.Response(text=f"<html><p>Results for {shown}</p><input value=\"{html.escape(q.get('lang', ''))}\"></html>",
                                content_type="text/html")
        if p == "/about":
            return web.Response(text="<html><p>About</p></html>", content_type="text/html")
        if p == "/app.js":
            return web.Response(text="console.log(1)", content_type="application/javascript")
        return web.Response(status=404, text="nf")
    app = web.Application(); app.router.add_route("*", "/{t:.*}", handler)
    runner = web.AppRunner(app); await runner.setup()
    s = web.TCPSite(runner, "127.0.0.1", 0); await s.start()
    yield f"http://127.0.0.1:{list(runner.addresses)[0][1]}"
    await runner.cleanup()


async def scan(site):
    return await engine.run_scan(ScanConfig(target=site, profile=ScanProfile.BALANCED, timeout=5, rate_per_sec=300,
                                            allow_external=False, modules=["xss", "headers"]))


async def test_scan_is_compact_by_default_and_full_on_request(site):
    r = await scan(site)
    out = json.loads(await m.fsv_scan(site, authorized=True, modules=["xss"], max_urls=5))
    f = out["findings"][0]
    assert set(f) >= {"id", "kind", "severity", "title", "url"} and "description" not in f and "evidence" not in f
    assert out["findings"][0]["kind"] == "vulnerability" and "fsv_finding" in out["next"]
    full = json.loads(await m.fsv_scan(site, authorized=True, modules=["xss"], max_urls=5, detail="full"))
    assert "evidence" in full["findings"][0]
    assert r.scan_id


async def test_finding_detail_and_verify_reproduced_then_fixed(site):
    r = await scan(site)
    xss = next(f for f in r.findings if f.module == "xss")
    detail = json.loads(await m.fsv_finding(r.scan_id, xss.id))
    assert detail["title"] == xss.title and "how_to_verify" in detail and detail["kind"] == "vulnerability"

    assert "authorization_required" in await m.fsv_verify_finding(r.scan_id, xss.id, authorized=False)
    v = json.loads(await m.fsv_verify_finding(r.scan_id, xss.id, authorized=True))
    assert v["verdict"] == "reproduced" and len(v["attempts"]) >= 2 and all(a["reproduced"] for a in v["attempts"])

    STATE["fixed"] = True                                                    # deploy the fix, ask again
    v = json.loads(await m.fsv_verify_finding(r.scan_id, xss.fingerprint, authorized=True, runs=1))
    assert v["verdict"] == "not_reproduced" and "false_positive" in v["advice"]


async def test_attack_paths_cannot_be_verified_directly():
    from fsv.core.models import Finding, ScanResult, ScanStatus, Severity
    from fsv.core.verify import verify
    chain = Finding(title="Attack Path: X", severity=Severity.HIGH, url="https://x.test/", module="correlation",
                    description="d", extra={"links": [{"title": "Reflected XSS"}]})
    res = ScanResult(scan_id="c", target="https://x.test", status=ScanStatus.COMPLETED, started_at="2026-01-01", findings=[chain])
    out = await verify(res, chain)
    assert out["verdict"] == "cannot_verify" and "Reflected XSS" in out["reason"]


async def test_surface_lists_paths_parameters_and_suggestions(site):
    r = await scan(site)
    s = json.loads(await m.fsv_surface(r.scan_id))
    assert "/s" in {p["path"] for p in s["paths"]} and "q" in s["parameters"]
    assert any("fsv_probe" in x for x in s["suggestions"])
    assert json.loads(await m.fsv_surface("nope"))["error"]


async def test_fetch_reads_forms_and_masks_secrets(site):
    assert "authorization_required" in await m.fsv_fetch(site + "/", authorized=False)
    out = json.loads(await m.fsv_fetch(site + "/", authorized=True))
    assert out["status"] == 200 and out["page"]["title"] == "Home"
    form = out["page"]["forms"][0]
    assert form["method"] == "get" and {f["name"] for f in form["fields"]} == {"q", "lang"}
    assert "51H8abcdefghijklmnopqrstuv" not in out["body"]                    # never a second copy of the secret
    assert any(u.endswith("/about") for u in out["page"]["links_same_origin"])


async def test_fetch_refuses_cloud_metadata():
    out = json.loads(await m.fsv_fetch("http://169.254.169.254/latest/meta-data/", authorized=True))
    assert out["error"] in ("refused", "invalid_target")


async def test_probe_finds_the_reflection_and_reports_contexts(site):
    out = json.loads(await m.fsv_probe(site + "/s", "q", authorized=True, checks=["xss"]))
    assert out["findings"] and out["findings"][0]["parameter"] == "q"
    assert any(r["context"] == "text" and "<" in r["unescaped"] for r in out["reflection"])
    # a parameter that is echoed but correctly escaped: contexts are reported, no finding is invented
    safe = json.loads(await m.fsv_probe(site + "/s", "lang", authorized=True, checks=["xss"]))
    assert safe["findings"] == [] and safe["reflection"][0]["context"] == "attr" and safe["note"]


async def test_web_verify_endpoint(site):
    import httpx
    from httpx import ASGITransport
    import fsv.web.app as webapp
    r = await scan(site)
    xss = next(f for f in r.findings if f.module == "xss")
    async with httpx.AsyncClient(transport=ASGITransport(app=webapp.app), base_url="http://127.0.0.1:7474") as c:
        res = await c.post(f"/api/scan/{r.scan_id}/verify", json={"finding": xss.id, "runs": 1})
        assert res.status_code == 200 and res.json()["verdict"] == "reproduced"
        assert (await c.post(f"/api/scan/{r.scan_id}/verify", json={"finding": "nope"})).status_code == 404
    assert await db.get_scan(r.scan_id)


async def test_exposed_file_recheck_is_targeted_and_sees_the_fix():
    """Verifying `/.env` re-requests that path (plus calibration), not the whole list — and says when it is gone."""
    from fsv.core.models import Finding, ScanResult, ScanStatus, Severity
    from fsv.core.verify import verify
    state = {"present": True}
    hits: list[str] = []

    async def handler(request):
        hits.append(request.path)
        if request.path == "/.env" and state["present"]:
            return web.Response(text="DB_PASSWORD=x\nAPP_KEY=y\n", content_type="text/plain")
        return web.Response(status=404, text="nf")
    app = web.Application(); app.router.add_route("*", "/{t:.*}", handler)
    runner = web.AppRunner(app); await runner.setup()
    s = web.TCPSite(runner, "127.0.0.1", 0); await s.start()
    base = f"http://127.0.0.1:{list(runner.addresses)[0][1]}"
    try:
        f = Finding(title="Sensitive File Exposed: `/.env`", severity=Severity.CRITICAL, url=base + "/.env", module="paths", description="d")
        res = ScanResult(scan_id="p", target=base, status=ScanStatus.COMPLETED, started_at="2026-01-01", findings=[f])
        assert (await verify(res, f, runs=1))["verdict"] == "reproduced"
        assert len(hits) <= 4 and "/.env" in hits                       # calibration + the one path, not ~100
        state["present"] = False
        assert (await verify(res, f, runs=1))["verdict"] == "not_reproduced"
    finally:
        await runner.cleanup()
