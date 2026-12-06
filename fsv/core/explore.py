"""
FSV — tools for looking closer, used by an AI assistant through MCP.

A scan answers "what did the checklist find?". An assistant that can *see* the site can do what the checklist can't:
read a page to judge whether a finding is real, notice a form the crawler could not fill, and aim a test at the one
parameter that matters. These are the primitives for that, each with the same safety rules as a scan:

  surface(result)            what the scan reached: paths, their parameters, where URLs came from, what to try next
  fetch(url)                 one GET through the guarded client — status, headers, forms, links, scripts, and the body
                             with every credential-looking string masked
  probe(url, parameter, …)   the active checks (xss / sqli / ssti / open_redirect) aimed at one parameter with every
                             payload shape, plus where the input lands in the page (reflection contexts)

Nothing here sends anything a normal FSV scan would not send; probe needs the same authorization and, on shared
deployments, the same proof of control as an active scan.
"""

from __future__ import annotations
from typing import Any
from urllib.parse import parse_qs, urlencode, urljoin, urlparse, urlunparse

from bs4 import BeautifulSoup

from fsv.core import reflect as R
from fsv.core.models import ScanConfig, ScanProfile, ScanResult
from fsv.core.secrets import mask_all
from fsv.core.session import open_http

PROBE_CHECKS = ("xss", "sqli", "ssti", "open_redirect")


# ── surface ───────────────────────────────────────────────────────────────────

def surface(result: ScanResult) -> dict[str, Any]:
    paths: dict[str, dict] = {}
    for u in result.urls:
        p = urlparse(u)
        key = p.path or "/"
        e = paths.setdefault(key, {"path": key, "parameters": set(), "example": u})
        e["parameters"].update(parse_qs(p.query, keep_blank_values=True))
    found_on: dict[str, int] = {}
    for f in result.active_findings:
        found_on[urlparse(f.url).path or "/"] = found_on.get(urlparse(f.url).path or "/", 0) + 1
    rows = [{"path": k, "parameters": sorted(v["parameters"]), "example": v["example"], "findings": found_on.get(k, 0)}
            for k, v in sorted(paths.items())]
    with_params = [r for r in rows if r["parameters"]]
    api_like = [r["path"] for r in rows if "/api/" in r["path"] or r["path"].endswith((".json", ".php", ".asp", ".aspx", ".jsp"))]
    suggestions = []
    if with_params:
        suggestions.append("Parameters to aim fsv_probe at (every payload shape, boolean SQLi): "
                           + ", ".join(f"{r['path']}?{','.join(r['parameters'])}" for r in with_params[:12]))
    if api_like:
        suggestions.append("API-like paths to read with fsv_fetch (look for IDs, auth, verbose errors): " + ", ".join(api_like[:12]))
    if result.profile not in ("deep", "full"):
        suggestions.append("This was a '%s' scan; profile='deep' adds hidden-parameter discovery, 'full' adds content discovery "
                           "and backup-file probing." % result.profile)
    suggestions.append("Pages behind a login were not reached unless the scan had a test account's cookie/header.")
    return {"target": result.target, "profile": result.profile, "tech_stack": result.tech_stack,
            "urls_crawled": len(result.urls), "paths": rows,
            "parameters": sorted({p for r in rows for p in r["parameters"]}),
            "discovered_from": result.stats.get("discovered", {}), "suggestions": suggestions}


# ── fetch ─────────────────────────────────────────────────────────────────────

def _page_facts(html: str, base: str) -> dict:
    try:
        soup = BeautifulSoup(html, "lxml")
    except Exception:                                             # noqa: BLE001
        return {}
    host = urlparse(base).netloc
    forms = []
    for form in soup.find_all("form")[:20]:
        forms.append({"action": urljoin(base, form.get("action") or base), "method": (form.get("method") or "get").lower(),
                      "fields": [{"name": i.get("name"), "type": (i.get("type") or i.name or "text").lower()}
                                 for i in form.find_all(["input", "select", "textarea"]) if i.get("name")][:40]})
    links = []
    for a in soup.find_all("a", href=True):
        full = urljoin(base, a["href"]).split("#")[0]
        if urlparse(full).netloc == host and full not in links:
            links.append(full)
    scripts = [urljoin(base, s["src"]) for s in soup.find_all("script", src=True)][:40]
    return {"title": (soup.title.string or "").strip()[:200] if soup.title else "", "forms": forms,
            "links_same_origin": links[:60], "scripts": scripts,
            "inline_scripts": len([s for s in soup.find_all("script") if not s.get("src")])}


async def fetch(url: str, *, headers: dict | None = None, cookies: dict | None = None, max_chars: int = 15000) -> dict[str, Any]:
    cfg = ScanConfig(target=url, headers=dict(headers or {}), cookies=dict(cookies or {}), max_retries=1)
    async with open_http(cfg) as http:
        r = await http.request(cfg.target, cache=False)
    if not r.ok:
        return {"url": cfg.target, "error": r.error or "no response"}
    body = r.body or ""
    ctype = next((v for k, v in r.headers.items() if k.lower() == "content-type"), "")
    show_headers = {k: (v if k.lower() != "set-cookie" else "(value withheld)") for k, v in r.headers.items()}
    out = {"url": cfg.target, "final_url": r.url, "status": r.status, "content_type": ctype, "headers": show_headers,
           "cookies_set": [c.split("=", 1)[0] for c in r.set_cookies], "length": len(body),
           "body": mask_all(body[:max_chars]), "truncated": len(body) > max_chars}
    if "html" in ctype.lower() or body.lstrip()[:15].lower().startswith(("<!doctype", "<html")):
        out["page"] = _page_facts(body, r.url or cfg.target)
    return out


# ── probe ─────────────────────────────────────────────────────────────────────

def _with_param(url: str, name: str, value: str) -> str:
    p = urlparse(url)
    q = {k: v[0] for k, v in parse_qs(p.query, keep_blank_values=True).items()}
    q.setdefault(name, value)
    return urlunparse(p._replace(query=urlencode(q)))


async def probe(url: str, parameter: str, checks: list[str] | None = None, *,
                headers: dict | None = None, cookies: dict | None = None) -> dict[str, Any]:
    from fsv.core import registry
    from fsv.core.engine import _require_proof_of_control
    from fsv.core.probing import with_param

    checks = [c for c in (checks or list(PROBE_CHECKS)) if c in PROBE_CHECKS]
    target = _with_param(url, parameter, "1")
    cfg = ScanConfig(target=target, modules=checks, profile=ScanProfile.FULL,      # FULL: every payload shape + boolean SQLi
                     headers=dict(headers or {}), cookies=dict(cookies or {}))
    await _require_proof_of_control(cfg)
    reg = registry.load_registry()
    findings: list[dict] = []
    reflection: list[dict] = []
    async with open_http(cfg) as http:
        r = await http.request(with_param(cfg.target, parameter, R.probe_for(parameter)), cache=False)
        if r.ok and r.body:
            for ref in R.find_reflections(r.body, parameter):
                reflection.append({"context": ref.context, "quote": ref.quote, "attribute": ref.attr,
                                   "unescaped": sorted(ref.raw), "breakout": R.exploit_kind(ref)})
        for name in checks:
            scanner = reg[name](http, cfg)
            for f in await scanner.scan(cfg.target):
                if f.parameter in (None, "", parameter):
                    findings.append({"id": f.id, "title": f.title, "severity": f.severity.value, "confidence": f.confidence.value,
                                     "module": f.module, "parameter": f.parameter, "evidence": f.evidence[:800],
                                     "recommendation": f.recommendation[:600]})
    return {"url": cfg.target, "parameter": parameter, "checks": checks,
            "reflection": reflection or "the probe value did not come back in the response",
            "findings": findings,
            "note": ("No finding means none of these checks could prove a problem on this parameter — not that it is safe. "
                     "Check the reflection contexts: an unescaped quote or '<' in a context the checks could not exploit is still "
                     "worth a manual look.") if not findings else ""}
