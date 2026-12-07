"""
FSV MCP Server
──────────────
Exposes FSV's scanning capabilities to AI agents over the Model Context Protocol.

An AI client (Claude, Cursor, Codex, …) can call these tools to run an authorized
security assessment and receive structured, remediation-focused reports.

IMPORTANT: Active-scan tools require the caller to pass `authorized=true`,
confirming the target is owned by the user or that explicit permission exists.
Reports describe what the issue is, why it matters, and how to fix it — not how
to weaponize it.
"""

from __future__ import annotations
import json

from mcp.server.mcpserver import MCPServer

from fsv.core.models import ScanConfig, ScanProfile, FindingStatus, normalize_target
from fsv.core import engine, database as db, registry, fixes as fixes_mod
from fsv.core import report as report_mod
from fsv.core.diff import compare


mcp = MCPServer(
    "fsv",
    instructions=(
        "FSV is a defensive web vulnerability scanner (OWASP-ZAP/Nikto class). "
        "Only scan targets the user owns or is explicitly authorized to test. "
        "Before any active scan, confirm authorization with the user, then pass "
        "authorized=true. Prefer fsv_quick_check / profile='passive' for a safe "
        "first look; use profile='balanced' or 'aggressive' only with clear "
        "authorization. Every finding carries a severity, CWE, OWASP category, "
        "confidence and remediation — summarize those for the user, don't produce "
        "exploits. Findings with module 'correlation' are ATTACK PATHS — combinations of "
        "smaller findings that together are worse than each alone; lead with those and "
        "with the single fix that breaks the chain. Use fsv_fixes to turn findings into "
        "paste-ready nginx/apache/caddy/express/DNS config, fsv_triage to record false "
        "positives/accepted risks (they persist per host), and fsv_compare_scans to show "
        "progress after a fix.\n\n"
        "WORK LIKE A REVIEWER, NOT A PRINTER. A scanner's list is a set of claims: before you tell the user something is a "
        "vulnerability, check it. fsv_scan returns a compact list (kind: vulnerability / hardening / info); for each "
        "vulnerability worth mentioning call fsv_finding for its evidence, fsv_fetch to read the page yourself, and "
        "fsv_verify_finding to re-test it with a fresh client. Mark what does not hold up with fsv_triage(false_positive) "
        "and say why. Then go beyond the checklist: fsv_surface shows what the crawl reached and which parameters exist; "
        "aim fsv_probe at the parameters and forms that matter (search, IDs, redirects, filters) — it shows where the input "
        "lands in the page even when no check fires, which is where your own judgement adds the most. Hardening gaps are "
        "advice, not holes: group them briefly. The deep_review prompt walks through this loop."
    ),
)


def _dump(obj: dict) -> str:
    return json.dumps(obj, indent=2, ensure_ascii=False)


def _findings_payload(result) -> dict:
    payload = {
        **result.summary_dict(),
        "findings": [
            {
                "id":             f.id,
                "fingerprint":    f.fingerprint,
                "title":          f.title,
                "severity":       f.severity.value,
                "kind":           f.kind,
                "confidence":     f.confidence.value,
                "status":         f.status.value,
                "url":            f.url,
                "affected_urls":  f.affected_urls,
                "module":         f.module,
                "parameter":      f.parameter,
                "cwe":            f.cwe,
                "owasp":          f.owasp,
                "cvss_score":     f.cvss_score,
                "description":    f.description,
                "evidence":       f.evidence,
                "recommendation": f.recommendation,
                "references":     f.references,
            }
            for f in result.findings
        ],
        "attack_paths": [
            {"title": f.title, "severity": f.severity.value, "how": f.description,
             "break_the_chain": f.recommendation, "links": f.extra.get("links", [])}
            for f in result.active_findings if f.module == "correlation"
        ],
        "hint": f"fsv_get_report(scan_id='{result.scan_id}') for a formatted report; "
                f"fsv_fixes(scan_id, 'nginx'|'apache'|'caddy'|'express'|'dns') for paste-ready fixes; "
                f"fsv_triage(...) to suppress false positives.",
    }
    if result.error:
        payload["error"] = result.error
    return payload


def _compact(result) -> dict:
    """The scan as a short, token-cheap list; fsv_finding gives the full detail of any one."""
    order = {"vulnerability": 0, "hardening": 1, "info": 2}
    rows = sorted(result.active_findings, key=lambda f: (order.get(f.kind, 3), -["info", "low", "medium", "high", "critical"].index(f.severity.value)))
    return {
        **{k: v for k, v in result.summary_dict().items() if k not in ("stats", "module_error_samples", "modules_run")},
        "findings": [{"id": f.id, "kind": f.kind, "severity": f.severity.value, "confidence": f.confidence.value,
                      "title": f.title, "url": f.url, "module": f.module, "parameter": f.parameter,
                      "affected_urls": len(f.affected_urls)} for f in rows],
        "triaged_out": result.suppressed_count,
        "attack_paths": [
            {"title": f.title, "severity": f.severity.value, "break_the_chain": f.recommendation}
            for f in result.active_findings if f.module == "correlation"
        ],
        "next": (f"fsv_finding(scan_id='{result.scan_id}', finding=<id>) for evidence and how to verify; "
                 f"fsv_verify_finding to re-test; fsv_surface(scan_id) to see what was reached and where to probe; "
                 "fsv_triage to record false positives."),
        **({"error": result.error} if result.error else {}),
    }


_VERIFY_HINT = {
    "xss": "Open the test URL from the evidence in a browser; view source and find where the payload landed. Confirm it is not "
           "encoded for that context. fsv_probe(url, parameter) lists every reflection context.",
    "sqli": "Error-based: the database error appears only with the injected quote — compare the original and the test URL. "
            "Boolean-based: the true/false conditions give different pages; repeat it, and rule out pages that change on every load.",
    "ssti": "The arithmetic product appears and the template expression does not. Try another expression to rule out coincidence.",
    "open_redirect": "Follow the test URL without auto-redirect and read the Location header.",
    "dom_sinks": "Read the snippet in context (fsv_fetch the script): does URL data reach the sink unsanitised in the same flow?",
    "paths": "fsv_fetch the URL: does the body really look like that file (not a catch-all page)?",
    "js_analysis": "fsv_fetch the script: is the value a live credential or a public/placeholder one (publishable keys are public by design)?",
    "info_disclosure": "fsv_fetch the URL and read the context of the match.",
    "cors": "A wildcard without credentials only exposes public data; reflection with Allow-Credentials: true is the real risk.",
    "host_header_injection": "Only dangerous if the injected host reaches resource URLs, redirects or password-reset links — or a cache.",
    "cookies": "Is the cookie actually the session? Analytics/preference cookies need none of these flags.",
}


def _auth_error() -> str:
    return _dump({
        "error": "authorization_required",
        "message": (
            "Scan refused. Ask the user to confirm they own or are explicitly "
            "authorized to test this target, then call again with authorized=true."
        ),
    })


def _validate(target: str) -> tuple[str | None, str | None]:
    try:
        return normalize_target(target), None
    except ValueError as exc:
        return None, _dump({"error": "invalid_target", "message": str(exc)})


# ── scanning tools ─────────────────────────────────────────────────────────────

@mcp.tool(
    description=(
        "Run a web vulnerability scan against a target URL. Crawls the site (same-origin, "
        "skips logout/asset links) and runs modules by profile: 'passive' sends no payloads "
        "(headers, SSL/TLS, DNS, cookies, WAF, fingerprint, JWT, CSP, SRI, security.txt); "
        "'balanced' (default) adds safe active checks (XSS, SQLi, CORS, open-redirect, SSTI, "
        "host-header); 'aggressive' is the same modules at higher rate/concurrency; 'deep' is thorough (wider crawl, hidden-parameter discovery, larger exposed-file list, more payload shapes — many more requests, only for targets the user owns); 'full' is exhaustive (1000+ URLs at depth 6, ~600 guessed directories/pages, backup copies of every script, boolean SQLi, 160 parameter names — the slowest and busiest; always set max_minutes). Returns "
        "findings grouped with severity, CWE, OWASP category, confidence and remediation. "
        "Time-boxed by max_minutes (default 20; partial results are kept). "
        "use_ct_logs=true also asks Certificate Transparency logs (crt.sh) for subdomains "
        "(sends the domain to a third party — only with the user's consent); "
        "allow_external=false skips modules that contact hosts other than the target. "
        "seed_urls adds same-origin pages no link points to; headers/cookies make it an authenticated "
        "scan (use a test account, never a real user's session). "
        "Only scan targets the user owns or is authorized to test; pass authorized=true only "
        "after they confirm. Returns a compact list (detail='full' for every field); use fsv_finding for one finding's "
        "evidence and fsv_verify_finding before reporting it as real."
    )
)
async def fsv_scan(
    target: str,
    authorized: bool,
    profile: str = "balanced",
    crawl: bool = True,
    max_urls: int = 50,
    depth: int = 2,
    modules: list[str] | None = None,
    exclude_paths: list[str] | None = None,
    max_minutes: int = 20,
    use_ct_logs: bool = False,
    allow_external: bool = True,
    seed_urls: list[str] | None = None,
    headers: dict[str, str] | None = None,
    cookies: dict[str, str] | None = None,
    detail: str = "summary",
) -> str:
    """Full vulnerability scan with selectable profile (time-boxed, default 20 min)."""
    if not authorized:
        return _auth_error()
    norm, err = _validate(target)
    if err:
        return err
    try:
        prof = ScanProfile(profile)
    except ValueError:
        prof = ScanProfile.BALANCED
    config = ScanConfig(
        target=norm, modules=list(modules or []), crawl=crawl,
        max_urls=max_urls, depth=depth, profile=prof,
        exclude_paths=list(exclude_paths or []),
        max_duration=max(0, max_minutes) * 60,
        use_ct_logs=use_ct_logs, allow_external=allow_external,
        seed_urls=list(seed_urls or []), headers=dict(headers or {}), cookies=dict(cookies or {}),
    )
    result = await engine.run_scan(config)
    return _dump(_findings_payload(result) if detail == "full" else _compact(result))


@mcp.tool(
    description=(
        "Fast passive check of a single URL — no payloads sent. Runs security headers, SSL/TLS, "
        "cookies, clickjacking, CSP review, SRI, WAF/CDN detection, technology fingerprint, DNS "
        "(SPF/DMARC), HTTP methods, security.txt, and JWT analysis. Safe for a first look. Pass "
        "authorized=true after the user confirms authorization."
    )
)
async def fsv_quick_check(target: str, authorized: bool) -> str:
    """Passive posture check (no payloads)."""
    if not authorized:
        return _auth_error()
    norm, err = _validate(target)
    if err:
        return err
    config = ScanConfig(target=norm, crawl=False, max_urls=1, profile=ScanProfile.PASSIVE)
    result = await engine.run_scan(config)
    return _dump(_findings_payload(result))


@mcp.tool(
    description=(
        "Detect whether a target sits behind a Web Application Firewall or CDN (Cloudflare, "
        "AWS WAF, Akamai, Imperva, Sucuri, F5, ModSecurity, Fastly, …). Passive, single request. "
        "Pass authorized=true after the user confirms."
    )
)
async def fsv_waf_check(target: str, authorized: bool) -> str:
    """WAF/CDN fingerprint only."""
    if not authorized:
        return _auth_error()
    norm, err = _validate(target)
    if err:
        return err
    config = ScanConfig(target=norm, modules=["waf_detect"], crawl=False, max_urls=1)
    result = await engine.run_scan(config)
    return _dump(_findings_payload(result))


# ── reporting / history tools ───────────────────────────────────────────────────

@mcp.tool(description=(
    "Get a formatted report for a completed scan. format: 'md' (default, OWASP-grouped), "
    "'json', 'html' (self-contained), 'sarif' (for CI/code-scanning), 'csv', or 'fix-nginx' / 'fix-apache' / 'fix-caddy' / 'fix-express' / 'fix-dns'."))
async def fsv_get_report(scan_id: str, format: str = "md") -> str:
    """Formatted report in the requested format."""
    result = await db.get_scan(scan_id)
    if result is None:
        return "Scan not found."
    try:
        content, _ = report_mod.render(result, format)
    except ValueError as exc:
        return _dump({"error": str(exc)})
    return content


@mcp.tool(description=(
    "List recent scans with IDs, targets, status, risk grade and finding counts. "
    "Optionally filter by target host substring."))
async def fsv_list_scans(limit: int = 20, target: str | None = None) -> str:
    """Recent scan history."""
    return _dump({"scans": await db.list_scans(limit=limit, target=target)})


@mcp.tool(description=(
    "Compare two scans by scan_id (e.g. before vs after a fix). Reports which findings were "
    "resolved, which are new, which persist, the risk-score delta and an improved/regressed "
    "verdict. Triaged-away findings are excluded, so false positives don't skew the diff."))
async def fsv_compare_scans(baseline_id: str, current_id: str) -> str:
    """Diff two scans."""
    a = await db.get_scan(baseline_id)
    b = await db.get_scan(current_id)
    if a is None or b is None:
        return _dump({"error": "one or both scan_ids not found"})
    return _dump(compare(a, b))


@mcp.tool(description=(
    "Show the risk-score trend for a host across its scan history (oldest first) — useful for "
    "reporting whether a site's posture is improving over time."))
async def fsv_target_trend(target: str, limit: int = 20) -> str:
    """Risk trend for one host."""
    return _dump({"target": target, "history": await db.target_history(target, limit=limit)})


@mcp.tool(description=(
    "Record a triage decision for a finding so it persists across future scans of the same host. "
    "status: 'confirmed', 'false_positive', 'accepted_risk', 'fixed', or 'open' (clears it). "
    "false_positive / accepted_risk / fixed are excluded from the risk score. Identify the finding "
    "by its id or fingerprint from a scan result."))
async def fsv_triage(scan_id: str, finding: str, status: str, note: str = "") -> str:
    """Mark a finding's triage state (persists per host)."""
    result = await db.get_scan(scan_id)
    if result is None:
        return _dump({"error": "scan not found"})
    match = [f for f in result.findings if f.id == finding or f.fingerprint == finding]
    if not match:
        return _dump({"error": f"no finding '{finding}' in scan {scan_id}"})
    try:
        st = FindingStatus(status)
        if st not in FindingStatus.user_settable():
            raise ValueError
    except ValueError:
        return _dump({"error": f"invalid status '{status}'",
                      "valid": [s.value for s in FindingStatus.user_settable()]})
    f = match[0]
    host = db.host_of(result.target)
    await db.set_triage(host, f.fingerprint, st, note)
    return _dump({"ok": True, "finding": f.title, "status": st.value, "host": host,
                  "note": note})


@mcp.tool(description=(
    "Turn a scan's findings into paste-ready remediation for one platform: 'nginx', 'apache', "
    "'caddy', 'express' (helmet/cookies) or 'dns' (SPF/DMARC/CAA records, dangling-record removal). "
    "Only issues actually found produce a snippet; CSP is emitted report-only. Show the user the "
    "snippets and remind them to test on staging."))
async def fsv_fixes(scan_id: str, server: str) -> str:
    """Generated fix pack (Markdown with code blocks)."""
    result = await db.get_scan(scan_id)
    if result is None:
        return _dump({"error": "scan not found"})
    try:
        return fixes_mod.generate(result, server)
    except ValueError as exc:
        return _dump({"error": str(exc), "valid": list(fixes_mod.SERVERS)})


@mcp.tool(description=(
    "Get the HTTP statistics of a scan (requests, cache hits, coalesced requests, retries, "
    "errors, status-code breakdown, average latency)."))
async def fsv_scan_stats(scan_id: str) -> str:
    """Per-scan request statistics."""
    result = await db.get_scan(scan_id)
    if result is None:
        return _dump({"error": "scan not found"})
    return _dump({
        "scan_id": result.scan_id, "target": result.target,
        "duration_s": result.duration_s, "urls_scanned": result.urls_scanned,
        "profile": result.profile, "modules_run": result.modules_run,
        "module_errors": result.module_errors, "stats": result.stats,
    })


@mcp.tool(description=(
    "List all FSV scan modules with their category (passive/active), scope (site/url) and what "
    "each checks, plus the available scan profiles."))
async def fsv_list_modules() -> str:
    """Describe scan modules with metadata."""
    mods = registry.describe()
    return _dump({
        "total": len(mods),
        "profiles": {
            "passive":    "passive modules only — no payloads",
            "balanced":   "all modules, safe active checks, polite rate (default)",
            "aggressive": "all modules, higher rate & concurrency",
            "deep":       "all modules, wider crawl, hidden-parameter discovery, larger file list, more payload shapes (slower, many more requests)",
            "full":       "everything in deep (incl. boolean SQLi), then exhaustive: 1000+ URLs depth 6, ~600 guessed paths, backup-file probing, 160 parameter names (slowest)",
        },
        "modules": mods,
    })


@mcp.tool(description=(
    "Prove control of a host so payload-sending scans are allowed on deployments that require it "
    "(FSV_REQUIRE_VERIFICATION=1). check=false returns the DNS TXT record / HTTP file to publish; "
    "check=true looks for it and records the proof."))
async def fsv_verify_ownership(host: str, check: bool = False) -> str:
    from fsv.core import ownership
    host = host.split("://", 1)[-1].split("/", 1)[0].lower()
    bare = host.split(":")[0]
    secret = await db.get_install_secret()
    info = ownership.instructions(bare, secret)
    if not check:
        return _dump({"host": host, "publish_one_of": info,
                      "next": f"call fsv_verify_ownership(host='{host}', check=true) once it is live"})
    method = await ownership.check_proof(bare, secret, netloc=host)
    if not method:
        return _dump({"host": host, "verified": False,
                      "hint": "No proof found yet. DNS changes can take a few minutes to propagate."})
    await db.add_verified(ownership.verification_domain(bare) if method == "dns" else bare, method)
    return _dump({"host": host, "verified": True, "method": method, "valid_days": ownership.VALID_DAYS})


# ── looking closer: tools for an assistant that verifies and explores ───────────

@mcp.tool(description=(
    "Everything about one finding of a scan (by id or fingerprint): description, full evidence, affected URLs, "
    "recommendation, CWE/OWASP, kind (vulnerability/hardening/info) and how to verify it by hand. Read this before "
    "telling the user a finding is real."))
async def fsv_finding(scan_id: str, finding: str) -> str:
    from fsv.core.verify import find
    result = await db.get_scan(scan_id)
    if result is None:
        return _dump({"error": "scan not found"})
    f = find(result, finding)
    if f is None:
        return _dump({"error": f"no finding '{finding}' in scan {scan_id}"})
    data = f.model_dump(mode="json")
    data["how_to_verify"] = _VERIFY_HINT.get(f.module, "fsv_fetch the URL and check the evidence in context; fsv_verify_finding re-tests it.")
    data["next"] = f"fsv_verify_finding(scan_id='{scan_id}', finding='{f.id}', authorized=true) re-runs the check with a fresh client."
    return _dump(data)


@mcp.tool(description=(
    "Re-test one finding: runs the module that reported it again against the same URL(s), with a fresh HTTP client "
    "(nothing from the scan's cache), `runs` times, using the scan's own headers/cookies. Verdict: reproduced / flaky / "
    "not_reproduced / cannot_verify, with evidence per attempt. Use it to separate real issues from false positives "
    "before reporting, and after a fix. Sends the same requests the original check sent: pass authorized=true only "
    "after the user confirms."))
async def fsv_verify_finding(scan_id: str, finding: str, authorized: bool, runs: int = 2) -> str:
    from fsv.core import ownership
    from fsv.core.netsafety import BlockedTarget
    from fsv.core.verify import find, verify
    if not authorized:
        return _auth_error()
    result = await db.get_scan(scan_id)
    if result is None:
        return _dump({"error": "scan not found"})
    f = find(result, finding)
    if f is None:
        return _dump({"error": f"no finding '{finding}' in scan {scan_id}"})
    try:
        return _dump(await verify(result, f, await db.get_scan_config(scan_id), runs=max(1, min(runs, 5))))
    except (ownership.OwnershipRequired, BlockedTarget, ValueError) as exc:
        return _dump({"error": "refused", "message": str(exc)})


@mcp.tool(description=(
    "The attack surface a scan reached: every crawled path with its query parameters, how many findings each has, "
    "where URLs were discovered (links, robots.txt, sitemap, JavaScript), the tech stack, and concrete suggestions for "
    "what to probe or read next. No requests are sent."))
async def fsv_surface(scan_id: str) -> str:
    from fsv.core.explore import surface
    result = await db.get_scan(scan_id)
    if result is None:
        return _dump({"error": "scan not found"})
    return _dump(surface(result))


@mcp.tool(description=(
    "Read one page of a site you are authorized to test, the way FSV sees it: one GET through FSV's guarded client "
    "(address policy, no metadata/private ranges on shared deployments). Returns status, headers, cookie names, the "
    "body (credential-looking strings masked, truncated to max_chars) and, for HTML, the title, forms with their fields, "
    "same-origin links and scripts. Use it to judge a finding in context, to read a script a finding points at, or to "
    "find forms and parameters the crawler could not use. headers/cookies: a TEST account only."))
async def fsv_fetch(url: str, authorized: bool, max_chars: int = 15000,
                    headers: dict[str, str] | None = None, cookies: dict[str, str] | None = None) -> str:
    from fsv.core.explore import fetch
    from fsv.core.netsafety import BlockedTarget
    if not authorized:
        return _auth_error()
    norm, err = _validate(url)
    if err:
        return err
    try:
        return _dump(await fetch(norm, headers=headers, cookies=cookies, max_chars=max(500, min(max_chars, 100_000))))
    except (BlockedTarget, ValueError) as exc:
        return _dump({"error": "refused", "message": str(exc)})


@mcp.tool(description=(
    "Aim FSV's active checks at ONE parameter of one URL, with every payload shape (the 'full' profile's depth: all "
    "XSS contexts, error- and boolean-based SQLi, every SSTI syntax, open redirect). Also reports where the input "
    "lands in the page (HTML text / attribute / JS string…) and which characters come back unescaped — useful even "
    "when no check fires. If the parameter is not in the URL it is added. checks: any of xss, sqli, ssti, "
    "open_redirect (default all). Sends benign payloads like an active scan: authorized=true only after the user "
    "confirms; on shared deployments the host must be verified (fsv_verify_ownership)."))
async def fsv_probe(url: str, parameter: str, authorized: bool, checks: list[str] | None = None,
                    headers: dict[str, str] | None = None, cookies: dict[str, str] | None = None) -> str:
    from fsv.core import ownership
    from fsv.core.explore import probe
    from fsv.core.netsafety import BlockedTarget
    if not authorized:
        return _auth_error()
    norm, err = _validate(url)
    if err:
        return err
    if not parameter or len(parameter) > 100:
        return _dump({"error": "invalid_parameter"})
    try:
        return _dump(await probe(norm, parameter, checks, headers=headers, cookies=cookies))
    except (ownership.OwnershipRequired, BlockedTarget, ValueError) as exc:
        return _dump({"error": "refused", "message": str(exc)})


@mcp.prompt(name="deep_review", title="Deep, verified security review",
            description="Authorization-first review where the assistant verifies every finding, removes false positives, "
                        "explores the attack surface and aims targeted probes — then reports only what holds up.")
def deep_review(target: str, server: str = "nginx") -> str:
    return (
        f"Do a deep, verified security review of {target} with the FSV tools. Work like a careful human reviewer.\n"
        "1. Ask me to confirm I own or am authorized to test this site. Do not continue without a clear yes. Ask whether "
        "there is a TEST account (cookie/header) for the logged-in area, and for any pages nothing links to.\n"
        f"2. fsv_scan {target} with profile='deep' (or 'full' if I say it can take long; set max_minutes).\n"
        "3. VERIFY before you report: for every finding of kind 'vulnerability' with severity medium or higher, call "
        "fsv_finding, read the evidence, fsv_fetch the page or script if the context matters, and fsv_verify_finding. "
        "If it does not hold up, fsv_triage it as false_positive with a one-line reason. Keep a short table: finding → "
        "verdict → why.\n"
        "4. EXPLORE beyond the checklist: fsv_surface, then fsv_fetch the most interesting pages (forms, search, account, "
        "API endpoints) and fsv_probe the parameters that matter. Report what the reflection contexts tell you.\n"
        "5. Report: confirmed vulnerabilities first (what, where, why it matters here, the single cheapest fix), then attack "
        "paths, then hardening gaps grouped in a few lines, then what you could NOT test (login, JS-rendered pages) and why.\n"
        f"6. fsv_fixes for '{server}' and give me the snippets with where to put them; offer to re-scan and fsv_compare_scans.\n"
        "Never produce exploit code or weaponised payloads; describe impact and remediation only."
    )


@mcp.prompt(name="security_review", title="Security review of my site",
            description="Guided, authorization-first security review of a site you own: quick look, full scan, "
                        "attack paths first, then paste-ready fixes.")
def security_review(target: str, server: str = "nginx") -> str:
    return (
        f"Run a security review of {target} with the FSV tools.\n"
        "1. Ask me to confirm I own or am authorized to test this site. Do not continue without a clear yes.\n"
        f"2. fsv_quick_check on {target} (passive) and summarise the posture in three lines.\n"
        "3. fsv_scan with profile='balanced'. If the site needs a login, ask me for a TEST account's cookie or "
        "header, and for pages nothing links to (seed_urls).\n"
        "4. Lead with attack paths (module 'correlation') and anything critical or high: what it is, why it "
        "matters for this site, the single cheapest fix. Group the rest by OWASP category; keep info findings brief.\n"
        f"5. fsv_fixes for '{server}' and give me the snippets with where to put them.\n"
        "6. Offer to mark anything I say is intended as accepted_risk/false_positive with fsv_triage, and to "
        "re-scan and fsv_compare_scans after I deploy fixes.\n"
        "Never produce exploit code; describe impact and remediation only."
    )


def run() -> None:
    """Entry point — runs the MCP server over stdio."""
    mcp.run(transport="stdio")


if __name__ == "__main__":
    run()
