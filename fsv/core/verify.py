"""
FSV — re-test one finding.

A scanner's report is a list of claims. The fastest way to tell a real issue from a false positive (or from something
already fixed) is to ask again: run the module that made the claim against the same URL, with a *fresh* HTTP client
(nothing from the scan's cache), a few times, and see whether the same finding comes back.

Used by the dashboard's "Verify" button and by the MCP tool `fsv_verify_finding`, so an AI assistant can confirm or
refute each finding before it tells the user about it. Same safety rules as a scan: address policy, proof of control
for payload-sending modules on shared deployments, the scan's own headers/cookies (authenticated scans re-test
authenticated).
"""

from __future__ import annotations
from typing import Any

from fsv.core import registry
from fsv.core.models import Finding, ScanConfig, ScanResult
from fsv.core.scanner import ScanContext
from fsv.core.session import open_http

MAX_URLS = 3


def _same(a: Finding, b: Finding) -> bool:
    return a.fingerprint == b.fingerprint or (a.title == b.title and (a.parameter or "") == (b.parameter or ""))


async def _recheck(scanner, finding: Finding) -> list[Finding] | None:
    try:
        return await scanner.recheck(finding)
    except Exception:                                             # noqa: BLE001 — fall back to a full scan() of the URL
        return None


def find(result: ScanResult, ref: str) -> Finding | None:
    """A finding of `result` by id or fingerprint."""
    return next((f for f in result.findings if ref in (f.id, f.fingerprint)), None)


async def verify(result: ScanResult, finding: Finding, config_raw: dict | None = None, runs: int = 2) -> dict[str, Any]:
    base = {"finding": finding.title, "id": finding.id, "fingerprint": finding.fingerprint, "module": finding.module}
    if finding.module == "correlation":
        return {**base, "verdict": "cannot_verify",
                "reason": "An attack path is a combination of other findings; verify its links: "
                          + ", ".join(link.get("title", "?") for link in finding.extra.get("links", []))}
    cls = registry.load_registry().get(finding.module)
    if cls is None:
        return {**base, "verdict": "cannot_verify", "reason": f"module '{finding.module}' is not installed"}

    raw = dict(config_raw or {})
    raw.update({"target": result.target, "modules": [finding.module], "max_duration": 0})
    try:
        cfg = ScanConfig(**{k: v for k, v in raw.items() if k in ScanConfig.model_fields})
    except Exception:                                             # noqa: BLE001 — an old/odd stored config
        cfg = ScanConfig(target=result.target, modules=[finding.module])

    from fsv.core.engine import _require_proof_of_control         # late: engine imports this module's neighbours
    await _require_proof_of_control(cfg)

    site_wide = registry.is_site_wide(finding.module)
    urls = [result.target] if site_wide else list(dict.fromkeys([finding.url, *finding.affected_urls]))[:MAX_URLS]
    attempts: list[dict] = []
    for n in range(max(1, runs)):
        async with open_http(cfg) as http:                        # fresh client each time: no answer from a cache
            scanner = cls(http, cfg)
            scanner.context = ScanContext(urls=list(result.urls))
            shortcut = await _recheck(scanner, finding)
            for url in ([finding.url] if shortcut is not None else urls):
                try:
                    out = shortcut if shortcut is not None else await scanner.scan(url)
                except Exception as exc:                          # noqa: BLE001 — report, don't crash the caller
                    attempts.append({"run": n + 1, "url": url, "reproduced": None, "error": f"{type(exc).__name__}: {exc}"[:200]})
                    continue
                hit = next((f for f in out if _same(f, finding)), None)
                attempts.append({"run": n + 1, "url": url, "reproduced": bool(hit),
                                 "evidence": (hit.evidence[:600] if hit else "")})
                if site_wide:
                    break

    seen = [a["reproduced"] for a in attempts if a["reproduced"] is not None]
    if not seen:
        verdict = "cannot_verify"
    elif all(seen):
        verdict = "reproduced"
    elif any(seen):
        verdict = "flaky"
    else:
        verdict = "not_reproduced"
    advice = {
        "reproduced": "Still present on every fresh attempt — treat it as real. Fix it, or if it is intended, triage it as accepted_risk.",
        "flaky": "Reproduced on some attempts only (load balancing, rate limits, a WAF, or time-dependent content). Look at the evidence "
                 "before deciding; do not mark it false_positive just because one attempt missed.",
        "not_reproduced": "Not reproduced on any fresh attempt: it was fixed, was transient, or was a false positive. If you agree it "
                          "is not real, triage it as false_positive (or fixed) so later scans of this host keep that decision.",
        "cannot_verify": "Could not re-run the check (see errors); judge it from the evidence.",
    }[verdict]
    return {**base, "verdict": verdict, "attempts": attempts, "advice": advice}
