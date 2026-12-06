"""Finding kinds: vulnerabilities vs hardening gaps vs info — and what each does to the risk score."""
from fsv.core.models import Finding, ScanResult, ScanStatus, Severity
from fsv.core.taxonomy import classify


def F(title, module, sev):
    return Finding(title=title, severity=sev, url="https://x.test/", module=module, description="d")


def result(*fs):
    return ScanResult(scan_id="k", target="https://x.test", status=ScanStatus.COMPLETED, started_at="2026-01-01T00:00:00", findings=list(fs))


def test_classification():
    assert classify("headers", "Missing Security Header: Content-Security-Policy", "medium") == "hardening"
    assert classify("cookies", "Cookie Missing HttpOnly Flag: `sessionid`", "high") == "hardening"
    assert classify("xss", "Reflected Cross-Site Scripting (XSS)", "high") == "vulnerability"
    assert classify("paths", "Sensitive File Exposed: `/.env`", "critical") == "vulnerability"
    assert classify("form_security", "Password Form Submitted Over HTTP", "high") == "vulnerability"
    assert classify("dns_security", "SPF Include of an Unregistered Domain", "high") == "vulnerability"
    assert classify("tech", "Technology Stack Identified", "info") == "info"


def test_kind_is_filled_in_and_kept():
    assert F("Missing Security Header: X", "headers", Severity.LOW).kind == "hardening"
    assert Finding(title="t", severity=Severity.LOW, url="u", module="headers", description="d", kind="vulnerability").kind == "vulnerability"


def test_hardening_gaps_weigh_half_and_info_nothing():
    vuln = result(F("Reflected Cross-Site Scripting (XSS)", "xss", Severity.MEDIUM))
    hard = result(F("Missing Security Header: Content-Security-Policy", "headers", Severity.MEDIUM))
    info = result(F("Technology Stack Identified", "tech", Severity.INFO))
    assert abs(vuln.risk_score / 2 - hard.risk_score) <= 0.5 and info.risk_score == 0      # half, before rounding
    c = result(vuln.findings[0], hard.findings[0]).counts()
    assert (c["vulnerability"], c["hardening"]) == (1, 1)


def test_a_site_with_only_missing_headers_is_not_graded_like_a_vulnerable_one():
    headers = [F(f"Missing Security Header: {h}", "headers", Severity.MEDIUM) for h in ("CSP", "HSTS", "XFO", "XCTO")]
    vulns = [F(f"Real issue {i}", "xss", Severity.MEDIUM) for i in range(4)]
    assert result(*headers).risk_score < result(*vulns).risk_score
