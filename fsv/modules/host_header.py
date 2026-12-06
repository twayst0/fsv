"""FSV Module — Host Header Injection"""

from __future__ import annotations
import re
from fsv.core.scanner import BaseScanner
from fsv.core.models import Finding, Severity, Confidence


EVIL = "fsv-injected.example.net"


class HostHeaderScanner(BaseScanner):
    name     = "host_header_injection"
    category = "active"
    scope    = "url"
    description = "Host header injection (redirect/cache poisoning)"

    async def scan(self, url: str) -> list[Finding]:
        # Send a spoofed Host header and see if the app trusts it
        status, headers, body = await self.fetch(
            url, headers={"Host": EVIL}, allow_redirects=False
        )
        if status == -1 or status >= 400:
            # The app rejected the forged Host (Django's DisallowedHost is a 400). A debug error page
            # may still echo it, but nothing was trusted — that is the debug_mode module's finding.
            return []

        findings: list[Finding] = []

        # 1) reflected in Location (redirect poisoning)
        location = self._header(headers, "Location") or ""
        if EVIL in location:
            findings.append(Finding(
                title       = "Host Header Injection — Reflected in Redirect",
                severity    = Severity.MEDIUM,
                url         = url,
                module      = self.name,
                confidence  = Confidence.FIRM,
                description = (
                    "The application reflects the attacker-controlled Host header into the "
                    "Location redirect. This can poison password-reset links and enable "
                    "web-cache poisoning or redirect-based phishing."
                ),
                evidence    = f"Sent Host: {EVIL}\nLocation: {location}",
                recommendation = (
                    "Do not build absolute URLs from the Host header. Validate Host against an "
                    "allowlist of expected domains and use a configured canonical base URL."
                ),
                references  = [
                    "https://portswigger.net/web-security/host-header",
                    "https://cwe.mitre.org/data/definitions/644.html",
                ],
                cwe         = "CWE-644",
            ))

        # 2) reflected in body. Where matters: a canonical / og:url / hreflang link built from Host is what most frameworks do
        #    and is harmless on its own. Loading a script, stylesheet or form target from it is what turns a poisoned cache
        #    entry into script execution or credential theft.
        elif body and EVIL in body:
            ev = re.escape(EVIL)
            dangerous = re.search(
                rf"(?is)<(?:script[^>]+src|link[^>]+rel=[\"']?(?:stylesheet|preload|modulepreload)[^>]+href|link[^>]+href=[\"'][^\"']*{ev}[^>]+rel=[\"']?stylesheet"
                rf"|form[^>]+action|base[^>]+href|iframe[^>]+src|meta[^>]+http-equiv=[\"']?refresh[^>]+content)\s*=?\s*[\"']?[^\"'>]*{ev}", body)
            if dangerous:
                findings.append(Finding(
                    title="Host Header Injection — Controls Loaded Resources", severity=Severity.MEDIUM, url=url, module=self.name,
                    confidence=Confidence.FIRM,
                    description=("The attacker-controlled Host header decides where this page loads a script, stylesheet or form target from. If any "
                                 "cache (CDN, reverse proxy) stores this response, every visitor gets a page that runs the attacker's script "
                                 "(web cache poisoning)."),
                    evidence=f"Sent Host: {EVIL}\n{dangerous.group(0)[:200]}",
                    recommendation=("Build absolute URLs from a configured base URL, never from Host; reject unknown Host values "
                                    "(Django ALLOWED_HOSTS, nginx default_server returning 444)."),
                    references=["https://portswigger.net/web-security/host-header", "https://portswigger.net/web-security/web-cache-poisoning"],
                    cwe="CWE-644"))
            else:
                findings.append(Finding(
                    title="Host Header Reflected in Links", severity=Severity.INFO, url=url, module=self.name, confidence=Confidence.TENTATIVE,
                    description=("The Host header is echoed into links (canonical, og:url and the like) and any Host is accepted. Harmless on its own; "
                                 "it matters if the same Host value reaches password-reset e-mails or cached pages."),
                    evidence=f"Sent Host: {EVIL} — echoed only in links",
                    recommendation="Generate absolute links from a configured base URL and reject unknown Host values at the edge.",
                    references=["https://portswigger.net/web-security/host-header"], cwe="CWE-644"))

        return findings
