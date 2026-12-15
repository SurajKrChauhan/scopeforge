"""Passive email-domain security posture checks using public DNS records."""
from __future__ import annotations

import re
from typing import Any

import dns.exception
import dns.resolver

from app.modules.domain_intelligence import InvalidTarget, validate_hostname


def _txt_records(resolver: dns.resolver.Resolver, name: str) -> list[str]:
    try:
        answer = resolver.resolve(name, "TXT", raise_on_no_answer=False)
        if not answer.rrset:
            return []
        values = []
        for record in answer:
            chunks = getattr(record, "strings", None)
            if chunks is not None:
                values.append(b"".join(chunks).decode("utf-8", errors="replace"))
            else:
                values.append(record.to_text().strip('"'))
        return values
    except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer, dns.resolver.NoNameservers):
        return []
    except dns.exception.Timeout as exc:
        raise LookupError("The DNS provider timed out while checking domain security records.") from exc


def analyze_email_domain_security(domain: str, dkim_selector: str | None = None) -> dict[str, Any]:
    """Inspect SPF, DMARC, optional DKIM selector, MX and CAA records."""
    host = validate_hostname(domain)
    selector = None
    if dkim_selector is not None:
        selector = dkim_selector.strip()
        if not re.fullmatch(r"[A-Za-z0-9_-]{1,63}", selector):
            raise InvalidTarget("DKIM selector must contain 1–63 letters, numbers, underscores or hyphens.")

    resolver = dns.resolver.Resolver()
    resolver.timeout = 2.0
    resolver.lifetime = 4.0

    txt = _txt_records(resolver, host)
    spf = [value for value in txt if value.lower().startswith("v=spf1")]
    dmarc_records = _txt_records(resolver, f"_dmarc.{host}")
    dmarc = [value for value in dmarc_records if value.lower().startswith("v=dmarc1")]
    try:
        mx_answer = resolver.resolve(host, "MX", raise_on_no_answer=False)
        mx_count = len(mx_answer) if mx_answer.rrset else 0
    except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer, dns.resolver.NoNameservers):
        mx_count = 0
    except dns.exception.Timeout as exc:
        raise LookupError("The DNS provider timed out while checking MX records.") from exc
    try:
        caa_answer = resolver.resolve(host, "CAA", raise_on_no_answer=False)
        caa_records = [record.to_text() for record in caa_answer] if caa_answer.rrset else []
    except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer, dns.resolver.NoNameservers):
        caa_records = []
    except dns.exception.Timeout as exc:
        raise LookupError("The DNS provider timed out while checking CAA records.") from exc

    checks: list[dict[str, str]] = []
    if len(spf) == 1:
        checks.append({"name": "SPF", "status": "present", "detail": spf[0][:500]})
    elif len(spf) > 1:
        checks.append({"name": "SPF", "status": "error", "detail": "Multiple SPF records were found; publish one SPF record."})
    else:
        checks.append({"name": "SPF", "status": "missing", "detail": "No SPF policy was found in the domain TXT records."})

    if len(dmarc) == 1:
        policy = re.search(r"(?:^|;)\s*p\s*=\s*(none|quarantine|reject)", dmarc[0], re.I)
        policy_value = policy.group(1).lower() if policy else "unknown"
        status = "warning" if policy_value in ("none", "unknown") else "present"
        checks.append({"name": "DMARC", "status": status, "detail": f"Policy: {policy_value}. {dmarc[0][:400]}"})
    elif len(dmarc) > 1:
        checks.append({"name": "DMARC", "status": "error", "detail": "Multiple DMARC records were found; publish one policy."})
    else:
        checks.append({"name": "DMARC", "status": "missing", "detail": "No DMARC policy was found at _dmarc."})

    if mx_count:
        checks.append({"name": "MX", "status": "present", "detail": f"{mx_count} mail exchanger record(s) found."})
    else:
        checks.append({"name": "MX", "status": "missing", "detail": "No MX records were found."})

    checks.append({
        "name": "CAA",
        "status": "present" if caa_records else "missing",
        "detail": "; ".join(caa_records[:10]) if caa_records else "No CAA records found; certificate authorities may not be restricted by CAA.",
    })

    if selector:
        dkim = _txt_records(resolver, f"{selector}._domainkey.{host}")
        found = [value for value in dkim if "v=dkim1" in value.lower() or "p=" in value.lower()]
        checks.append({
            "name": "DKIM",
            "status": "present" if found else "missing",
            "detail": found[0][:500] if found else f"No DKIM TXT record found for selector '{selector}'.",
        })

    warning_count = sum(check["status"] in {"missing", "warning", "error"} for check in checks)
    return {
        "domain": host,
        "checks": checks,
        "warning_count": warning_count,
        "dkim_selector_checked": selector,
        "note": "Passive DNS configuration review only. DNS records can be incomplete or cached; this is not a full email-security audit.",
    }
