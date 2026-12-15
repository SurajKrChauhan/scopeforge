"""Combined, read-only domain security posture report."""
from __future__ import annotations

import asyncio
from typing import Any

from app.modules.domain_intelligence import InvalidTarget, validate_hostname
from app.modules.email_domain_security import analyze_email_domain_security
from app.modules.network_intelligence import check_dns_propagation, inspect_certificate_expiry


async def build_domain_security_report(domain: str) -> dict[str, Any]:
    """Collect independent checks; preserve partial results when one provider fails."""
    host = validate_hostname(domain)

    async def email_check():
        try:
            return await asyncio.to_thread(analyze_email_domain_security, host)
        except Exception:
            return {"error": "Email DNS security check is currently unavailable."}

    async def tls_check():
        try:
            return await asyncio.to_thread(inspect_certificate_expiry, host)
        except Exception:
            return {"error": "TLS certificate check is currently unavailable."}

    async def dns_check():
        try:
            return await check_dns_propagation(host)
        except Exception:
            return {"error": "Public DNS comparison is currently unavailable."}

    email, tls, dns = await asyncio.gather(email_check(), tls_check(), dns_check())
    checks: list[dict[str, str]] = []
    if "checks" in email:
        checks.extend({"category": "email", **item} for item in email["checks"])
    else:
        checks.append({"category": "email", "name": "Email DNS", "status": "unavailable", "detail": email["error"]})

    if "status" in tls:
        checks.append({
            "category": "tls", "name": "TLS certificate", "status": tls["status"],
            "detail": f'{tls["days_remaining"]} day(s) remaining; expires {tls["expires_at"]}.',
        })
    else:
        checks.append({"category": "tls", "name": "TLS certificate", "status": "unavailable", "detail": tls["error"]})

    comparisons = dns.get("comparisons", {})
    if comparisons:
        for record_type, comparison in comparisons.items():
            match = comparison["match"]
            checks.append({
                "category": "dns",
                "name": f"{record_type} resolver comparison",
                "status": "match" if match is True else "different" if match is False else "unavailable",
                "detail": "Answers match." if match is True else "Answers differ." if match is False else "One or both DNS providers did not return a usable answer.",
            })
    else:
        checks.append({"category": "dns", "name": "DNS resolver comparison", "status": "unavailable", "detail": dns.get("error", "No comparison data was returned.")})

    unavailable = sum(item["status"] == "unavailable" for item in checks)
    warnings = sum(item["status"] in {"missing", "warning", "error", "expired", "different"} for item in checks)
    return {
        "domain": host,
        "summary": {
            "checks": len(checks),
            "warnings": warnings,
            "unavailable": unavailable,
            "status": "partial" if unavailable else "review" if warnings else "no_findings",
        },
        "checks": checks,
        "details": {"email_security": email, "tls_certificate": tls, "dns_comparison": dns},
        "note": "Read-only point-in-time checks using public DNS and TLS data. This is not a penetration test, continuous monitor, or guarantee of security. Submitted domain names are sent to public DNS providers.",
    }
