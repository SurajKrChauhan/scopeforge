"""ScopeForge FastAPI application."""
from fastapi import FastAPI, HTTPException, UploadFile, File
from fastapi.responses import RedirectResponse
from fastapi.staticfiles import StaticFiles
from pathlib import Path

from app.modules.ip_intelligence import InvalidIPAddress, lookup_public_ip
from app.modules.domain_intelligence import InvalidTarget, lookup_dns, reverse_dns, inspect_tls
from app.modules.local_analysis import analyze_password, parse_email_headers
from app.modules.web_inspection import InvalidTarget as InvalidWebTarget, inspect_security_headers, inspect_robots_sitemap, fetch_public_page
from app.modules.rdap_intelligence import InvalidDomain, lookup_domain_registration
from app.modules.metadata_analysis import extract_website_metadata, inspect_uploaded_file
from app.modules.email_domain_security import analyze_email_domain_security
from app.modules.network_intelligence import check_dns_propagation, discover_passive_subdomains, inspect_certificate_expiry
from app.modules.domain_security_report import build_domain_security_report
from app.middleware import RateLimitAuditMiddleware, ApiTokenMiddleware

app=FastAPI(title="ScopeForge API",description="Ethical OSINT and reconnaissance toolkit API.",version="0.9.0")
app.add_middleware(ApiTokenMiddleware)
app.add_middleware(RateLimitAuditMiddleware, requests=60, window_seconds=60)
STATIC_DIR=Path(__file__).parent/"static"
app.mount("/static",StaticFiles(directory=STATIC_DIR),name="static")

@app.get("/",include_in_schema=False)
async def root():
    from fastapi.responses import FileResponse
    return FileResponse(STATIC_DIR/"index.html")

@app.get("/health",tags=["System"])
async def health():
    return {"status":"ok","project":"ScopeForge","version":app.version}

@app.get("/api/v1/ip/{address}",tags=["IP Intelligence"])
async def ip_lookup(address:str):
    try: return await lookup_public_ip(address)
    except InvalidIPAddress as exc: raise HTTPException(status_code=400,detail=str(exc)) from exc
    except LookupError as exc: raise HTTPException(status_code=502,detail=str(exc)) from exc
    except Exception as exc: raise HTTPException(status_code=502,detail="The IP lookup provider is currently unavailable.") from exc

@app.get("/api/v1/dns/{hostname}",tags=["Domain Intelligence"])
async def dns_lookup(hostname:str):
    try: return lookup_dns(hostname)
    except InvalidTarget as exc: raise HTTPException(status_code=400,detail=str(exc)) from exc
    except Exception as exc: raise HTTPException(status_code=502,detail="DNS lookup failed.") from exc

@app.get("/api/v1/reverse-dns/{address}",tags=["Network Intelligence"])
async def reverse_dns_lookup(address:str):
    try: return reverse_dns(address)
    except InvalidTarget as exc: raise HTTPException(status_code=400,detail=str(exc)) from exc

@app.get("/api/v1/tls/{hostname}",tags=["TLS Security"])
async def tls_lookup(hostname:str):
    try: return inspect_tls(hostname)
    except InvalidTarget as exc: raise HTTPException(status_code=400,detail=str(exc)) from exc
    except LookupError as exc: raise HTTPException(status_code=502,detail=str(exc)) from exc


@app.get("/api/v1/web/security-headers",tags=["Web Inspection"])
async def security_headers(url: str):
    try:
        _, status, headers = await fetch_public_page(url)
        result = inspect_security_headers(headers)
        result.update({"url": url, "http_status": status})
        return result
    except InvalidWebTarget as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except LookupError as exc:
        raise HTTPException(status_code=502, detail=str(exc)) from exc

@app.get("/api/v1/web/robots",tags=["Web Inspection"])
async def robots_inspection(url: str):
    try:
        return await inspect_robots_sitemap(url)
    except InvalidWebTarget as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except LookupError as exc:
        raise HTTPException(status_code=502, detail=str(exc)) from exc

@app.post("/api/v1/analyze/password",tags=["Local Analysis"])
async def password_analysis(payload:dict):
    try:
        password=payload.get("password","")
        if not isinstance(password,str): raise ValueError("Password must be text.")
        return analyze_password(password)
    except ValueError as exc: raise HTTPException(status_code=400,detail=str(exc)) from exc

@app.post("/api/v1/analyze/email-headers",tags=["Email Analysis"])
async def email_header_analysis(payload:dict):
    try:
        headers=payload.get("headers","")
        if not isinstance(headers,str): raise ValueError("Headers must be text.")
        return parse_email_headers(headers)
    except ValueError as exc: raise HTTPException(status_code=400,detail=str(exc)) from exc


@app.get("/api/v1/domain/registration/{domain}", tags=["Domain Intelligence"])
async def domain_registration(domain: str):
    try:
        return await lookup_domain_registration(domain)
    except InvalidDomain as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except LookupError as exc:
        raise HTTPException(status_code=502, detail=str(exc)) from exc


@app.get("/api/v1/web/metadata", tags=["Web Inspection"])
async def website_metadata(url: str):
    try:
        html, status, _ = await fetch_public_page(url)
        result = extract_website_metadata(html, url)
        result["http_status"] = status
        return result
    except InvalidWebTarget as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except LookupError as exc:
        raise HTTPException(status_code=502, detail=str(exc)) from exc


@app.post("/api/v1/analyze/file-metadata", tags=["Local Analysis"])
async def file_metadata(file: UploadFile = File(...)):
    data = await file.read(5 * 1024 * 1024 + 1)
    await file.close()
    try:
        return inspect_uploaded_file(file.filename or "uploaded-file", file.content_type, data)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@app.get("/api/v1/domain/email-security/{domain}", tags=["Email Domain Security"])
async def email_domain_security(domain: str, dkim_selector: str | None = None):
    try:
        return analyze_email_domain_security(domain, dkim_selector)
    except InvalidTarget as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except LookupError as exc:
        raise HTTPException(status_code=502, detail=str(exc)) from exc


@app.get("/api/v1/network/dns-propagation/{domain}", tags=["Network Intelligence"])
async def dns_propagation(domain: str):
    try:
        return await check_dns_propagation(domain)
    except InvalidTarget as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except LookupError as exc:
        raise HTTPException(status_code=502, detail=str(exc)) from exc


@app.get("/api/v1/network/subdomains/{domain}", tags=["Network Intelligence"])
async def passive_subdomains(domain: str):
    try:
        return await discover_passive_subdomains(domain)
    except InvalidTarget as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except LookupError as exc:
        raise HTTPException(status_code=502, detail=str(exc)) from exc


@app.get("/api/v1/network/certificate-expiry/{hostname}", tags=["TLS Security"])
async def certificate_expiry(hostname: str, warning_days: int = 30):
    try:
        return inspect_certificate_expiry(hostname, warning_days)
    except InvalidTarget as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except LookupError as exc:
        raise HTTPException(status_code=502, detail=str(exc)) from exc


@app.get("/api/v1/report/domain/{domain}", tags=["Security Reports"])
async def domain_security_report(domain: str):
    try:
        return await build_domain_security_report(domain)
    except InvalidTarget as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
