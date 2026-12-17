"""ScopeForge FastAPI application."""
from fastapi import FastAPI, HTTPException, UploadFile, File, Header, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import RedirectResponse, Response
from fastapi.staticfiles import StaticFiles
from pathlib import Path
import os
import hmac
from urllib.parse import quote, urlsplit

from app.modules.ip_intelligence import InvalidIPAddress, lookup_public_ip, provider_service
from app.modules.domain_intelligence import InvalidTarget, lookup_dns, reverse_dns, inspect_tls
from app.modules.local_analysis import analyze_password, parse_email_headers
from app.modules.web_inspection import InvalidTarget as InvalidWebTarget, inspect_security_headers, inspect_robots_sitemap, fetch_public_page
from app.modules.rdap_intelligence import InvalidDomain, lookup_domain_registration
from app.modules.metadata_analysis import extract_website_metadata, inspect_uploaded_file
from app.modules.email_domain_security import analyze_email_domain_security
from app.modules.network_intelligence import check_dns_propagation, discover_passive_subdomains, inspect_certificate_expiry
from app.modules.domain_security_report import build_domain_security_report
from app.middleware import RateLimitAuditMiddleware, ApiTokenMiddleware, SecurityHeadersMiddleware, RequestSizeLimitMiddleware, parse_cors_origins
from app import database
from app.login_security import LoginAttemptLimiter
from app.email_delivery import EmailDeliveryError, send_password_reset_email, send_email_verification
from app.version import __version__
from app.configuration import validate_configuration_or_raise
from app.observability import render_metrics, update_provider_metrics

API_TAGS = [
    {"name": "System", "description": "Public health and service-readiness information."},
    {"name": "Account", "description": "Registration, sign-in, profile, password and session management. Cookie-authenticated unsafe requests require CSRF protection."},
    {"name": "Account Verification", "description": "One-time email-verification request and confirmation flows."},
    {"name": "Account Recovery", "description": "Password-reset requests and one-time reset confirmation. Requests intentionally avoid account enumeration."},
    {"name": "Account Privacy", "description": "Export account metadata or permanently delete the authenticated account."},
    {"name": "Provider Operations", "description": "Authenticated, read-only provider health and cache metrics; no secrets are returned."},
    {"name": "IP Intelligence", "description": "Public IP intelligence. Private, reserved and otherwise non-global addresses are rejected."},
    {"name": "Domain Intelligence", "description": "DNS records and public domain-registration information."},
    {"name": "Network Intelligence", "description": "Reverse DNS, passive DNS-resolver comparison and certificate-transparency observations."},
    {"name": "TLS Security", "description": "Read-only TLS certificate inspection and point-in-time expiry information."},
    {"name": "Web Inspection", "description": "Constrained public HTTPS inspection. Private destinations and redirects are rejected."},
    {"name": "Local Analysis", "description": "Local password-strength and uploaded-file metadata analysis; uploaded contents are not persisted."},
    {"name": "Email Analysis", "description": "Offline parsing of supplied email headers; do not submit sensitive message contents to an untrusted server."},
    {"name": "Email Domain Security", "description": "Passive DNS posture checks for SPF, DMARC, MX, CAA and an optional DKIM selector."},
    {"name": "Security Reports", "description": "Combined read-only domain posture report with partial-result handling."},
]
app = FastAPI(
    title="ScopeForge API",
    description=(
        "Ethical OSINT and reconnaissance toolkit API for public, consent-based data. "
        "Tool routes require an account session unless the optional operator bearer token "
        "is configured. Cookie-authenticated state-changing requests require the session "
        "CSRF token and a same-origin Origin header. API responses include X-Request-ID; "
        "the default API rate limit is 60 requests per client per minute."
    ),
    version=__version__,
    openapi_tags=API_TAGS,
    contact={"name": "ScopeForge maintainers", "url": "https://github.com/SurajKrChauhan/scopeforge"},
    license_info={"name": "Apache-2.0", "url": "https://www.apache.org/licenses/LICENSE-2.0"},
)
@app.on_event("startup")
def validate_startup_configuration():
    """Reject unsafe deployment settings before serving application traffic."""
    import logging
    for warning in validate_configuration_or_raise():
        logging.getLogger("scopeforge.configuration").warning(warning)


login_limiter = LoginAttemptLimiter(attempts=5, window_seconds=900)
password_reset_limiter = LoginAttemptLimiter(attempts=3, window_seconds=900)
email_verification_limiter = LoginAttemptLimiter(attempts=3, window_seconds=900)
app.add_middleware(ApiTokenMiddleware)
app.add_middleware(RequestSizeLimitMiddleware)
app.add_middleware(RateLimitAuditMiddleware, requests=60, window_seconds=60)

# Cross-origin browser access is disabled by default. Only explicit trusted
# frontend origins are accepted; wildcard origins are rejected.
cors_origins = parse_cors_origins(os.environ.get("SCOPEFORGE_CORS_ORIGINS", ""))
if cors_origins:
    app.add_middleware(
        CORSMiddleware,
        allow_origins=cors_origins,
        allow_credentials=True,
        allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
        allow_headers=["Authorization", "Content-Type", "X-CSRF-Token"],
        max_age=600,
    )
# Keep security headers outermost so CORS preflight responses receive them too.
app.add_middleware(SecurityHeadersMiddleware)
STATIC_DIR=Path(__file__).parent/"static"
app.mount("/static",StaticFiles(directory=STATIC_DIR),name="static")

@app.get("/",include_in_schema=False)
async def root():
    from fastapi.responses import FileResponse
    return FileResponse(STATIC_DIR/"index.html")

@app.get("/metrics", include_in_schema=False)
async def prometheus_metrics(request: Request):
    """Expose low-cardinality Prometheus metrics only with an explicit scrape token."""
    expected = os.environ.get("SCOPEFORGE_METRICS_TOKEN", "").strip()
    if not expected:
        raise HTTPException(status_code=404, detail="Not found.")
    scheme, separator, supplied = request.headers.get("authorization", "").partition(" ")
    if (
        scheme.lower() != "bearer"
        or not separator
        or not hmac.compare_digest(supplied.strip(), expected)
    ):
        raise HTTPException(status_code=404, detail="Not found.")
    update_provider_metrics(provider_service.dashboard_status())
    payload, media_type = render_metrics()
    return Response(content=payload, media_type=media_type)


@app.get("/health",tags=["System"])
async def health():
    return {"status":"ok","project":"ScopeForge","version":app.version,"providers":provider_service.health_status()}


@app.get("/health/ready", tags=["System"])
async def readiness():
    """Readiness probe: verify the persistent account database is reachable."""
    try:
        database.initialize_database()
    except Exception:
        # Keep internal paths, driver messages and deployment details out of
        # the public health response; operators can correlate via server logs.
        raise HTTPException(status_code=503, detail="Persistent storage is unavailable.")
    return {"status": "ready", "project": "ScopeForge", "checks": {"database": "ok"}}


@app.get("/api/v1/providers/status", tags=["Provider Operations"])
async def provider_status():
    """Authenticated provider dashboard snapshot; operational metadata only."""
    return provider_service.dashboard_status()


def _bearer_token(authorization: str | None) -> str:
    scheme, separator, token = (authorization or "").partition(" ")
    if scheme.lower() != "bearer" or not separator or not token.strip():
        raise HTTPException(status_code=401, detail="A valid account bearer token is required.")
    return token.strip()


def _session_token(request: Request, authorization: str | None = None) -> str:
    cookie_token = getattr(request.state, "session_token", "")
    return cookie_token or _bearer_token(authorization)


def _session_cookie_secure(request: Request) -> bool:
    """Set Secure for HTTPS requests and HTTPS public deployments."""
    public_url = os.environ.get("SCOPEFORGE_PUBLIC_URL", "").strip()
    try:
        public_https = urlsplit(public_url).scheme.lower() == "https"
    except ValueError:
        public_https = False
    force_secure = os.environ.get("SCOPEFORGE_COOKIE_SECURE", "").strip().lower() in {"1", "true", "yes", "on"}
    return request.url.scheme.lower() == "https" or public_https or force_secure


def _set_account_session_cookies(response: Response, request: Request, session: dict) -> None:
    secure = _session_cookie_secure(request)
    max_age = int(session.get("expires_in", 7 * 86400))
    response.set_cookie(
        "scopeforge_session", session["access_token"], max_age=max_age,
        httponly=True, secure=secure, samesite="strict", path="/",
    )
    response.set_cookie(
        "scopeforge_csrf", session["csrf_token"], max_age=max_age,
        httponly=False, secure=secure, samesite="strict", path="/",
    )


def _clear_account_session_cookies(response: Response, request: Request) -> None:
    secure = _session_cookie_secure(request)
    response.delete_cookie("scopeforge_session", path="/", secure=secure, httponly=True, samesite="strict")
    response.delete_cookie("scopeforge_csrf", path="/", secure=secure, httponly=False, samesite="strict")



@app.post("/api/v1/auth/register", status_code=201, tags=["Account"])
async def register_account(payload: dict):
    database.initialize_database()
    username = payload.get("username", "")
    email = payload.get("email", "")
    password = payload.get("password", "")
    if not all(isinstance(value, str) for value in (username, email, password)):
        raise HTTPException(status_code=400, detail="Username, email and password must be text.")
    try:
        user = database.create_user(username, email, password)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    verification = database.create_email_verification(user["id"])
    if verification:
        recipient, raw_token = verification
        base_url = os.environ.get("SCOPEFORGE_PUBLIC_URL", "http://localhost:8000").strip().rstrip("/")
        parsed = urlsplit(base_url)
        safe_url = (
            parsed.scheme == "https"
            or (parsed.scheme == "http" and parsed.hostname in {"localhost", "127.0.0.1"})
        )
        if parsed.scheme in {"https", "http"} and parsed.netloc and not parsed.username and not parsed.password and safe_url:
            verify_url = base_url + "/#verify_token=" + quote(raw_token, safe="")
            try:
                send_email_verification(recipient, verify_url)
            except EmailDeliveryError:
                pass
    return {"status": "verification_required",
            "user": {"username": user["username"], "email": user["email"]},
            "message": "Account created. If email delivery is configured, check your inbox for a verification link. You must verify before signing in."}


@app.post("/api/v1/auth/email-verification/request", tags=["Account Verification"])
async def request_email_verification(payload: dict, request: Request):
    database.initialize_database()
    client_key = request.client.host if request.client else "unknown"
    retry_after = email_verification_limiter.retry_after(client_key)
    if retry_after:
        raise HTTPException(status_code=429, detail="Too many verification requests. Please wait.",
                            headers={"Retry-After": str(retry_after)})
    email = payload.get("email", "")
    if not isinstance(email, str):
        raise HTTPException(status_code=400, detail="Email must be text.")
    email_verification_limiter.record_failure(client_key)
    verification = database.create_email_verification_for_email(email)
    if verification:
        recipient, raw_token = verification
        base_url = os.environ.get("SCOPEFORGE_PUBLIC_URL", "http://localhost:8000").strip().rstrip("/")
        parsed = urlsplit(base_url)
        safe_url = (parsed.scheme == "https" or
                    (parsed.scheme == "http" and parsed.hostname in {"localhost", "127.0.0.1"}))
        if parsed.scheme in {"https", "http"} and parsed.netloc and not parsed.username and not parsed.password and safe_url:
            verify_url = base_url + "/#verify_token=" + quote(raw_token, safe="")
            try:
                send_email_verification(recipient, verify_url)
            except EmailDeliveryError:
                pass
    return {"status": "if_unverified",
            "message": "If the account exists and needs verification, an email will be sent."}


@app.post("/api/v1/auth/email-verification/confirm", tags=["Account Verification"])
async def confirm_email_verification(payload: dict):
    database.initialize_database()
    token = payload.get("token", "")
    if not isinstance(token, str):
        raise HTTPException(status_code=400, detail="Verification token must be text.")
    if not database.consume_email_verification(token):
        raise HTTPException(status_code=400, detail="Verification link is invalid, expired or already used.")
    return {"status": "email_verified", "message": "Email verified. You can now sign in."}

@app.post("/api/v1/auth/login", tags=["Account"])
async def login_account(payload: dict, request: Request, response: Response):
    database.initialize_database()
    client = request.client
    client_key = client.host if client else "unknown"
    retry_after = login_limiter.retry_after(client_key)
    if retry_after:
        raise HTTPException(
            status_code=429,
            detail="Too many sign-in attempts. Please wait before trying again.",
            headers={"Retry-After": str(retry_after)},
        )
    identity = payload.get("identity", "")
    password = payload.get("password", "")
    if not isinstance(identity, str) or not isinstance(password, str):
        raise HTTPException(status_code=400, detail="Identity and password must be text.")
    user = database.authenticate_user(identity, password)
    if not user:
        login_limiter.record_failure(client_key)
        raise HTTPException(status_code=401, detail="Invalid username/email or password.")
    if not user["email_verified"]:
        raise HTTPException(status_code=403, detail="Verify your email address before signing in.")
    login_limiter.reset(client_key)
    session = database.create_session(user["id"])
    _set_account_session_cookies(response, request, session)
    session.pop("csrf_token", None)
    return {"user": user, **session}

@app.post("/api/v1/auth/password-reset/request", tags=["Account Recovery"])
async def request_password_reset(payload: dict, request: Request):
    """Send a reset link without revealing whether an email address is registered."""
    database.initialize_database()
    client = request.client
    client_key = client.host if client else "unknown"
    retry_after = password_reset_limiter.retry_after(client_key)
    if retry_after:
        raise HTTPException(
            status_code=429,
            detail="Too many recovery requests. Please wait before trying again.",
            headers={"Retry-After": str(retry_after)},
        )
    email = payload.get("email", "")
    if not isinstance(email, str):
        raise HTTPException(status_code=400, detail="Email must be text.")
    password_reset_limiter.record_failure(client_key)
    reset = database.create_password_reset(email)
    if reset:
        recipient, raw_token = reset
        base_url = os.environ.get("SCOPEFORGE_PUBLIC_URL", "http://localhost:8000").strip().rstrip("/")
        parsed = urlsplit(base_url)
        safe_url = (
            parsed.scheme == "https"
            or (parsed.scheme == "http" and parsed.hostname in {"localhost", "127.0.0.1"})
        )
        if parsed.scheme in {"https", "http"} and parsed.netloc and not parsed.username and not parsed.password and safe_url:
            reset_url = base_url + "/#reset_token=" + quote(raw_token, safe="")
            try:
                send_password_reset_email(recipient, reset_url)
            except EmailDeliveryError:
                # Keep the response generic to avoid exposing account existence.
                pass
    return {
        "status": "if_registered",
        "message": "If an account exists for that email and email delivery is configured, a reset link will be sent.",
    }


@app.post("/api/v1/auth/password-reset/confirm", tags=["Account Recovery"])
async def confirm_password_reset(payload: dict):
    database.initialize_database()
    token = payload.get("token", "")
    new_password = payload.get("new_password", "")
    if not isinstance(token, str) or not isinstance(new_password, str):
        raise HTTPException(status_code=400, detail="Reset token and new password must be text.")
    try:
        completed = database.consume_password_reset(token, new_password)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    if not completed:
        raise HTTPException(status_code=400, detail="Reset link is invalid, expired or already used.")
    return {"status": "password_reset", "message": "Password updated. Please sign in again."}

@app.get("/api/v1/auth/me", tags=["Account"])
async def current_account(request: Request, authorization: str | None = Header(default=None)):
    database.initialize_database()
    user = getattr(request.state, "user", None)
    if not user and authorization:
        user = database.get_user_for_token(_bearer_token(authorization))
    if not user:
        raise HTTPException(status_code=401, detail="Account session is invalid or expired.")
    return {"user": user}


@app.get("/api/v1/auth/export", tags=["Account Privacy"])
async def export_current_account(request: Request):
    """Download the authenticated account profile and privacy-safe activity history."""
    database.initialize_database()
    user = _account_user(request)
    exported = database.export_account_data(user["id"])
    if not exported:
        raise HTTPException(status_code=404, detail="Account not found.")
    return {"project": "ScopeForge", "exported_at": database._utc_now().isoformat(), **exported}


@app.delete("/api/v1/auth/account", tags=["Account Privacy"])
async def delete_current_account(payload: dict, request: Request, response: Response):
    """Permanently delete the authenticated account after confirming its password."""
    database.initialize_database()
    user = _account_user(request)
    password = payload.get("current_password", "")
    if not isinstance(password, str):
        raise HTTPException(status_code=400, detail="Current password must be text.")
    if not database.delete_account(user["id"], password):
        raise HTTPException(status_code=401, detail="Current password is incorrect.")
    _clear_account_session_cookies(response, request)
    return {"status": "account_deleted", "message": "Account and associated activity data were permanently deleted."}


@app.post("/api/v1/auth/logout", tags=["Account"])
async def logout_account(request: Request, response: Response, authorization: str | None = Header(default=None)):
    database.initialize_database()
    token = _session_token(request, authorization)
    if not database.revoke_session(token):
        raise HTTPException(status_code=401, detail="Account session is invalid or already revoked.")
    _clear_account_session_cookies(response, request)
    return {"status": "logged_out"}


@app.post("/api/v1/auth/change-password", tags=["Account"])
async def change_account_password(payload: dict, request: Request, response: Response):
    database.initialize_database()
    user = _account_user(request)
    current_password = payload.get("current_password", "")
    new_password = payload.get("new_password", "")
    if not isinstance(current_password, str) or not isinstance(new_password, str):
        raise HTTPException(status_code=400, detail="Current and new passwords must be text.")
    try:
        changed = database.change_password(user["id"], current_password, new_password)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    if not changed:
        raise HTTPException(status_code=401, detail="Current password is incorrect.")
    session = database.create_session(user["id"])
    _set_account_session_cookies(response, request, session)
    session.pop("csrf_token", None)
    return {"status": "password_changed", **session}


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
    try:
        data = await file.read(5 * 1024 * 1024 + 1)
    finally:
        await file.close()
    if len(data) > 5 * 1024 * 1024:
        raise HTTPException(status_code=413, detail="Files must be 5 MB or smaller.")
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


def _account_user(request: Request) -> dict:
    user = getattr(request.state, "user", None)
    if not user:
        raise HTTPException(status_code=401, detail="Sign in with an account to access personal activity history.")
    return user


@app.get("/api/v1/auth/sessions", tags=["Account"])
async def get_account_sessions(request: Request, authorization: str | None = Header(default=None)):
    database.initialize_database()
    user = _account_user(request)
    token = _session_token(request, authorization)
    return {"items": database.list_sessions(user["id"], token)}


@app.delete("/api/v1/auth/sessions/{session_id}", tags=["Account"])
async def revoke_account_session(session_id: int, request: Request):
    database.initialize_database()
    user = _account_user(request)
    if not database.revoke_session_by_id(user["id"], session_id):
        raise HTTPException(status_code=404, detail="Active session not found for this account.")
    return {"revoked": True}


@app.post("/api/v1/auth/sessions/revoke-others", tags=["Account"])
async def revoke_other_account_sessions(request: Request, authorization: str | None = Header(default=None)):
    database.initialize_database()
    user = _account_user(request)
    token = _session_token(request, authorization)
    return {"revoked": database.revoke_other_sessions(user["id"], token)}

@app.get("/api/v1/history", tags=["Account"])
async def get_account_history(request: Request, limit: int = 50):
    database.initialize_database()
    user = _account_user(request)
    return {"items": database.list_activity(user["id"], limit)}


@app.delete("/api/v1/history/{activity_id}", tags=["Account"])
async def delete_account_history_item(activity_id: int, request: Request):
    database.initialize_database()
    user = _account_user(request)
    if not database.delete_activity(user["id"], activity_id):
        raise HTTPException(status_code=404, detail="Activity item not found.")
    return {"deleted": True}


@app.delete("/api/v1/history", tags=["Account"])
async def clear_account_history(request: Request):
    database.initialize_database()
    user = _account_user(request)
    return {"deleted": database.clear_activity(user["id"])}
