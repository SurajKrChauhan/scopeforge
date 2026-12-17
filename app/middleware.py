"""Privacy-conscious API rate limiting and request audit middleware."""
import asyncio
import json
import logging
import math
import time
import uuid
from collections import deque
from http.cookies import SimpleCookie
from urllib.parse import urlsplit

logger = logging.getLogger("scopeforge.audit")

from app.observability import (
    record_http_request,
    record_rate_limit_backend_error,
    record_rate_limit_rejection,
)


def parse_cors_origins(value: str | None) -> list[str]:
    """Parse explicit browser origins; wildcard CORS is forbidden."""
    origins = []
    for raw in (value or "").split(","):
        origin = raw.strip()
        if not origin:
            continue
        if "*" in origin:
            raise ValueError("SCOPEFORGE_CORS_ORIGINS must list explicit origins; wildcards are not allowed.")
        try:
            parsed = urlsplit(origin)
            valid = (
                parsed.scheme in {"http", "https"}
                and bool(parsed.hostname)
                and bool(parsed.netloc)
                and not parsed.username
                and not parsed.password
                and not parsed.path
                and not parsed.query
                and not parsed.fragment
                and parsed.netloc == parsed.netloc.lower()
            )
            _ = parsed.port
        except ValueError:
            valid = False
        if not valid:
            raise ValueError(f"Invalid CORS origin: {origin!r}. Use an origin such as https://app.example.com.")
        if origin not in origins:
            origins.append(origin)
    return origins


class RequestSizeLimitMiddleware:
    """Bound API request bodies before FastAPI parses JSON or multipart data.

    Upload requests get a small allowance for multipart framing; the file
    itself is separately capped at 5 MiB by the upload endpoint.
    """

    def __init__(self, app, json_limit: int = 1 * 1024 * 1024,
                 upload_limit: int = 5 * 1024 * 1024 + 64 * 1024):
        self.app = app
        self.json_limit = json_limit
        self.upload_limit = upload_limit

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http" or not scope.get("path", "").startswith("/api/"):
            await self.app(scope, receive, send)
            return

        is_upload = scope.get("path") == "/api/v1/analyze/file-metadata"
        limit = self.upload_limit if is_upload else self.json_limit
        headers = dict(scope.get("headers", []))
        try:
            declared_length = int(headers.get(b"content-length", b"0") or b"0")
        except (TypeError, ValueError):
            declared_length = 0

        async def reject():
            body = b'{"detail":"Request body is too large."}'
            await send({
                "type": "http.response.start",
                "status": 413,
                "headers": [
                    (b"content-type", b"application/json"),
                    (b"content-length", str(len(body)).encode("ascii")),
                ],
            })
            await send({"type": "http.response.body", "body": body})

        if declared_length > limit:
            await reject()
            return

        messages = []
        total = 0
        while True:
            message = await receive()
            if message["type"] == "http.disconnect":
                return
            if message["type"] != "http.request":
                continue
            total += len(message.get("body", b""))
            if total > limit:
                await reject()
                return
            messages.append(message)
            if not message.get("more_body", False):
                break

        index = 0

        async def replay_body():
            nonlocal index
            if index < len(messages):
                message = messages[index]
                index += 1
                return message
            return {"type": "http.request", "body": b"", "more_body": False}

        await self.app(scope, replay_body, send)


class RateLimitAuditMiddleware:
    """Apply a per-client sliding-window limit with optional shared Redis state.

    Without Redis, the limiter remains process-local. When Redis is configured,
    every API worker uses one atomic Redis sorted-set operation. Redis keys use
    an HMAC of the client address; raw addresses are never sent to Redis.
    """

    _REDIS_SCRIPT = """
    local clock = redis.call('TIME')
    local now = (tonumber(clock[1]) * 1000) + math.floor(tonumber(clock[2]) / 1000)
    local window = tonumber(ARGV[1])
    local maximum = tonumber(ARGV[2])
    redis.call('ZREMRANGEBYSCORE', KEYS[1], '-inf', now - window)
    local count = redis.call('ZCARD', KEYS[1])
    if count >= maximum then
        local oldest = redis.call('ZRANGE', KEYS[1], 0, 0, 'WITHSCORES')
        local retry = math.max(1, math.ceil((tonumber(oldest[2]) + window - now) / 1000))
        redis.call('PEXPIRE', KEYS[1], window)
        return {0, retry}
    end
    redis.call('ZADD', KEYS[1], now, ARGV[3])
    redis.call('PEXPIRE', KEYS[1], window)
    return {1, 0}
    """

    def __init__(self, app, requests: int = 60, window_seconds: int = 60,
                 redis_client=None, redis_url: str | None = None,
                 hash_secret: str | None = None):
        import os
        self.app = app
        self.requests = requests
        self.window_seconds = window_seconds
        self._hits = {}
        self._lock = asyncio.Lock()
        self._operations = 0
        configured_url = redis_url if redis_url is not None else os.environ.get("SCOPEFORGE_RATE_LIMIT_REDIS_URL", "").strip()
        self._hash_secret = hash_secret if hash_secret is not None else os.environ.get("SCOPEFORGE_RATE_LIMIT_HASH_SECRET", "")
        self._redis_client = redis_client
        self._redis_init_error = False
        if configured_url and self._redis_client is None:
            try:
                from redis.asyncio import Redis
                self._redis_client = Redis.from_url(
                    configured_url,
                    decode_responses=False,
                    socket_connect_timeout=2,
                    socket_timeout=2,
                    health_check_interval=30,
                )
            except Exception:
                # Do not expose a possibly credential-bearing URL in startup
                # diagnostics; requests will fail closed if validation is bypassed.
                self._redis_init_error = True

    async def _allowed(self, client_key: str, now: float, request_id: str | None = None) -> tuple[bool, int]:
        if self._redis_init_error:
            raise RuntimeError("Shared rate-limit backend could not be initialized.")
        if self._redis_client is not None:
            import hashlib
            import hmac
            if len(self._hash_secret) < 32:
                raise RuntimeError("Shared rate-limit key hashing is not configured.")
            digest = hmac.new(
                self._hash_secret.encode("utf-8"),
                client_key.encode("utf-8"),
                hashlib.sha256,
            ).hexdigest()
            result = await self._redis_client.eval(
                self._REDIS_SCRIPT,
                1,
                "scopeforge:rate-limit:" + digest,
                self.window_seconds * 1000,
                self.requests,
                request_id or uuid.uuid4().hex,
            )
            return bool(int(result[0])), int(result[1])

        async with self._lock:
            hits = self._hits.setdefault(client_key, deque())
            cutoff = now - self.window_seconds
            while hits and hits[0] <= cutoff:
                hits.popleft()

            if len(hits) >= self.requests:
                retry_after = max(1, math.ceil(self.window_seconds - (now - hits[0])))
                return False, retry_after

            hits.append(now)
            self._operations += 1
            if self._operations % 256 == 0:
                for key in list(self._hits):
                    entries = self._hits[key]
                    while entries and entries[0] <= cutoff:
                        entries.popleft()
                    if not entries:
                        self._hits.pop(key, None)
                if len(self._hits) > 10000:
                    for key in list(self._hits)[: len(self._hits) - 10000]:
                        self._hits.pop(key, None)
            return True, 0

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http" or not scope.get("path", "").startswith("/api/"):
            await self.app(scope, receive, send)
            return

        client = scope.get("client")
        client_key = str(client[0]) if client else "unknown"
        request_id = uuid.uuid4().hex
        try:
            allowed, retry_after = await self._allowed(client_key, time.monotonic(), request_id)
        except Exception:
            record_rate_limit_backend_error()
            record_http_request(scope.get("method", ""), 503, 0)
            # Never silently fall back to per-process state when a configured
            # shared limiter is unavailable; that would permit limit bypasses.
            body = b'{"detail":"Shared API rate limiting is temporarily unavailable.","request_id":"' + request_id.encode("ascii") + b'"}'
            await send({
                "type": "http.response.start",
                "status": 503,
                "headers": [
                    (b"content-type", b"application/json"),
                    (b"content-length", str(len(body)).encode("ascii")),
                    (b"x-request-id", request_id.encode("ascii")),
                    (b"retry-after", b"5"),
                ],
            })
            await send({"type": "http.response.body", "body": body})
            logger.error("api_rate_limit_backend_unavailable", extra={
                "event": "api_rate_limit_backend_unavailable",
                "request_id": request_id,
                "status_code": 503,
                "method": scope.get("method", ""),
            })
            return

        if not allowed:
            record_rate_limit_rejection()
            record_http_request(scope.get("method", ""), 429, 0)
            body = json.dumps({
                "detail": "API rate limit exceeded. Please wait before retrying.",
                "request_id": request_id,
            }).encode("utf-8")
            response = {
                "type": "http.response.start",
                "status": 429,
                "headers": [
                    (b"content-type", b"application/json"),
                    (b"content-length", str(len(body)).encode("ascii")),
                    (b"retry-after", str(retry_after).encode("ascii")),
                    (b"x-request-id", request_id.encode("ascii")),
                ],
            }
            await send(response)
            await send({"type": "http.response.body", "body": body})
            logger.info("api_request_rejected", extra={
                "event": "api_request_rejected",
                "request_id": request_id,
                "status_code": 429,
                "method": scope.get("method", ""),
            })
            return

        started = time.monotonic()
        status_code = 500

        async def audited_send(message):
            nonlocal status_code
            if message["type"] == "http.response.start":
                status_code = message["status"]
                headers = list(message.get("headers", []))
                headers.append((b"x-request-id", request_id.encode("ascii")))
                message = {**message, "headers": headers}
            await send(message)

        try:
            await self.app(scope, receive, audited_send)
        finally:
            duration = time.monotonic() - started
            record_http_request(scope.get("method", ""), status_code, duration)
            logger.info("api_request_complete", extra={
                "event": "api_request_complete",
                "request_id": request_id,
                "method": scope.get("method", ""),
                "status_code": status_code,
                "duration_ms": round(duration * 1000, 2),
            })

class ApiTokenMiddleware:
    """Require an account session for tools, with an optional operator token.

    Registration and login are public entry points. Account bearer sessions
    identify an owner; the optional operator token is deliberately not a user.
    """

    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        path = scope.get("path", "")
        if (
            scope["type"] != "http"
            or not path.startswith("/api/")
            or path.startswith("/api/v1/auth/register")
            or path.startswith("/api/v1/auth/login")
            or path.startswith("/api/v1/auth/password-reset/request")
            or path.startswith("/api/v1/auth/password-reset/confirm")
            or path.startswith("/api/v1/auth/email-verification/request")
            or path.startswith("/api/v1/auth/email-verification/confirm")
        ):
            await self.app(scope, receive, send)
            return

        import hmac
        import os
        from app import database

        headers = dict(scope.get("headers", []))
        authorization = headers.get(b"authorization", b"").decode("latin-1")
        scheme, _, supplied = authorization.partition(" ")
        supplied = supplied.strip() if scheme.lower() == "bearer" else ""
        database.initialize_database()
        user = database.get_user_for_token(supplied) if supplied else None
        session_token = supplied if user else ""

        if not user and not supplied:
            cookie_header = headers.get(b"cookie", b"").decode("latin-1")
            cookies = SimpleCookie()
            try:
                cookies.load(cookie_header)
            except Exception:
                cookies = SimpleCookie()
            session_cookie = cookies.get("scopeforge_session")
            csrf_cookie = cookies.get("scopeforge_csrf")
            if session_cookie and csrf_cookie:
                candidate_session = session_cookie.value
                candidate_csrf = csrf_cookie.value
                user = database.get_user_for_cookie(candidate_session, candidate_csrf)
                if user:
                    session_token = candidate_session
                    if scope.get("method", "GET").upper() in {"POST", "PUT", "PATCH", "DELETE"}:
                        csrf_header = headers.get(b"x-csrf-token", b"").decode("latin-1")
                        origin = headers.get(b"origin", b"").decode("latin-1")
                        host = headers.get(b"host", b"").decode("latin-1")
                        try:
                            parsed_origin = urlsplit(origin)
                            origin_is_same = (
                                parsed_origin.scheme in {"http", "https"}
                                and parsed_origin.netloc.lower() == host.lower()
                                and not parsed_origin.username
                                and not parsed_origin.password
                            )
                        except ValueError:
                            origin_is_same = False
                        csrf_matches = (
                            bool(csrf_header)
                            and hmac.compare_digest(csrf_header, candidate_csrf)
                        )
                        if not origin_is_same or not csrf_matches:
                            body = b'{"detail":"CSRF validation failed. Refresh the page and try again."}'
                            await send({
                                "type": "http.response.start",
                                "status": 403,
                                "headers": [
                                    (b"content-type", b"application/json"),
                                    (b"content-length", str(len(body)).encode("ascii")),
                                ],
                            })
                            await send({"type": "http.response.body", "body": body})
                            return

        if user:
            scope.setdefault("state", {})["user"] = user
            if session_token:
                scope.setdefault("state", {})["session_token"] = session_token
            status_code = 500

            async def capture_status(message):
                nonlocal status_code
                if message["type"] == "http.response.start":
                    status_code = message["status"]
                await send(message)

            try:
                await self.app(scope, receive, capture_status)
            finally:
                if not path.startswith("/api/v1/auth/") and not path.startswith("/api/v1/history"):
                    tool_prefixes = (
                        ("/api/v1/ip/", "Public IP Intelligence"),
                        ("/api/v1/dns/", "DNS Records"),
                        ("/api/v1/reverse-dns/", "Reverse DNS"),
                        ("/api/v1/tls/", "TLS Certificate Inspector"),
                        ("/api/v1/analyze/password", "Password Strength"),
                        ("/api/v1/analyze/email-headers", "Email Header Parser"),
                        ("/api/v1/analyze/file-metadata", "File Metadata"),
                        ("/api/v1/web/security-headers", "HTTP Security Headers"),
                        ("/api/v1/web/robots", "Robots.txt Inspector"),
                        ("/api/v1/web/metadata", "Website Metadata"),
                        ("/api/v1/domain/registration/", "Domain Registration"),
                        ("/api/v1/domain/email-security/", "Email Domain Security"),
                        ("/api/v1/network/dns-propagation/", "DNS Propagation Check"),
                        ("/api/v1/network/subdomains/", "Passive Subdomain Discovery"),
                        ("/api/v1/network/certificate-expiry/", "Certificate Expiry"),
                        ("/api/v1/report/domain/", "Domain Security Report"),
                    )
                    tool = next((name for prefix, name in tool_prefixes if path.startswith(prefix)), None)
                    if tool:
                        database.add_activity(user["id"], tool, "success" if status_code < 400 else "error")
            return

        expected = os.environ.get("SCOPEFORGE_API_TOKEN", "").strip()
        if expected and len(expected) < 32:
            body = b'{"detail":"Server API token configuration is invalid."}'
            await send({
                "type": "http.response.start",
                "status": 503,
                "headers": [
                    (b"content-type", b"application/json"),
                    (b"content-length", str(len(body)).encode("ascii")),
                ],
            })
            await send({"type": "http.response.body", "body": body})
            return

        if expected and supplied and hmac.compare_digest(supplied, expected):
            scope.setdefault("state", {})["user"] = None
            await self.app(scope, receive, send)
            return

        body = b'{"detail":"A valid account session is required. Sign in to continue."}'
        await send({
            "type": "http.response.start",
            "status": 401,
            "headers": [
                (b"content-type", b"application/json"),
                (b"content-length", str(len(body)).encode("ascii")),
                (b"www-authenticate", b"Bearer"),
            ],
        })
        await send({"type": "http.response.body", "body": body})


class SecurityHeadersMiddleware:
    """Apply browser security headers and prevent caching of authentication responses."""

    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        path = scope.get("path", "")
        is_auth_api = path.startswith("/api/v1/auth/")
        headers_to_add = [
            (b"x-content-type-options", b"nosniff"),
            (b"x-frame-options", b"DENY"),
            (b"referrer-policy", b"strict-origin-when-cross-origin"),
            (b"permissions-policy", b"camera=(), microphone=(), geolocation=()"),
            (b"cross-origin-opener-policy", b"same-origin"),
            (b"content-security-policy",
             b"default-src 'self'; base-uri 'self'; object-src 'none'; "
             b"frame-ancestors 'none'; form-action 'self'; "
             b"script-src 'self'; style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; "
             b"font-src 'self' https://fonts.gstatic.com data:; "
             b"img-src 'self' data:; connect-src 'self'"),
        ]
        if is_auth_api:
            headers_to_add.extend([
                (b"cache-control", b"no-store"),
                (b"pragma", b"no-cache"),
            ])
        if scope.get("scheme") == "https":
            headers_to_add.append(
                (b"strict-transport-security", b"max-age=31536000")
            )

        async def secure_send(message):
            if message["type"] == "http.response.start":
                existing = {key.lower() for key, _ in message.get("headers", [])}
                additions = [(key, value) for key, value in headers_to_add if key not in existing]
                message = {**message, "headers": list(message.get("headers", [])) + additions}
            await send(message)

        await self.app(scope, receive, secure_send)
