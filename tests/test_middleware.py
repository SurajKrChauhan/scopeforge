"""Tests for API throttling and privacy-safe request audit middleware."""
import asyncio

from app.middleware import RateLimitAuditMiddleware


async def _ok_app(scope, receive, send):
    await send({"type": "http.response.start", "status": 200, "headers": []})
    await send({"type": "http.response.body", "body": b'{"ok":true}'})


async def _request(middleware, client=("203.0.113.10", 1234), path="/api/v1/demo"):
    sent = []

    async def receive():
        return {"type": "http.request", "body": b"", "more_body": False}

    async def send(message):
        sent.append(message)

    scope = {
        "type": "http",
        "asgi": {"version": "3.0"},
        "http_version": "1.1",
        "method": "GET",
        "scheme": "http",
        "path": path,
        "raw_path": path.encode(),
        "query_string": b"",
        "headers": [],
        "client": client,
        "server": ("testserver", 80),
    }
    await middleware(scope, receive, send)
    return sent


def test_api_rate_limit_returns_429_and_retry_after():
    async def scenario():
        middleware = RateLimitAuditMiddleware(_ok_app, requests=1, window_seconds=60)
        first = await _request(middleware)
        second = await _request(middleware)
        assert first[0]["status"] == 200
        assert second[0]["status"] == 429
        headers = dict(second[0]["headers"])
        assert b"retry-after" in headers
        assert b"x-request-id" in headers
        assert b"rate limit exceeded" in second[1]["body"].lower()

    asyncio.run(scenario())


def test_rate_limit_is_per_client():
    async def scenario():
        middleware = RateLimitAuditMiddleware(_ok_app, requests=1, window_seconds=60)
        first = await _request(middleware, client=("203.0.113.10", 1000))
        second = await _request(middleware, client=("203.0.113.11", 1000))
        assert first[0]["status"] == second[0]["status"] == 200

    asyncio.run(scenario())


def test_non_api_routes_are_not_rate_limited():
    async def scenario():
        middleware = RateLimitAuditMiddleware(_ok_app, requests=1, window_seconds=60)
        first = await _request(middleware, path="/health")
        second = await _request(middleware, path="/health")
        assert first[0]["status"] == second[0]["status"] == 200

    asyncio.run(scenario())


def test_tool_api_requires_account_session_without_operator_token(monkeypatch, tmp_path):
    from app import database
    from app.middleware import ApiTokenMiddleware

    async def scenario():
        monkeypatch.delenv("SCOPEFORGE_API_TOKEN", raising=False)
        monkeypatch.setenv("SCOPEFORGE_DATABASE_PATH", str(tmp_path / "middleware.sqlite3"))
        database.initialize_database()
        middleware = ApiTokenMiddleware(_ok_app)
        response = await _request(middleware)
        assert response[0]["status"] == 401

    asyncio.run(scenario())


def test_api_token_rejects_missing_or_invalid_bearer(monkeypatch, tmp_path):
    from app.middleware import ApiTokenMiddleware

    async def scenario():
        monkeypatch.setenv("SCOPEFORGE_API_TOKEN", "scopeforge-test-token-32-chars-minimum")
        monkeypatch.setenv("SCOPEFORGE_DATABASE_PATH", str(tmp_path / "middleware.sqlite3"))
        from app import database
        database.initialize_database()
        middleware = ApiTokenMiddleware(_ok_app)
        missing = await _request(middleware)
        invalid = await _request_with_headers(
            middleware, [(b"authorization", b"Bearer wrong-token")]
        )
        assert missing[0]["status"] == 401
        assert invalid[0]["status"] == 401
        assert dict(missing[0]["headers"])[b"www-authenticate"] == b"Bearer"

    asyncio.run(scenario())


def test_api_token_accepts_matching_bearer(monkeypatch, tmp_path):
    from app.middleware import ApiTokenMiddleware

    async def scenario():
        token = "scopeforge-test-token-32-chars-minimum"
        monkeypatch.setenv("SCOPEFORGE_API_TOKEN", token)
        monkeypatch.setenv("SCOPEFORGE_DATABASE_PATH", str(tmp_path / "middleware.sqlite3"))
        from app import database
        database.initialize_database()
        middleware = ApiTokenMiddleware(_ok_app)
        response = await _request_with_headers(
            middleware, [(b"authorization", ("Bearer " + token).encode())]
        )
        assert response[0]["status"] == 200

    asyncio.run(scenario())


async def _request_with_headers(middleware, headers, client=("203.0.113.10", 1234), path="/api/v1/demo"):
    sent = []

    async def receive():
        return {"type": "http.request", "body": b"", "more_body": False}

    async def send(message):
        sent.append(message)

    scope = {
        "type": "http",
        "asgi": {"version": "3.0"},
        "http_version": "1.1",
        "method": "GET",
        "scheme": "http",
        "path": path,
        "raw_path": path.encode(),
        "query_string": b"",
        "headers": headers,
        "client": client,
        "server": ("testserver", 80),
    }
    await middleware(scope, receive, send)
    return sent

def test_api_token_rejects_weak_server_configuration(monkeypatch):
    from app.middleware import ApiTokenMiddleware

    async def scenario():
        monkeypatch.setenv("SCOPEFORGE_API_TOKEN", "too-short")
        response = await _request(ApiTokenMiddleware(_ok_app))
        assert response[0]["status"] == 503

    asyncio.run(scenario())




def test_security_headers_and_auth_responses_are_not_cached():
    from app.middleware import SecurityHeadersMiddleware

    async def scenario():
        middleware = SecurityHeadersMiddleware(_ok_app)
        response = await _request(middleware, path="/api/v1/auth/login")
        headers = dict(response[0]["headers"])
        assert headers[b"x-content-type-options"] == b"nosniff"
        assert headers[b"x-frame-options"] == b"DENY"
        assert b"frame-ancestors 'none'" in headers[b"content-security-policy"]
        assert headers[b"cache-control"] == b"no-store"
        assert headers[b"pragma"] == b"no-cache"

        public = await _request(middleware, path="/api/v1/ip/8.8.8.8")
        public_headers = dict(public[0]["headers"])
        assert b"cache-control" not in public_headers

    asyncio.run(scenario())


def test_security_headers_add_hsts_only_for_https():
    from app.middleware import SecurityHeadersMiddleware

    async def scenario():
        middleware = SecurityHeadersMiddleware(_ok_app)
        sent = []

        async def receive():
            return {"type": "http.request", "body": b"", "more_body": False}

        async def send(message):
            sent.append(message)

        scope = {
            "type": "http", "asgi": {"version": "3.0"}, "http_version": "1.1",
            "method": "GET", "scheme": "https", "path": "/", "raw_path": b"/",
            "query_string": b"", "headers": [], "client": ("203.0.113.10", 1234),
            "server": ("example.test", 443),
        }
        await middleware(scope, receive, send)
        headers = dict(sent[0]["headers"])
        assert headers[b"strict-transport-security"] == b"max-age=31536000"

    asyncio.run(scenario())

class _SharedRedisFake:
    def __init__(self):
        self.entries = {}
        self.last_key = None

    async def eval(self, script, key_count, key, window_ms, maximum, member):
        self.last_key = key
        entries = self.entries.setdefault(key, [])
        if len(entries) >= int(maximum):
            return [0, 1]
        entries.append(member)
        return [1, 0]


class _UnavailableRedisFake:
    async def eval(self, *args):
        raise ConnectionError("private backend detail must not reach the response")


def test_shared_redis_limiter_coordinates_independent_workers_and_hashes_client():
    async def scenario():
        backend = _SharedRedisFake()
        secret = "rate-limit-hash-secret-with-more-than-32-characters"
        first_worker = RateLimitAuditMiddleware(
            _ok_app, requests=1, window_seconds=60,
            redis_client=backend, hash_secret=secret,
        )
        second_worker = RateLimitAuditMiddleware(
            _ok_app, requests=1, window_seconds=60,
            redis_client=backend, hash_secret=secret,
        )
        first = await _request(first_worker, client=("203.0.113.10", 1000))
        second = await _request(second_worker, client=("203.0.113.10", 2000))
        assert first[0]["status"] == 200
        assert second[0]["status"] == 429
        assert "203.0.113.10" not in backend.last_key
        assert backend.last_key.startswith("scopeforge:rate-limit:")

    asyncio.run(scenario())


def test_shared_redis_failure_fails_closed_without_leaking_backend_error():
    async def scenario():
        middleware = RateLimitAuditMiddleware(
            _ok_app, redis_client=_UnavailableRedisFake(),
            hash_secret="rate-limit-hash-secret-with-more-than-32-characters",
        )
        response = await _request(middleware)
        assert response[0]["status"] == 503
        headers = dict(response[0]["headers"])
        assert headers[b"retry-after"] == b"5"
        assert b"private backend detail" not in response[1]["body"]
        assert b"x-request-id" in headers

    asyncio.run(scenario())


def test_shared_redis_requires_a_hash_secret_and_fails_closed():
    async def scenario():
        middleware = RateLimitAuditMiddleware(_ok_app, redis_client=_SharedRedisFake(), hash_secret="")
        response = await _request(middleware)
        assert response[0]["status"] == 503

    asyncio.run(scenario())
