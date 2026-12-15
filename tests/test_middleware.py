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
