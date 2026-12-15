import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from starlette.middleware.cors import CORSMiddleware

from app.middleware import parse_cors_origins


def test_cors_origins_accepts_explicit_https_origins_and_deduplicates():
    assert parse_cors_origins(
        "https://app.example.com, https://admin.example.com,https://app.example.com"
    ) == ["https://app.example.com", "https://admin.example.com"]


def test_cors_origins_are_disabled_when_unset_or_empty():
    assert parse_cors_origins(None) == []
    assert parse_cors_origins(" , ") == []


@pytest.mark.parametrize(
    "value",
    [
        "*",
        "https://*",
        "https://example.com/path",
        "https://user:password@example.com",
        "javascript://example.com",
        "https://example.com?x=1",
        "https://EXAMPLE.com",
        "not-an-origin",
    ],
)
def test_cors_origins_rejects_wildcards_and_non_origin_values(value):
    with pytest.raises(ValueError):
        parse_cors_origins(value)


def test_explicit_cors_origin_is_echoed_and_unlisted_origin_is_not_allowed():
    application = FastAPI()

    @application.get("/probe")
    async def probe():
        return {"ok": True}

    application.add_middleware(
        CORSMiddleware,
        allow_origins=parse_cors_origins("https://app.example.com"),
        allow_credentials=True,
        allow_methods=["GET", "POST", "OPTIONS"],
        allow_headers=["Authorization", "Content-Type", "X-CSRF-Token"],
    )
    client = TestClient(application)

    allowed = client.get("/probe", headers={"Origin": "https://app.example.com"})
    assert allowed.status_code == 200
    assert allowed.headers["access-control-allow-origin"] == "https://app.example.com"
    assert allowed.headers["access-control-allow-credentials"] == "true"

    unlisted = client.get("/probe", headers={"Origin": "https://attacker.example"})
    assert unlisted.status_code == 200
    assert "access-control-allow-origin" not in unlisted.headers
