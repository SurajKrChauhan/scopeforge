"""ipwho.is public IP geolocation provider."""
from __future__ import annotations

import json
from typing import Any
from urllib.parse import quote

from app.modules.safe_http import fetch_public_https
from app.providers.base import ProviderError, ProviderSettings, PublicDataProvider


class IPWhoIsProvider(PublicDataProvider):
    provider_id = "ipwhois"
    display_name = "ipwho.is"

    def __init__(self, settings: ProviderSettings | None = None):
        super().__init__(
            settings or ProviderSettings.from_env("ipwhois", default_enabled=True)
        )

    async def lookup(self, target: str) -> dict[str, Any]:
        if not self.enabled:
            raise ProviderError("Data provider is disabled: ipwhois")

        url = "https://ipwho.is/" + quote(target, safe=":.")
        try:
            body, status, _headers, _connected_ip = await fetch_public_https(
                url,
                headers={"Accept": "application/json"},
                timeout=self.settings.timeout_seconds,
                max_bytes=self.settings.max_response_bytes,
            )
        except LookupError as exc:
            raise ProviderError("The IP lookup provider could not be reached safely.") from exc

        if 300 <= status < 400:
            raise ProviderError("The IP lookup provider redirected; redirects are disabled.")
        if status >= 400:
            raise ProviderError(f"The IP lookup provider returned HTTP {status}.")
        try:
            payload = json.loads(body)
        except (ValueError, UnicodeDecodeError) as exc:
            raise ProviderError("The IP lookup provider returned invalid JSON.") from exc
        if not isinstance(payload, dict):
            raise ProviderError("The IP lookup provider returned an unexpected response.")
        if not payload.get("success", False):
            message = payload.get("message") or "The lookup provider could not resolve this IP."
            raise ProviderError(str(message)[:200])

        connection = payload.get("connection")
        if not isinstance(connection, dict):
            connection = {}

        return {
            "ip": payload.get("ip"),
            "type": payload.get("type"),
            "continent": payload.get("continent"),
            "country": payload.get("country"),
            "region": payload.get("region"),
            "city": payload.get("city"),
            "latitude": payload.get("latitude"),
            "longitude": payload.get("longitude"),
            "isp": connection.get("isp"),
            "organization": connection.get("org"),
            "domain": connection.get("domain"),
            "provider": self.provider_id,
        }
