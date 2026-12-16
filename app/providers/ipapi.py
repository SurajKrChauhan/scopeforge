"""ipapi.co public IP geolocation fallback provider."""
from __future__ import annotations

import json
from typing import Any
from urllib.parse import quote

from app.modules.safe_http import fetch_public_https
from app.providers.base import ProviderError, ProviderSettings, PublicDataProvider


class IPApiProvider(PublicDataProvider):
    provider_id = "ipapi"
    display_name = "ipapi.co"

    def __init__(self, settings: ProviderSettings | None = None):
        super().__init__(
            settings or ProviderSettings.from_env("ipapi", default_enabled=False)
        )

    async def lookup(self, target: str) -> dict[str, Any]:
        if not self.enabled:
            raise ProviderError("Data provider is disabled: ipapi")

        url = "https://ipapi.co/" + quote(target, safe=":.") + "/json/"
        try:
            body, status, _headers, _connected_ip = await fetch_public_https(
                url,
                headers={"Accept": "application/json"},
                timeout=self.settings.timeout_seconds,
                max_bytes=self.settings.max_response_bytes,
            )
        except LookupError as exc:
            raise ProviderError("The IP fallback provider could not be reached safely.") from exc

        if 300 <= status < 400:
            raise ProviderError("The IP fallback provider redirected; redirects are disabled.")
        if status >= 400:
            raise ProviderError(f"The IP fallback provider returned HTTP {status}.")
        try:
            payload = json.loads(body)
        except (ValueError, UnicodeDecodeError) as exc:
            raise ProviderError("The IP fallback provider returned invalid JSON.") from exc
        if not isinstance(payload, dict) or payload.get("error"):
            raise ProviderError("The IP fallback provider could not resolve this IP.")
        if not isinstance(payload.get("ip"), str):
            raise ProviderError("The IP fallback provider returned an unexpected response.")

        return {
            "ip": payload.get("ip"),
            "type": payload.get("version"),
            "continent": payload.get("continent_code"),
            "country": payload.get("country_name"),
            "region": payload.get("region"),
            "city": payload.get("city"),
            "latitude": payload.get("latitude"),
            "longitude": payload.get("longitude"),
            "isp": payload.get("org"),
            "organization": payload.get("org"),
            "domain": None,
        }
