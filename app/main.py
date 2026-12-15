"""ScopeForge FastAPI application."""

from fastapi import FastAPI, HTTPException
from fastapi.responses import RedirectResponse

from app.modules.ip_intelligence import (
    InvalidIPAddress,
    lookup_public_ip,
)

app = FastAPI(
    title="ScopeForge API",
    description="Ethical OSINT and reconnaissance toolkit API.",
    version="0.1.0",
)


@app.get("/", include_in_schema=False)
async def root():
    return RedirectResponse(url="/docs")


@app.get("/health", tags=["System"])
async def health():
    return {"status": "ok", "project": "ScopeForge", "version": app.version}


@app.get("/api/v1/ip/{address}", tags=["IP Intelligence"])
async def ip_lookup(address: str):
    """Look up a globally routable public IP address."""
    try:
        return await lookup_public_ip(address)
    except InvalidIPAddress as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except LookupError as exc:
        raise HTTPException(status_code=502, detail=str(exc)) from exc
    except Exception as exc:
        raise HTTPException(
            status_code=502,
            detail="The IP lookup provider is currently unavailable.",
        ) from exc
