"""Static operator console. All live data continues to use authenticated API routes."""

from pathlib import Path

from fastapi import APIRouter, HTTPException
from fastapi.responses import FileResponse

router = APIRouter(include_in_schema=False)
ROOT = Path(__file__).with_name("ui")
HEADERS = {
    "Cache-Control": "no-store",
    "Referrer-Policy": "no-referrer",
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Content-Security-Policy": (
        "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
        "connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'"
    ),
}


@router.get("/console")
def console() -> FileResponse:
    return FileResponse(ROOT / "index.html", media_type="text/html", headers=HEADERS)


@router.get("/console/{asset}")
def resource(asset: str) -> FileResponse:
    media = {"app.js": "text/javascript", "style.css": "text/css"}.get(asset)
    if not media:
        raise HTTPException(404)
    return FileResponse(ROOT / asset, media_type=media, headers=HEADERS)
