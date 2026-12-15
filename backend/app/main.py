"""Bhejo backend. Vercel detects the FastAPI `app` here automatically."""

from __future__ import annotations

import json
import logging

from fastapi import FastAPI, Request, Response

from .config import get_settings
from .kapso import KapsoClient, verify_signature
from .ocr import image_to_lines
from .pipeline import Deps, handle_message
from .repo import SupabaseRepo

logging.basicConfig(level=logging.INFO)
log = logging.getLogger("bhejo")

app = FastAPI(title="Bhejo", docs_url=None, redoc_url=None, openapi_url=None)

_deps: Deps | None = None


def get_deps() -> Deps:
    global _deps
    if _deps is None:
        s = get_settings()
        _deps = Deps(
            repo=SupabaseRepo(s.supabase_url, s.supabase_service_role_key),
            messenger=KapsoClient(s.kapso_api_key, s.kapso_phone_number_id, s.kapso_api_base),
            master_key=s.master_key,
            hmac_key=s.hmac_key,
            ocr=image_to_lines,
            max_inputs_per_day=s.max_inputs_per_day,
            max_media_bytes=s.max_media_bytes,
        )
    return _deps


def _where(exc: BaseException) -> str:
    """File and line of the error, without the message (which may contain URLs or data)."""
    tb = exc.__traceback__
    while tb and tb.tb_next:
        tb = tb.tb_next
    return f"{tb.tb_frame.f_code.co_filename.rsplit('/', 1)[-1]}:{tb.tb_lineno}" if tb else "?"


@app.get("/health")
def health():
    return {"ok": True}


def _messages(payload: dict) -> list[dict]:
    """Kapso sends one event, or a batch envelope when buffering is on."""
    items = payload.get("data") if payload.get("batch") else [payload]
    out = []
    for item in items or []:
        msg = item.get("message")
        if not msg:
            continue
        if (msg.get("kapso") or {}).get("direction", "inbound") != "inbound":
            continue
        msg = dict(msg)
        msg["_conversation"] = item.get("conversation") or {}
        out.append(msg)
    return out


@app.post("/webhook/kapso")
async def kapso_webhook(request: Request):
    raw = await request.body()
    s = get_settings()
    if not verify_signature(raw, request.headers.get("X-Webhook-Signature"), s.kapso_webhook_secret):
        return Response(status_code=401)

    event = request.headers.get("X-Webhook-Event", "")
    if event and event != "whatsapp.message.received":
        return {"ignored": event}

    deps = get_deps()
    key = request.headers.get("X-Idempotency-Key")
    if key and not deps.repo.claim_event(key):
        return {"duplicate": True}

    try:
        payload = json.loads(raw)
    except ValueError:
        return Response(status_code=400)

    for msg in _messages(payload):
        try:
            handle_message(msg, deps)
        except Exception as exc:  # noqa: BLE001  never log message content or URLs
            log.error("failed to handle message type=%s error=%s at %s", msg.get("type"),
                      exc.__class__.__name__, _where(exc))
    return {"ok": True}
