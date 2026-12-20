"""Kapso (WhatsApp) client: verify webhooks, download media, send replies."""

from __future__ import annotations

import hashlib
import hmac
from typing import Protocol

import logging

import httpx


def verify_signature(raw_body: bytes, signature: str | None, secret: str) -> bool:
    """Kapso signs the raw request body with HMAC-SHA256 (X-Webhook-Signature header)."""
    if not signature or not secret:
        return False
    expected = hmac.new(secret.encode(), raw_body, hashlib.sha256).hexdigest()
    sig = signature.strip()
    if sig.startswith("sha256="):
        sig = sig[len("sha256="):]
    return hmac.compare_digest(expected, sig.lower())


log = logging.getLogger("bhejo")


class Messenger(Protocol):
    def send_text(self, to: str, body: str) -> None: ...
    def download_media(self, message: dict, max_bytes: int) -> tuple[bytes, str]: ...


class KapsoClient:
    def __init__(self, api_key: str, phone_number_id: str, api_base: str, client: httpx.Client | None = None):
        self.phone_number_id = phone_number_id
        self.api_base = api_base.rstrip("/")
        self._key = api_key
        self.http = client or httpx.Client(timeout=20)

    def _auth(self, url: str) -> dict:
        # Only ever send our API key to Kapso itself, never to a media host.
        host = httpx.URL(url).host
        return {"X-API-Key": self._key} if host == "kapso.ai" or host.endswith(".kapso.ai") else {}

    def send_text(self, to: str, body: str) -> None:
        url = f"{self.api_base}/{self.phone_number_id}/messages"
        r = self.http.post(url, headers=self._auth(url), json={
            "messaging_product": "whatsapp", "to": to, "type": "text", "text": {"body": body}})
        if r.status_code >= 400:
            code = ""
            try:  # Meta-style error: {"error": {"code": 131047, ...}}; only the number is logged
                err = r.json().get("error") or {}
                code = str(err.get("code") or err.get("error_subcode") or "")
            except ValueError:
                pass
            log.warning("send failed: HTTP %s code %s", r.status_code, code or "-")
        r.raise_for_status()

    def send_buttons(self, to: str, body: str, buttons: list[tuple[str, str]]) -> None:
        """WhatsApp reply buttons (at most 3; titles up to 20 characters)."""
        url = f"{self.api_base}/{self.phone_number_id}/messages"
        r = self.http.post(url, headers=self._auth(url), json={
            "messaging_product": "whatsapp", "to": to, "type": "interactive",
            "interactive": {"type": "button", "body": {"text": body[:1024]},
                            "action": {"buttons": [{"type": "reply", "reply": {"id": i[:256], "title": t[:20]}}
                                                   for i, t in buttons[:3]]}}})
        if r.status_code >= 400:
            log.warning("buttons send failed: HTTP %s", r.status_code)
        r.raise_for_status()

    def download_media(self, message: dict, max_bytes: int) -> tuple[bytes, str]:
        """Return (bytes, content_type). Kapso includes a media URL in the webhook payload;
        if it isn't there, ask the API for one by media id."""
        k = message.get("kapso") or {}
        data = k.get("media_data") or {}
        url = data.get("url") or k.get("media_url")
        if not url:
            kind = message.get("type")
            media_id = (message.get(kind) or {}).get("id")
            if not media_id:
                raise MediaError("message has no media")
            # Meta-compatible "get media URL" call; returns a short-lived download_url.
            meta_url = f"{self.api_base}/{media_id}"
            meta = self.http.get(meta_url, headers=self._auth(meta_url),
                                 params={"phone_number_id": self.phone_number_id})
            if meta.status_code >= 400:
                raise MediaError(f"media lookup failed with HTTP {meta.status_code}")
            j = meta.json()
            url = j.get("download_url") or j.get("url")
        # Kapso redirects to its file storage. Follow redirects by hand so our API key is only
        # ever sent to kapso.ai and never forwarded to the storage host.
        for _ in range(4):
            with self.http.stream("GET", url, headers=self._auth(url)) as r:
                if r.is_redirect:
                    url = str(r.url.join(r.headers["location"]))
                    continue
                if r.status_code >= 400:
                    raise MediaError(f"media download failed with HTTP {r.status_code}")
                ctype = r.headers.get("content-type", data.get("content_type", "application/octet-stream"))
                buf = bytearray()
                for chunk in r.iter_bytes():
                    buf.extend(chunk)
                    if len(buf) > max_bytes:
                        raise MediaError("media too large")
                return bytes(buf), ctype.split(";")[0]
        raise MediaError("too many redirects")


class MediaError(Exception):
    """Raised with a message that never contains URLs or tokens, so it is safe to log."""
