"""Settings read from environment variables. Nothing secret has a default."""

from __future__ import annotations

import base64
import os
from dataclasses import dataclass
from functools import lru_cache


def _b64key(name: str) -> bytes:
    raw = os.environ.get(name, "")
    if not raw:
        raise RuntimeError(f"{name} is not set")
    key = base64.b64decode(raw)
    if len(key) != 32:
        raise RuntimeError(f"{name} must be 32 random bytes, base64-encoded (openssl rand -base64 32)")
    return key


@dataclass(frozen=True)
class Settings:
    kapso_api_key: str
    kapso_webhook_secret: str
    kapso_phone_number_id: str
    kapso_api_base: str
    gemini_api_key: str
    gemini_model: str
    groq_api_key: str
    supabase_url: str
    supabase_service_role_key: str
    dashboard_url: str
    max_inputs_per_day: int
    max_media_bytes: int

    @property
    def master_key(self) -> bytes:
        return _b64key("MASTER_ENCRYPTION_KEY")

    @property
    def hmac_key(self) -> bytes:
        return _b64key("HMAC_KEY")

    @property
    def login_link_secret(self) -> bytes:
        return _b64key("LOGIN_LINK_SECRET")


@lru_cache
def get_settings() -> Settings:
    e = os.environ.get
    return Settings(
        kapso_api_key=e("KAPSO_API_KEY", ""),
        kapso_webhook_secret=e("KAPSO_WEBHOOK_SECRET", ""),
        kapso_phone_number_id=e("KAPSO_PHONE_NUMBER_ID", ""),
        kapso_api_base=e("KAPSO_API_BASE", "https://api.kapso.ai/meta/whatsapp/v24.0"),
        gemini_api_key=e("GEMINI_API_KEY", ""),
        gemini_model=e("GEMINI_MODEL", "gemini-flash-lite-latest"),
        groq_api_key=e("GROQ_API_KEY", ""),
        supabase_url=e("SUPABASE_URL", ""),
        supabase_service_role_key=e("SUPABASE_SECRET_KEY", "") or e("SUPABASE_SERVICE_ROLE_KEY", ""),
        dashboard_url=e("DASHBOARD_URL", "http://localhost:3000"),
        max_inputs_per_day=int(e("MAX_INPUTS_PER_DAY", "60")),
        max_media_bytes=int(e("MAX_MEDIA_BYTES", str(5 * 1024 * 1024))),
    )
