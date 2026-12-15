import hashlib
import hmac
import json
import os

import pytest
from fastapi.testclient import TestClient

from app import main
from app.pipeline import Deps
from app.repo import MemoryRepo

SECRET = "test-webhook-secret"


class Msgr:
    def __init__(self):
        self.sent = []

    def send_text(self, to, body):
        self.sent.append(body)

    def download_media(self, m, n):
        raise AssertionError("not used")


@pytest.fixture
def client(monkeypatch):
    monkeypatch.setenv("KAPSO_WEBHOOK_SECRET", SECRET)
    main.get_settings.cache_clear()
    msgr = Msgr()
    deps = Deps(repo=MemoryRepo(), messenger=msgr, master_key=os.urandom(32), hmac_key=os.urandom(32),
                ocr=lambda b: [])
    monkeypatch.setattr(main, "_deps", deps)
    yield TestClient(main.app), msgr
    main.get_settings.cache_clear()


def post(c, payload, key="k1", sig=None):
    body = json.dumps(payload).encode()
    sig = sig or hmac.new(SECRET.encode(), body, hashlib.sha256).hexdigest()
    return c.post("/webhook/kapso", content=body, headers={
        "X-Webhook-Signature": sig, "X-Webhook-Event": "whatsapp.message.received",
        "X-Idempotency-Key": key, "Content-Type": "application/json"})


EVENT = {"message": {"id": "wamid.1", "type": "text", "from": "919900000002", "text": {"body": "hi"},
                     "kapso": {"direction": "inbound"}},
         "conversation": {"phone_number": "919900000002"}, "phone_number_id": "1"}


def test_rejects_bad_signature(client):
    c, msgr = client
    assert post(c, EVENT, sig="deadbeef").status_code == 401
    assert not msgr.sent


def test_handles_message_once(client):
    c, msgr = client
    assert post(c, EVENT).status_code == 200
    assert post(c, EVENT).json() == {"duplicate": True}  # Kapso retry, same idempotency key
    assert len(msgr.sent) == 1


def test_batch_envelope(client):
    c, msgr = client
    batch = {"type": "whatsapp.message.received", "batch": True, "data": [EVENT, EVENT]}
    assert post(c, batch, key="k2").status_code == 200
    assert len(msgr.sent) == 2
