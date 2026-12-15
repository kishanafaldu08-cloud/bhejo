"""End-to-end message handling with an in-memory database and a fake WhatsApp client."""

import base64
import hashlib
import hmac
import json
import os
from datetime import datetime
from pathlib import Path

import pytest

from app import crypto, replies
from app.pipeline import Deps, handle_message
from app.repo import MemoryRepo

DATA = json.loads((Path(__file__).parent / "fixtures" / "screenshots_ocr.json").read_text())
CASES = {c["name"]: c["lines"] for c in DATA["cases"]}
NOW = datetime.fromisoformat(DATA["reference_now"])
PHONE = "919900000001"


class FakeMessenger:
    def __init__(self):
        self.sent = []

    def send_text(self, to, body):
        self.sent.append((to, body))

    def download_media(self, message, max_bytes):
        return message["_fixture"].encode(), "image/jpeg"

    @property
    def last(self):
        return self.sent[-1][1]


@pytest.fixture
def env():
    repo, msgr = MemoryRepo(), FakeMessenger()
    deps = Deps(repo=repo, messenger=msgr, master_key=os.urandom(32), hmac_key=os.urandom(32),
                ocr=lambda b: CASES[b.decode()], now=lambda: NOW)
    return deps, repo, msgr


def text(body):
    return {"from": PHONE, "type": "text", "text": {"body": body}}


def image(name):
    return {"from": PHONE, "type": "image", "image": {"id": "m1"}, "_fixture": name}


def onboard(deps):
    handle_message(text("hi"), deps)
    handle_message(text("haan"), deps)


def test_new_user_must_consent_first(env):
    deps, repo, msgr = env
    handle_message(image("gpay_blinkit"), deps)
    assert msgr.last == replies.WELCOME
    assert not repo.expenses
    handle_message(text("yes"), deps)
    assert msgr.last == replies.CONSENT_THANKS


def test_merchant_screenshot_logged_with_category(env):
    deps, repo, msgr = env
    onboard(deps)
    handle_message(image("gpay_blinkit"), deps)
    assert "Logged ₹238 · Blinkit" in msgr.last and "Groceries" in msgr.last
    (e,) = repo.expenses.values()
    assert e.amount_paise == 23800 and e.category == "Groceries" and e.status == "confirmed"


def test_same_screenshot_twice_is_not_duplicated(env):
    deps, repo, msgr = env
    onboard(deps)
    handle_message(image("gpay_swiggy"), deps)
    handle_message(image("gpay_swiggy"), deps)
    assert msgr.last.startswith("Already logged")
    assert len(repo.expenses) == 1


def test_person_asks_then_remembers(env):
    deps, repo, msgr = env
    onboard(deps)
    handle_message(image("gpay_person_a1"), deps)
    assert "New payee" in msgr.last
    handle_message(text("dhobi"), deps)
    assert "Dhobi" in msgr.last and "Household" in msgr.last
    # Second payment to the same person (same UPI ID): no question, uses the saved label
    handle_message(image("gpay_person_a2"), deps)
    assert "Logged ₹1,500 · Dhobi" in msgr.last and "Household" in msgr.last
    cats = sorted(e.category for e in repo.expenses.values())
    assert cats == ["Household", "Household"]


def test_refund_reduces_summary(env):
    deps, repo, msgr = env
    onboard(deps)
    handle_message(image("cred_amazon"), deps)       # September: outside this month
    handle_message(image("cred_ajio"), deps)         # ₹622 Shopping, December
    handle_message(image("paytm_refund_1"), deps)    # ₹266 refund, December
    assert msgr.last.startswith("↩️ Refund noted: ₹266 from Flipkart")
    handle_message(text("summary"), deps)
    assert "December so far:* ₹356" in msgr.last
    assert "Shopping: ₹356" in msgr.last


def test_undo_removes_last(env):
    deps, repo, msgr = env
    onboard(deps)
    handle_message(image("gpay_petrol"), deps)
    handle_message(text("undo"), deps)
    assert msgr.last == "Removed ₹362.52 · Ami Petroleum."
    assert not repo.expenses


def test_delete_my_data_needs_confirmation(env):
    deps, repo, msgr = env
    onboard(deps)
    handle_message(image("gpay_kirana"), deps)
    handle_message(text("delete my data"), deps)
    assert repo.expenses
    handle_message(text("confirm delete"), deps)
    assert msgr.last == replies.DELETED
    assert not repo.expenses and not repo.users


def test_rate_limit(env):
    deps, repo, msgr = env
    deps.max_inputs_per_day = 2
    onboard(deps)
    for _ in range(3):
        handle_message(text("help"), deps)
    assert msgr.last == replies.LIMIT


def test_sensitive_fields_are_encrypted(env):
    deps, repo, msgr = env
    onboard(deps)
    handle_message(image("gpay_person_a1"), deps)
    dump = repr(repo.__dict__)
    assert PHONE not in dump
    assert "Priya" not in dump
    assert "600000000001" not in dump  # UTR stored only as a keyed hash


def test_signature_check():
    from app.kapso import verify_signature
    body = b'{"x":1}'
    sig = hmac.new(b"s3cret", body, hashlib.sha256).hexdigest()
    assert verify_signature(body, sig, "s3cret")
    assert not verify_signature(body, sig, "other")
    assert not verify_signature(body + b" ", sig, "s3cret")


def test_crypto_roundtrip():
    master, dek = os.urandom(32), crypto.new_data_key()
    wrapped = crypto.wrap_key(master, dek, "u1")
    assert crypto.unwrap_key(master, wrapped, "u1") == dek
    with pytest.raises(Exception):
        crypto.unwrap_key(master, wrapped, "u2")  # bound to the user id
    tok = crypto.encrypt_field(dek, "Mummy ki dawai", "expenses.note")
    assert crypto.decrypt_field(dek, tok, "expenses.note") == "Mummy ki dawai"
    with pytest.raises(Exception):
        crypto.decrypt_field(dek, tok, "payees.raw_name")  # can't be moved to another column
    assert base64.b64decode(tok)  # stored as base64 text


def test_inr_grouping():
    assert replies.inr(123456789) == "₹12,34,567.89"
    assert replies.inr(150000) == "₹1,500"
    assert replies.inr(3500) == "₹35"
