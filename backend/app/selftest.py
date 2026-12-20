"""Live self-test: runs the real pipeline against the real database with two throwaway
users and a fake WhatsApp sender, then deletes everything it created. Reports only
pass/fail and error types, never data."""

from __future__ import annotations

import secrets
import time
import traceback
from dataclasses import replace

from . import replies
from .bills import parse_bill, pdf_to_lines
from .pdfgen import simple_pdf
from .pipeline import (Deps, _delete_everything, _get_or_create_user, handle_message, make_login_link,
                       phone_hash, record_payment)
from .parsing import parse_lines

GPAY_LINES = ["To Fresh Mart Superstore", "R1,250", "Completed", "14 Dec 2026, 6:30pm",
              "Payment of R1,250 completed", "UPI transaction ID", "600000000099", "To: FRESH MART", "Having issues?"]


class FakeMessenger:
    def __init__(self):
        self.sent: list[tuple[str, str]] = []

    def send_text(self, to, body):
        self.sent.append((to, body))

    def download_media(self, message, max_bytes):
        raise RuntimeError("no media in selftest")


def run(real: Deps) -> dict:
    msgr = FakeMessenger()
    deps = replace(real, messenger=msgr, max_inputs_per_day=1000)
    a = "9199" + "".join(secrets.choice("0123456789") for _ in range(8))
    b = "9198" + "".join(secrets.choice("0123456789") for _ in range(8))
    results: list[dict] = []
    users: list[dict] = []

    def step(name, fn):
        t = time.time()
        try:
            detail = fn()
            results.append({"step": name, "ok": True, "ms": int((time.time() - t) * 1000),
                            **({"detail": detail} if detail else {})})
        except Exception as exc:  # noqa: BLE001
            tb = traceback.extract_tb(exc.__traceback__)[-1]
            results.append({"step": name, "ok": False, "error": exc.__class__.__name__,
                            "at": f"{tb.filename.rsplit('/', 1)[-1]}:{tb.lineno}"})

    def text(phone, body, mid=None):
        handle_message({"from": phone, "type": "text", "id": mid or secrets.token_hex(6),
                        "text": {"body": body}}, deps)
        return msgr.sent[-1][1]

    def expect(cond, what):
        if not cond:
            raise AssertionError(what)

    def onboard():
        expect(text(a, "hi") == replies.WELCOME, "welcome")
        expect(text(a, "haan").startswith("Shukriya"), "consent")
        users.append(_get_or_create_user(deps, a)[0])

    step("onboard_and_consent", onboard)

    def screenshot():
        u = _get_or_create_user(deps, a)[0]
        p = parse_lines(GPAY_LINES, now=deps.now())
        expect(p.is_complete, "parse")
        r1 = record_payment(p, u, deps)
        expect(r1.startswith("✅ Logged ₹1,250 · Fresh Mart"), "logged")
        expect(record_payment(p, u, deps).startswith("Already logged"), "dedupe")

    step("screenshot_log_and_dedupe", screenshot)

    def typed():
        r = text(a, "50 chai, kal 300 petrol")
        expect("2 entries" in r and "Chai" in r and "Petrol" in r, "two entries")

    step("text_entries", typed)

    def new_payee():
        r = text(a, "500 ramesh")
        expect("New payee" in r, "asks who")
        r = text(a, "dhobi")
        expect("Household" in r, "saved")
        r = text(a, "400 ramesh")
        expect("Dhobi" in r and "Household" in r, "remembered")

    step("payee_question_and_memory", new_payee)

    def voice_note():
        u = _get_or_create_user(deps, a)[0]
        from .pipeline import record_entries
        r = record_entries("ye mummy ki dawai thi aur 20 ki chai", {"id": secrets.token_hex(6)}, u, deps, "voice")
        expect("Note added" in r and "₹20" in r, "note + entry")

    step("voice_note_and_entry", voice_note)

    def undo_and_summary():
        expect(text(a, "undo").startswith("Removed ₹20"), "undo")
        r = text(a, "summary")
        expect("so far" in r, "summary")

    step("undo_and_summary", undo_and_summary)

    def pdf_bill():
        u = _get_or_create_user(deps, a)[0]
        data = simple_pdf(["Amazon.in", "Tax Invoice", "Invoice Date: 10/12/2026", "Item 1  499.00",
                           "Grand Total: Rs 1,037.00"])
        p = parse_bill(pdf_to_lines(data, deps.ocr), now=deps.now())
        expect(p.is_complete and p.amount_paise == 103700, "bill parsed")
        expect(record_payment(p, u, deps, source="pdf").startswith("✅ Logged ₹1,037 · Amazon"), "bill logged")

    step("pdf_bill", pdf_bill)

    def ocr_runtime():
        import cv2
        import numpy as np
        img = np.full((260, 900, 3), 255, np.uint8)
        for i, line in enumerate(["Payment of 362.52 completed", "To Ami Petroleum"]):
            cv2.putText(img, line, (30, 90 + i * 90), cv2.FONT_HERSHEY_SIMPLEX, 1.4, (0, 0, 0), 3, cv2.LINE_AA)
        ok, png = cv2.imencode(".png", img)
        lines = deps.ocr(png.tobytes())
        joined = " ".join(lines).lower()
        expect("362" in joined and "petroleum" in joined, "ocr text")

    step("ocr_on_server", ocr_runtime)

    def family():
        expect(text(a, "family create Test Ghar").startswith("Created *Test Ghar*"), "create")
        text(b, "hi")
        text(b, "yes")
        users.append(_get_or_create_user(deps, b)[0])
        expect("Invite" in text(a, f"family invite +{b}"), "invite")
        ua = _get_or_create_user(deps, a)[0]
        g = deps.repo.active_group(ua["id"])
        invs = deps.repo.list_invites(g["id"])
        expect(len(invs) == 1 and invs[0].get("phone_enc"), "invite listed with encrypted number")
        from .web import _render_family
        expect(b[-5:] in _render_family(deps, deps.repo.get_user(ua["id"]), a, ""), "family page shows invite")
        expect(text(b, "join").startswith("You joined *Test Ghar*"), "join")
        text(b, "250 sabzi")
        expect(text(b, "ghar").startswith("Shared ₹250"), "share")
        expect(text(b, "family auto on") == replies.AUTO_ON, "auto on")
        text(b, "100 doodh")
        r = text(a, "family summary")
        expect("₹350" in r and "You" in r, "family summary")
        expect(text(b, "family leave").startswith("You left"), "leave")

    step("family_flow", family)

    def dashboard():
        u = _get_or_create_user(deps, a)[0]
        url = make_login_link(deps, u["id"])
        token = url.split("t=", 1)[1]
        import hashlib
        h = hashlib.sha256(token.encode()).hexdigest()
        expect(deps.repo.consume_login_link(h) == u["id"], "link works")
        expect(deps.repo.consume_login_link(h) is None, "link single use")
        from .web import _render_dashboard
        html_out = _render_dashboard(deps, u["id"], "", "me")
        expect("Fresh Mart" in html_out and "Where it went" in html_out, "renders")

    step("dashboard_login_and_render", dashboard)

    def schema():
        repo = deps.repo
        return {"auto_share_column": getattr(type(repo), "_has_autoshare", True)}

    step("database_schema", schema)

    def ai_keys():
        out = {}
        if deps.extractor:
            r = deps.extractor.extract_entries("do sau ka petrol")
            out["gemini"] = "ok" if r and r.get("entries") else "no answer"
        else:
            out["gemini"] = "not configured"
        out["groq"] = "configured" if deps.transcriber else "not configured"
        return out

    step("ai_providers", ai_keys)

    def cleanup():
        for phone in (a, b):
            u = deps.repo.get_user_by_phone_hmac(phone_hash(deps, phone))
            if not u:
                continue
            try:
                _delete_everything(u, deps)
            except Exception:  # noqa: BLE001  fall back to a plain delete so nothing is left behind
                g = deps.repo.active_group(u["id"])
                if g:
                    deps.repo.update_group(g["id"], created_by=g["created_by"])  # no-op, keeps types
                deps.repo.delete_user(u["id"])
        for phone in (a, b):
            u = deps.repo.get_user_by_phone_hmac(phone_hash(deps, phone))
            expect(u is None, "deleted")

    step("cleanup", cleanup)
    return {"ok": all(r["ok"] for r in results), "steps": results}
