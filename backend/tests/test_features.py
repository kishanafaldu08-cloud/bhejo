"""Text entries, voice notes, PDF bills, AI fallback, family groups."""

import os
from datetime import datetime, timedelta

import pytest

from app import replies
from app.ai import mask_sensitive
from app.bills import parse_bill, pdf_to_lines
from app.entries import parse_text
from app.parsing.common import IST
from app.pdfgen import simple_pdf
from app.pipeline import Deps, handle_message
from app.repo import MemoryRepo

NOW = datetime(2026, 12, 20, 14, 30, tzinfo=IST)
A, B = "919900000001", "919900000002"


class Msgr:
    def __init__(self):
        self.sent = []
        self.media = {}

    def send_text(self, to, body):
        self.sent.append((to, body))

    def download_media(self, message, max_bytes):
        return self.media[message["id"]]

    def last(self, to=None):
        return next(b for t, b in reversed(self.sent) if to is None or t == to)


class FakeExtractor:
    def __init__(self, payment=None, entries=None):
        self.payment, self.entries, self.calls = payment, entries, []

    def extract_payment(self, text, kind):
        self.calls.append(text)
        return self.payment

    def extract_entries(self, text):
        self.calls.append(text)
        return self.entries


class FakeTranscriber:
    def __init__(self, text):
        self.text = text

    def transcribe(self, audio, ctype):
        return self.text


@pytest.fixture
def env():
    repo, m = MemoryRepo(), Msgr()
    deps = Deps(repo=repo, messenger=m, master_key=os.urandom(32), hmac_key=os.urandom(32),
                ocr=lambda b: b.decode().split("|"), now=lambda: NOW, pdf_to_lines=pdf_to_lines,
                dashboard_url="https://bhejo.example")
    return deps, repo, m


_n = 0


def say(deps, phone, body):
    global _n
    _n += 1
    handle_message({"from": phone, "type": "text", "id": f"m{_n}", "text": {"body": body}}, deps)
    return deps.messenger.last(phone)


def onboard(deps, phone=A):
    say(deps, phone, "hi")
    say(deps, phone, "yes")


# ---------- text parser ----------

@pytest.mark.parametrize("text,expected,offset", [
    ("50 chai, 300 petrol", [(5000, "Chai"), (30000, "Petrol")], 0),
    ("kal 200 ka doodh", [(20000, "Doodh")], -1),
    ("do sau ka petrol", [(20000, "Petrol")], 0),
    ("dedh sau sabzi", [(15000, "Sabzi")], 0),
    ("₹1,250 rent", [(125000, "Rent")], 0),
    ("2k kiraya", [(200000, "Kiraya")], 0),
    ("Rs. 99.50 parking", [(9950, "Parking")], 0),
    ("teen sau bees ka auto", [(32000, "Auto")], 0),
    ("do hazaar paanch sau kiraya", [(250000, "Kiraya")], 0),
    ("kal 50 chai, 300 petrol", [(5000, "Chai"), (30000, "Petrol")], -1),
])
def test_parse_text(text, expected, offset):
    p = parse_text(text)
    assert [(e.amount_paise, e.label) for e in p.entries] == expected
    assert all(e.day_offset == offset for e in p.entries)


def test_parse_text_note():
    p = parse_text("ye mummy ki dawai thi aur 50 ki chai cash mein")
    assert [(e.amount_paise, e.label) for e in p.entries] == [(5000, "Chai")]
    assert p.note == "mummy ki dawai"


# ---------- typed and voice entries ----------

def test_typed_entries_logged_with_categories(env):
    deps, repo, m = env
    onboard(deps)
    r = say(deps, A, "50 chai, kal 300 petrol")
    assert "2 entries" in r and "Chai (Food)" in r and "Petrol (Transport)" in r
    days = sorted(e.occurred_at.date() for e in repo.expenses.values())
    assert days == [(NOW - timedelta(days=1)).date(), NOW.date()]
    assert {e.source for e in repo.expenses.values()} == {"text"}


def test_unknown_typed_payee_asks_once_then_remembers(env):
    deps, repo, m = env
    onboard(deps)
    assert "New payee" in say(deps, A, "500 ramesh")
    assert "Household" in say(deps, A, "dhobi")
    assert "Dhobi (Household)" in say(deps, A, "300 ramesh")


def test_voice_note_attaches_to_last_screenshot_and_adds_cash(env):
    deps, repo, m = env
    onboard(deps)
    m.media["img1"] = ("To Sharma Medical|R450|Completed|20 Dec 2026, 2:20pm|Payment of R450 completed|"
                       "Having issues?").encode(), "image/jpeg"
    handle_message({"from": A, "type": "image", "id": "img1", "image": {"id": "x"}}, deps)
    assert "Logged ₹450 · Sharma Medical" in m.last(A)
    deps.transcriber = FakeTranscriber("ye mummy ki dawai thi aur 50 ki chai cash mein")
    m.media["aud1"] = (b"OGG", "audio/ogg")
    handle_message({"from": A, "type": "audio", "id": "aud1", "audio": {"id": "y", "mime_type": "audio/ogg"}}, deps)
    r = m.last(A)
    assert r.startswith("🎙️ Heard:") and "Note added to ₹450 · Sharma Medical: mummy ki dawai" in r
    assert "₹50 · Chai (Food)" in r
    medical = next(e for e in repo.expenses.values() if e.amount_paise == 45000)
    assert medical.note_enc and "dawai" not in medical.note_enc  # stored encrypted


def test_voice_uses_kapso_transcript_without_groq(env):
    deps, repo, m = env
    onboard(deps)
    handle_message({"from": A, "type": "audio", "id": "a2", "audio": {"id": "y"},
                    "kapso": {"transcript": {"text": "300 ka petrol"}}}, deps)
    assert "₹300 · Petrol (Transport)" in m.last(A)


def test_voice_without_transcriber(env):
    deps, repo, m = env
    onboard(deps)
    m.media["a3"] = (b"OGG", "audio/ogg")
    handle_message({"from": A, "type": "audio", "id": "a3", "audio": {"id": "y"}}, deps)
    assert m.last(A) == replies.VOICE_UNAVAILABLE


def test_ai_used_only_when_rules_find_nothing(env):
    deps, repo, m = env
    onboard(deps)
    deps.extractor = FakeExtractor(entries={"entries": [{"amount": 220, "what": "auto", "day_offset": 0}]})
    say(deps, A, "50 chai")
    assert deps.extractor.calls == []  # rules handled it
    say(deps, A, "kuch kharcha hua")  # no amount at all: AI not asked either
    assert deps.extractor.calls == []
    r = say(deps, A, "paanch")  # 'paanch' alone is ambiguous to the rules, so the AI is asked
    assert deps.extractor.calls and "₹220 · Auto (Transport)" in r


# ---------- screenshots: AI fallback ----------

def test_unreadable_screenshot_uses_masked_ai_fallback(env):
    deps, repo, m = env
    onboard(deps)
    deps.extractor = FakeExtractor(payment={
        "is_payment": True, "direction": "paid", "status": "success", "amount": 780, "payee": "Dmart",
        "date": "2026-12-19", "time": "18:05", "is_refund": False})
    m.media["img2"] = ("Some new app|Paid to Dmart|Rs780|ref 123456789012|+91 98765 43210".encode(), "image/png")
    handle_message({"from": A, "type": "image", "id": "img2", "image": {"id": "z"}}, deps)
    assert "Logged ₹780 · Dmart" in m.last(A) and "Groceries" in m.last(A)
    sent = deps.extractor.calls[0]
    assert "123456789012" not in sent and "98765" not in sent  # masked before leaving the server


def test_ai_answer_is_validated(env):
    deps, repo, m = env
    onboard(deps)
    deps.extractor = FakeExtractor(payment={"is_payment": True, "amount": 500, "payee": "X",
                                            "date": "2030-01-01", "status": "success", "direction": "paid"})
    m.media["img3"] = (b"garbage", "image/png")
    handle_message({"from": A, "type": "image", "id": "img3", "image": {"id": "z"}}, deps)
    assert m.last(A) == replies.UNREADABLE  # future date rejected
    assert not repo.expenses


def test_mask_sensitive():
    out = mask_sensitive("Paid ₹1,037 to amazon@apl UPI 600000000001 phone +91 98765 43210 A/c XXXXXX5951")
    assert "₹1,037" in out and "amazon@apl" not in out and "600000000001" not in out
    assert "98765" not in out and "5951" not in out


# ---------- PDF bills ----------

def test_pdf_bill_parsed_and_logged(env):
    deps, repo, m = env
    onboard(deps)
    pdf = simple_pdf(["Torrent Power Ltd", "Electricity Bill", "Bill Date: 05/12/2026", "Units consumed 212",
                      "Sub Total 1,980.00", "Amount Payable: Rs 2,310.00"])
    m.media["doc1"] = (pdf, "application/pdf")
    handle_message({"from": A, "type": "document", "id": "doc1",
                    "document": {"id": "d", "mime_type": "application/pdf"}}, deps)
    r = m.last(A)
    assert "Logged ₹2,310 · Torrent Power" in r and "Bills" in r
    (e,) = repo.expenses.values()
    assert e.source == "pdf" and e.occurred_at.date().isoformat() == "2026-12-05"


def test_bill_parser_prefers_grand_total():
    p = parse_bill(["Swiggy", "Order date 18 Dec 2026", "Item total 410.00", "Taxes 20.50",
                    "Grand Total ₹430.50"], now=NOW)
    assert p.amount_paise == 43050 and p.payee_name == "Swiggy" and p.occurred_at.day == 18


def test_not_a_bill(env):
    deps, repo, m = env
    onboard(deps)
    m.media["doc2"] = (simple_pdf(["Hello", "This is a letter"]), "application/pdf")
    handle_message({"from": A, "type": "document", "id": "doc2", "document": {"id": "d", "mime_type": "application/pdf"}}, deps)
    assert m.last(A) == replies.UNREADABLE_PDF


# ---------- family ----------

def test_family_end_to_end(env):
    deps, repo, m = env
    onboard(deps, A)
    assert say(deps, A, "family create sharma ghar").startswith("Created *Sharma Ghar*")
    # B hasn't used Bhejo yet: invite is saved; B sees it after consent
    assert "Ask them to message Bhejo" in say(deps, A, "family invite 9900000002")
    assert say(deps, B, "hi") == replies.WELCOME
    assert "family invite waiting" in say(deps, B, "haan")
    assert say(deps, B, "join").startswith("You joined *Sharma Ghar*")
    assert any(t == A and "joined" in b for t, b in m.sent)  # owner told
    say(deps, B, "250 sabzi")
    assert say(deps, B, "ghar").startswith("Shared ₹250 · Sabzi")
    say(deps, B, "family auto on")
    assert "Shared with family" in say(deps, B, "100 doodh")  # auto-shared entries say so
    s = say(deps, A, "family summary")
    assert "₹350" in s and "You: ₹0" in s and "••0002: ₹350" in s
    # Private expense of A is not in the family view
    say(deps, A, "999 gift")
    assert "₹350" in say(deps, A, "family summary")


def test_family_permissions(env):
    deps, repo, m = env
    onboard(deps, A)
    onboard(deps, B)
    assert say(deps, B, "ghar") == replies.FAMILY_NONE
    assert say(deps, B, "join") == replies.FAMILY_NO_INVITE
    say(deps, A, "family create x")
    say(deps, A, "family invite +919900000002")
    say(deps, B, "join")
    assert say(deps, B, "family invite +919900000003") == replies.FAMILY_NOT_OWNER
    assert say(deps, B, "family create other") == replies.FAMILY_ALREADY


def test_owner_leaving_hands_group_over(env):
    deps, repo, m = env
    onboard(deps, A)
    onboard(deps, B)
    say(deps, A, "family create Ghar")
    say(deps, A, "family invite +919900000002")
    say(deps, B, "join")
    say(deps, A, "family leave")
    assert "You're in *Ghar* (1 member)" in say(deps, B, "family")


def test_delete_my_data_keeps_family_for_others(env):
    deps, repo, m = env
    onboard(deps, A)
    onboard(deps, B)
    say(deps, A, "family create Ghar")
    say(deps, A, "family invite +919900000002")
    say(deps, B, "join")
    say(deps, A, "delete my data")
    assert say(deps, A, "confirm delete") == replies.DELETED
    assert "You're in *Ghar*" in say(deps, B, "family")


# ---------- dashboard link from WhatsApp ----------

def test_dashboard_command_gives_single_use_link(env):
    deps, repo, m = env
    onboard(deps)
    r = say(deps, A, "dashboard")
    assert "https://bhejo.example/login?t=" in r
    assert len(repo.links) == 1
    token_hash = next(iter(repo.links))
    assert token_hash not in r  # only the hash is stored, never the token


# --- spoken amounts (Whisper writes 'seven twenty-four' as '7.24') ---------------------
import pytest as _pytest

from app.entries import parse_text as _pt


@_pytest.mark.parametrize("text,amount,label", [
    ("It's 7.24 for pizza.", 724, "Pizza"),
    ("7:24 pizza", 724, "Pizza"),
    ("It's 724 for pizza.", 724, "Pizza"),
    ("seven hundred twenty four pizza", 724, "Pizza"),
    ("seven twenty-four pizza", 724, "Pizza"),
    ("nine fifty movie", 950, "Movie"),
    ("one thousand two hundred fifty groceries", 1250, "Groceries"),
    ("I spent 300 on petrol", 300, "Petrol"),
    ("at 7:24 paid 300 for petrol", 300, "Petrol"),
])
def test_spoken_amounts(text, amount, label):
    r = _pt(text, spoken=True)
    assert [(e.amount_paise, e.label) for e in r.entries] == [(amount * 100, label)]


def test_typed_decimals_stay_decimals():
    assert _pt("7.50 parking").entries[0].amount_paise == 750
    assert _pt("12.50 paise candy", spoken=True).entries[0].amount_paise == 1250


# --- invite reminders (WhatsApp won't deliver a cold invite outside the 24h window) ------
def test_invitee_is_told_on_next_message_when_invite_could_not_be_sent():
    import os
    from datetime import datetime, timedelta
    from app.parsing.common import IST
    from app.pipeline import Deps, handle_message
    from app.repo import MemoryRepo

    clock = {"t": datetime(2026, 12, 20, 15, 0, tzinfo=IST)}

    class FlakyMsgr:
        def __init__(self):
            self.sent, self.block = [], set()

        def send_text(self, to, body):
            if to in self.block:
                raise RuntimeError("422 outside 24h window")
            self.sent.append((to, body))

    msgr = FlakyMsgr()
    deps = Deps(repo=MemoryRepo(), messenger=msgr, master_key=os.urandom(32), hmac_key=os.urandom(32),
                ocr=lambda b: [], now=lambda: clock["t"])
    n = [0]

    def say(phone, body):
        n[0] += 1
        before = len(msgr.sent)
        handle_message({"from": phone, "type": "text", "id": f"m{n[0]}", "text": {"body": body}}, deps)
        return [b for to, b in msgr.sent[before:] if to == phone]

    A, B = "919900000011", "919099175927"
    for p in (A, B):
        say(p, "hi"); say(p, "yes")
    say(A, "family create Us")
    msgr.block.add(B)                       # B last wrote long ago: WhatsApp refuses the invite
    out = say(A, "family invite 9099175927")
    assert "24 hours" in out[0]
    msgr.block.clear()

    out = say(B, "50 chai")                 # B writes to Bhejo: the expense is saved AND the invite is shown
    assert "50" in out[0] and "invited" in out[1] and "*Us*" in out[1]
    assert len(say(B, "20 biscuit")) == 1    # not repeated on every message
    clock["t"] += timedelta(hours=13)
    assert any("invited" in m for m in say(B, "10 toffee"))   # reminded again later

    assert say(B, "join")[0].startswith("You joined *Us*")
    assert len(say(B, "30 doodh")) == 1      # no reminders once joined


def test_decline_removes_invite():
    import os
    from datetime import datetime
    from app.parsing.common import IST
    from app.pipeline import Deps, handle_message
    from app.repo import MemoryRepo

    class M:
        sent = []

        def send_text(self, to, body):
            self.sent.append((to, body))

    deps = Deps(repo=MemoryRepo(), messenger=M(), master_key=os.urandom(32), hmac_key=os.urandom(32),
                ocr=lambda b: [], now=lambda: datetime(2026, 12, 20, 15, 0, tzinfo=IST))
    for i, (p, b) in enumerate([("911", "hi"), ("911", "yes"), ("912", "hi"), ("912", "yes"),
                                ("911", "family create Us"), ("911", "family invite +912000000000"),
                                ("912", "family decline")]):
        handle_message({"from": p.ljust(12, "0"), "type": "text", "id": f"d{i}", "text": {"body": b}}, deps)
    assert deps.messenger.sent[-1][1].startswith("Invite declined")
    assert not deps.repo.invites


# --- "Share with family?" buttons ------------------------------------------------------
def _family_env():
    import os
    from datetime import datetime
    from app.parsing.common import IST
    from app.pipeline import Deps, handle_message
    from app.repo import MemoryRepo

    class M:
        def __init__(self):
            self.out = []

        def send_text(self, to, body):
            self.out.append((to, body, None))

        def send_buttons(self, to, body, buttons):
            self.out.append((to, body, buttons))

    m = M()
    deps = Deps(repo=MemoryRepo(), messenger=m, master_key=os.urandom(32), hmac_key=os.urandom(32),
                ocr=lambda b: [], now=lambda: datetime(2026, 12, 20, 16, 0, tzinfo=IST))
    n = [0]

    def say(phone, body=None, button=None):
        n[0] += 1
        msg = {"from": phone, "id": f"b{n[0]}"}
        if button:
            msg.update(type="interactive", interactive={"type": "button_reply", "button_reply": {"id": button, "title": "x"}})
        else:
            msg.update(type="text", text={"body": body})
        before = len(m.out)
        handle_message(msg, deps)
        return m.out[before:]

    A, B = "919900000021", "919900000022"
    for p in (A, B):
        say(p, "hi"); say(p, "yes")
    say(A, "family create Us"); say(A, f"family invite +{B}"); say(B, "join")
    return deps, say, A, B


def test_member_gets_share_buttons_and_share_works():
    deps, say, A, B = _family_env()
    out = say(B, "800 amazon")
    body, buttons = out[-1][1], out[-1][2]
    assert "₹800" in body and "Share this with *Us*?" in body
    assert [t for _, t in buttons] == ["👪 Share", "Always share", "Keep private"]

    done = say(B, button=buttons[0][0])
    assert done[-1][1].startswith("👪 Shared it with *Us*")
    g = deps.repo.active_group(next(u for u, r in deps.repo.users.items() if r.get("consent_at") and u))
    shared = [e for e in deps.repo.expenses.values() if e.group_id]
    assert len(shared) == 1 and shared[0].amount_paise == 80000

    # Several items in one message: one question for all of them.
    out = say(B, "50 chai, 300 petrol")
    assert "these 2" in out[-1][1]
    say(B, button=out[-1][2][1][0])          # Always share
    assert len([e for e in deps.repo.expenses.values() if e.group_id]) == 3
    out = say(B, "100 doodh")                # auto-share now on: no question, already shared
    assert out[-1][2] is None and "Shared with family" in out[-1][1]


def test_keep_private_and_no_buttons_outside_a_group():
    deps, say, A, B = _family_env()
    out = say(B, "120 auto")
    assert say(B, button=out[-1][2][2][0])[-1][1].startswith("🔒 Kept private")
    assert not any(e.group_id for e in deps.repo.expenses.values())
    out = say("919900000099", "hi"); say("919900000099", "yes")
    assert say("919900000099", "70 chai")[-1][2] is None       # not in a group: plain reply


def test_button_cannot_share_someone_elses_expense():
    deps, say, A, B = _family_env()
    say(A, "family auto off")
    out = say(A, "999 secret")
    a_exp = next(e for e in deps.repo.expenses.values() if e.amount_paise == 99900)
    say(B, button="fs:" + a_exp.id)          # B forges a button id with A's expense
    assert deps.repo.get_expense(a_exp.id).group_id is None


def test_buttons_fall_back_to_text_when_messenger_has_none():
    import os
    from datetime import datetime
    from app.parsing.common import IST
    from app.pipeline import Deps, handle_message
    from app.repo import MemoryRepo

    class T:
        out = []

        def send_text(self, to, body):
            self.out.append(body)

    deps = Deps(repo=MemoryRepo(), messenger=T(), master_key=os.urandom(32), hmac_key=os.urandom(32),
                ocr=lambda b: [], now=lambda: datetime(2026, 12, 20, 16, 0, tzinfo=IST))
    for i, (p, b) in enumerate([("919900000031", "hi"), ("919900000031", "yes"),
                                ("919900000031", "family create Us"), ("919900000031", "family auto off"),
                                ("919900000031", "40 chai")]):
        handle_message({"from": p, "type": "text", "id": f"t{i}", "text": {"body": b}}, deps)
    assert "Reply *ghar* to share with *Us*" in T.out[-1]
