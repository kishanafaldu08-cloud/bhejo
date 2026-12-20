"""What happens to one incoming WhatsApp message. Media is processed in memory and
dropped; only the extracted fields are stored, encrypted with the user's key."""

from __future__ import annotations

import hashlib
import logging
import re
import secrets
import uuid
from contextvars import ContextVar
from collections import defaultdict
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Callable

from . import crypto, replies
from .ai import Extractor, Transcriber, mask_sensitive
from .bills import parse_bill
from .categorize import QUESTION_OPTIONS, categorize, category_from_reply
from .entries import Entry, looks_like_amount, parse_text
from .kapso import Messenger
from .parsing import App, Direction, ParsedPayment, Status, parse_lines
from .parsing.common import IST, compact, display_name
from .repo import Expense, Payee, Repo

log = logging.getLogger("bhejo")

CONSENT_WORDS = {"yes", "haan", "ha", "han", "haa", "ok", "okay", "agree", "y", "हाँ", "हां"}
NOTE_WINDOW = timedelta(minutes=10)
LOGIN_TTL = timedelta(minutes=10)
MAX_AMOUNT_PAISE = 1_00_00_000 * 100  # ₹1 crore


@dataclass
class Deps:
    repo: Repo
    messenger: Messenger
    master_key: bytes
    hmac_key: bytes
    ocr: Callable[[bytes], list[str]]
    max_inputs_per_day: int = 60
    max_media_bytes: int = 5 * 1024 * 1024
    now: Callable[[], datetime] = lambda: datetime.now(IST)
    extractor: Extractor | None = None
    transcriber: Transcriber | None = None
    pdf_to_lines: Callable | None = None
    dashboard_url: str = ""


# ---------------- helpers ----------------

def normalize_phone(raw: str) -> str:
    digits = re.sub(r"\D", "", raw or "")
    if len(digits) == 10:  # bare Indian mobile number
        digits = "91" + digits
    return digits


def dek_for(deps: Deps, user_id: str) -> bytes:
    return crypto.unwrap_key(deps.master_key, deps.repo.get_wrapped_dek(user_id), user_id)


def phone_hash(deps: Deps, phone: str) -> str:
    return crypto.keyed_hash(deps.hmac_key, "phone", normalize_phone(phone))


def _get_or_create_user(deps: Deps, phone: str) -> tuple[dict, bool]:
    phone = normalize_phone(phone)
    user = deps.repo.get_user_by_phone_hmac(phone_hash(deps, phone))
    if user:
        return user, False
    dek = crypto.new_data_key()

    def wrapped(uid):
        return crypto.wrap_key(deps.master_key, dek, uid), crypto.KEY_VERSION

    def phone_enc(uid):
        return crypto.encrypt_field(dek, phone, "users.phone")

    return deps.repo.create_user(phone_hash(deps, phone), phone_enc, wrapped), True


def payee_label(deps: Deps, payee: Payee | None, dek: bytes | None = None) -> str:
    if not payee:
        return "payee"
    dek = dek or dek_for(deps, payee.user_id)
    return crypto.decrypt_field(dek, payee.display_name_enc, "payees.display_name") or \
        crypto.decrypt_field(dek, payee.raw_name_enc, "payees.raw_name") or "payee"


def _share_target(deps: Deps, user: dict) -> str | None:
    gid = user.get("auto_share_group_id")
    g = deps.repo.active_group(user["id"]) if gid else None
    return gid if g and g["id"] == gid else None


_NEW_EXPENSES: ContextVar[list | None] = ContextVar("bhejo_new_expenses", default=None)
SHARE_PREFIX, ALWAYS_PREFIX, PRIVATE_ID = "fs:", "fa:", "fp"


def _track(e: Expense) -> Expense:
    """Remember expenses saved while handling this message, so we can offer to share them."""
    lst = _NEW_EXPENSES.get()
    if lst is not None:
        lst.append(e)
    return e


def _share_offer(user: dict, deps: Deps) -> tuple[str, list[tuple[str, str]], str] | None:
    """(question, buttons, fallback text) when the user is in a family group, auto-share is off,
    and this message saved spending that isn't shared yet."""
    new = [e for e in (_NEW_EXPENSES.get() or []) if e.direction == "debit" or e.is_refund]
    new = [e for e in new if not e.group_id and e.status == "confirmed"]
    if not new:
        return None
    g = deps.repo.active_group(user["id"])
    if not g or user.get("auto_share_group_id") == g["id"]:
        return None
    name = group_name(deps, g)
    ids = ",".join(e.id for e in new[:6])
    return (replies.share_question(name, len(new[:6])),
            [(SHARE_PREFIX + ids, "👪 Share"), (ALWAYS_PREFIX + ids, "Always share"), (PRIVATE_ID, "Keep private")],
            replies.share_fallback(name))


def _handle_button(button_id: str, user: dict, deps: Deps) -> str:
    repo = deps.repo
    uid = user["id"]
    if button_id == PRIVATE_ID:
        return replies.KEPT_PRIVATE
    if not button_id.startswith((SHARE_PREFIX, ALWAYS_PREFIX)):
        return replies.HELP
    g = repo.active_group(uid)
    if not g:
        return replies.FAMILY_NONE
    n = 0
    for eid in button_id[3:].split(",")[:6]:
        e = repo.get_expense(eid.strip())
        if e and e.user_id == uid:   # only your own expenses, whatever the button says
            repo.update_expense(e.id, group_id=g["id"])
            n += 1
    always = button_id.startswith(ALWAYS_PREFIX)
    if always:
        repo.update_user(uid, auto_share_group_id=g["id"])
        repo.audit(uid, "auto_share_on")
    if not n and not always:
        return replies.SHARE_GONE
    return replies.shared_now(max(n, 1), group_name(deps, g), always)


def _button_id(msg: dict) -> str | None:
    """Reply-button press: Meta sends type 'interactive' (button_reply) or, for template buttons, 'button'."""
    if msg.get("type") == "interactive":
        it = msg.get("interactive") or {}
        return ((it.get("button_reply") or {}).get("id") or (it.get("list_reply") or {}).get("id"))
    if msg.get("type") == "button":
        return (msg.get("button") or {}).get("payload")
    return None


# ---------------- entry point ----------------

def handle_message(msg: dict, deps: Deps) -> None:
    phone = msg.get("from") or (msg.get("_conversation") or {}).get("phone_number")
    if not phone:
        log.warning("message without sender; skipped")
        return
    outbox: list[str] = []
    token = _NEW_EXPENSES.set([])
    try:
        user = _handle_message(msg, deps, phone, outbox.append)
        offer = _share_offer(user, deps) if user else None
    finally:
        _NEW_EXPENSES.reset(token)
    _flush(deps, phone, outbox, offer)


def _flush(deps: Deps, phone: str, outbox: list[str], offer) -> None:
    """Send the replies; when there's a share offer, attach buttons to the last reply."""
    if not offer:
        for body in outbox:
            deps.messenger.send_text(phone, body)
        return
    question, buttons, fallback = offer
    for body in outbox[:-1]:
        deps.messenger.send_text(phone, body)
    last = (outbox[-1] + "\n\n" if outbox else "") + question
    send_buttons = getattr(deps.messenger, "send_buttons", None)
    if send_buttons and len(last) <= 1024:
        try:
            send_buttons(phone, last, buttons)
            return
        except Exception as exc:  # noqa: BLE001  fall back to plain text
            log.warning("buttons failed: %s", exc.__class__.__name__)
    deps.messenger.send_text(phone, (outbox[-1] + "\n\n" if outbox else "") + fallback)


def _handle_message(msg: dict, deps: Deps, phone: str, send) -> dict | None:
    user, is_new = _get_or_create_user(deps, phone)
    kind = msg.get("type")
    text = ((msg.get("text") or {}).get("body") or "").strip()

    if not user.get("consent_at"):
        if not is_new and compact(text) in CONSENT_WORDS:
            deps.repo.set_consent(user["id"])
            deps.repo.audit(user["id"], "consent")
            extra = ""
            inv = deps.repo.pending_invite(phone_hash(deps, phone))
            if inv:
                extra = "\n\nYou also have a family invite waiting: reply *join* to accept."
                deps.repo.mark_invite_notified(inv["id"], deps.now())
            send(replies.CONSENT_THANKS + extra)
        else:
            send(replies.WELCOME if is_new else replies.NEED_CONSENT)
        return None

    if deps.repo.bump_usage(user["id"], deps.now().date()) > deps.max_inputs_per_day:
        send(replies.LIMIT)
        return None

    pressed = _button_id(msg)
    if pressed:
        send(_handle_button(pressed, user, deps))
        return None
    mime = ((msg.get(kind) or {}).get("mime_type") or "").lower() if kind else ""
    if kind == "image" or (kind == "document" and mime.startswith("image/")):
        send(_handle_image(msg, user, deps))
    elif kind == "document" and (mime == "application/pdf" or not mime):
        send(_handle_pdf(msg, user, deps))
    elif kind in ("audio", "voice"):
        send(_handle_audio(msg, user, deps))
    elif kind == "text":
        _handle_text(text, msg, user, phone, deps, send)
        if compact(text) in ("join", "familydecline", "decline") or text.lower().startswith("family"):
            return user
    else:
        send(replies.UNSUPPORTED_FILE)
    _remind_invite(user, phone, deps, send)
    return user


INVITE_REMIND_EVERY = timedelta(hours=12)


def _remind_invite(user: dict, phone: str, deps: Deps, send) -> None:
    """If someone invited this person to a family group, tell them on their next message,
    at most every 12 hours, until they join or decline."""
    try:
        if deps.repo.active_group(user["id"]):
            return
        inv = deps.repo.pending_invite(phone_hash(deps, phone))
        if not inv:
            return
        last = inv.get("notified_at")
        if isinstance(last, str):
            last = datetime.fromisoformat(last.replace("Z", "+00:00"))
        if last and deps.now() - last < INVITE_REMIND_EVERY:
            return
        group = deps.repo.get_group(inv["group_id"])
        if not group:
            return
        hint = member_label(deps, inv["invited_by"], user["id"])
        send(replies.family_invite_reminder(group_name(deps, group), hint))
        deps.repo.mark_invite_notified(inv["id"], deps.now())
    except Exception as exc:  # noqa: BLE001  a reminder must never break the main reply
        log.warning("invite reminder failed: %s", exc.__class__.__name__)


# ---------------- screenshots and bills ----------------

def _download(msg: dict, deps: Deps) -> tuple[bytes, str]:
    return deps.messenger.download_media(msg, deps.max_media_bytes)


def _log_media_error(exc: Exception, what: str) -> None:
    # Log only the error type and our own safe messages: httpx errors include signed media URLs.
    safe = exc.__class__.__name__ in ("MediaError", "ImportError", "ModuleNotFoundError", "ValueError")
    log.error("%s failed: %s %s", what, exc.__class__.__name__, str(exc)[:120] if safe else "")


def _handle_image(msg: dict, user: dict, deps: Deps) -> str:
    try:
        data, _ = _download(msg, deps)
        lines = deps.ocr(data)
        del data  # the image is never kept
    except Exception as exc:  # noqa: BLE001
        _log_media_error(exc, "image")
        return replies.UNREADABLE
    p = parse_lines(lines, now=deps.now())
    if p.status in (Status.FAILED, Status.PENDING):
        return replies.status_not_logged(p.status.value, p.amount_paise)
    if not p.is_complete:
        p = _ai_payment(lines, "payment screenshot", deps) or p
    if not p.is_complete:
        return replies.UNREADABLE
    return record_payment(p, user, deps, source="screenshot")


def _handle_pdf(msg: dict, user: dict, deps: Deps) -> str:
    if deps.pdf_to_lines is None:
        return replies.UNSUPPORTED_FILE
    try:
        data, _ = _download(msg, deps)
        lines = deps.pdf_to_lines(data, deps.ocr)
        del data
    except Exception as exc:  # noqa: BLE001
        _log_media_error(exc, "pdf")
        return replies.UNREADABLE_PDF
    p = parse_bill(lines, now=deps.now())
    if not p.is_complete:
        p = _ai_payment(lines, "bill or invoice PDF", deps) or p
    if not p.is_complete:
        return replies.UNREADABLE_PDF
    return record_payment(p, user, deps, source="pdf")


def _ai_payment(lines: list[str], kind: str, deps: Deps) -> ParsedPayment | None:
    if deps.extractor is None or not lines:
        return None
    r = deps.extractor.extract_payment(mask_sensitive("\n".join(lines)), kind)
    if not r or not r.get("is_payment"):
        return None
    try:
        amount = round(float(r.get("amount") or 0) * 100)
        payee = (r.get("payee") or "").strip()[:80]
        day = datetime.strptime((r.get("date") or "").strip(), "%Y-%m-%d")
        hh, mm = 12, 0
        if re.fullmatch(r"\d{1,2}:\d{2}", (r.get("time") or "").strip()):
            hh, mm = map(int, r["time"].strip().split(":"))
        at = day.replace(hour=hh, minute=mm, tzinfo=IST)
    except (ValueError, TypeError):
        return None
    now = deps.now()
    if not (0 < amount < MAX_AMOUNT_PAISE) or not payee or at > now + timedelta(days=1) or at.year < now.year - 2:
        return None
    status = {"success": Status.SUCCESS, "failed": Status.FAILED, "pending": Status.PENDING}.get(
        r.get("status"), Status.SUCCESS)
    return ParsedPayment(
        app=App.UNKNOWN, status=status, amount_paise=amount, payee_name=payee, occurred_at=at,
        direction=Direction.CREDIT if r.get("direction") == "received" else Direction.DEBIT,
        is_refund=bool(r.get("is_refund")), warnings=["ai_extracted"])


def _dedupe_key(p: ParsedPayment) -> tuple[str, str]:
    if p.utr:
        return "utr", p.utr
    minute = p.occurred_at.astimezone(IST).strftime("%Y-%m-%dT%H:%M")
    return "fp", f"{p.direction.value}|{p.amount_paise}|{compact(p.payee_name or '')}|{minute}"


def record_payment(p: ParsedPayment, user: dict, deps: Deps, source: str = "screenshot") -> str:
    """Save one parsed payment and return the reply text."""
    if p.status in (Status.FAILED, Status.PENDING):
        return replies.status_not_logged(p.status.value, p.amount_paise)
    if not p.is_complete:
        return replies.UNREADABLE

    uid = user["id"]
    repo = deps.repo
    hk = deps.hmac_key
    utr_hmac = crypto.keyed_hash(hk, "utr", p.utr) if p.utr else None
    kind, value = _dedupe_key(p)
    dedupe_hmac = crypto.keyed_hash(hk, kind, value)

    existing = (repo.find_expense_by_utr(uid, utr_hmac) if utr_hmac else None) or \
        repo.find_expense_by_dedupe(uid, dedupe_hmac)
    shown = display_name(p.payee_name)
    if existing:
        return replies.already_logged(existing.amount_paise, shown, existing.occurred_at)

    dek = dek_for(deps, uid)
    match_src = p.payee_vpa if p.payee_vpa and "@" in p.payee_vpa else p.payee_name
    payee_hmac = crypto.keyed_hash(hk, "payee", compact(match_src))
    payee = repo.find_payee(uid, payee_hmac)
    if payee:
        category = payee.default_category
        shown = crypto.decrypt_field(dek, payee.display_name_enc, "payees.display_name") or shown
    else:
        category = categorize(p.payee_name, p.payee_vpa, p.category_hint)
        payee = repo.upsert_payee(Payee(
            id=str(uuid.uuid4()), user_id=uid, match_hmac=payee_hmac, display_name_enc=None,
            raw_name_enc=crypto.encrypt_field(dek, shown, "payees.raw_name"), default_category=category))

    is_credit = p.direction == Direction.CREDIT
    group_id = _share_target(deps, user) if (not is_credit or p.is_refund) else None
    expense = _track(repo.insert_expense(Expense(
        id=str(uuid.uuid4()), user_id=uid, direction=p.direction.value, is_refund=p.is_refund,
        amount_paise=p.amount_paise, occurred_at=p.occurred_at, category=category, payee_id=payee.id,
        source=source, app=p.app.value if p.app != App.UNKNOWN else None, utr_hmac=utr_hmac,
        dedupe_hmac=dedupe_hmac, status="confirmed" if (category or is_credit) else "needs_review",
        group_id=group_id)))

    if is_credit:
        return replies.refund_noted(p.amount_paise, shown, category) if p.is_refund \
            else replies.money_received(p.amount_paise, shown)
    if category is None:
        repo.ask(uid, "new_payee", expense.id)
        return replies.who_is(shown, p.amount_paise)
    return replies.logged(p.amount_paise, shown, category, p.occurred_at, shared=bool(group_id))


# ---------------- voice and typed entries ----------------

def _handle_audio(msg: dict, user: dict, deps: Deps) -> str:
    kind = msg.get("type")
    transcript = (((msg.get("kapso") or {}).get("transcript") or {}).get("text") or "").strip()
    if not transcript and deps.transcriber is not None:
        try:
            data, ctype = _download(msg, deps)
            mime = ctype or (msg.get(kind) or {}).get("mime_type", "audio/ogg")
            transcript = deps.transcriber.transcribe(data, mime.split(";")[0]) or ""
            del data  # the audio is never kept
        except Exception as exc:  # noqa: BLE001
            _log_media_error(exc, "audio")
            transcript = ""
    if not transcript:
        return replies.VOICE_UNAVAILABLE
    return replies.heard(transcript) + record_entries(transcript, msg, user, deps, source="voice")


def record_entries(text: str, msg: dict, user: dict, deps: Deps, source: str = "text") -> str:
    uid = user["id"]
    repo = deps.repo
    now = deps.now()
    parsed = parse_text(text, spoken=(source == "voice"))
    if not parsed.entries and deps.extractor is not None and looks_like_amount(text):
        ai = deps.extractor.extract_entries(mask_sensitive(text))
        if ai:
            for e in ai.get("entries") or []:
                try:
                    amt = round(float(e.get("amount") or 0) * 100)
                    off = max(-7, min(0, int(e.get("day_offset") or 0)))
                except (TypeError, ValueError):
                    continue
                if 0 < amt < MAX_AMOUNT_PAISE:
                    parsed.entries.append(Entry(amt, (e.get("what") or "Cash").strip().title()[:40], off))
            parsed.note = (ai.get("note") or "").strip()[:120] or parsed.note

    dek = dek_for(deps, uid)
    previous = repo.last_expense(uid)
    note_reply = ""
    if parsed.note and source == "voice" and previous and \
            now - previous.created_at.astimezone(IST) <= NOTE_WINDOW:
        repo.update_expense(previous.id, note_enc=crypto.encrypt_field(dek, parsed.note, "expenses.note"))
        name = payee_label(deps, repo.get_payee(previous.payee_id), dek) if previous.payee_id else "payee"
        note_reply = replies.note_added(parsed.note, previous.amount_paise, name)
        parsed.note = None

    if not parsed.entries:
        return note_reply or replies.NO_AMOUNT

    msg_id = msg.get("id") or str(uuid.uuid4())
    group_id = _share_target(deps, user)
    many = len(parsed.entries) > 1
    saved: list[tuple[int, str, str | None]] = []
    ask_for: Expense | None = None
    for i, entry in enumerate(parsed.entries[:10]):
        label = entry.label or "Cash"
        payee_hmac = crypto.keyed_hash(deps.hmac_key, "payee", compact(label))
        payee = repo.find_payee(uid, payee_hmac)
        if payee:
            category = payee.default_category
            label = crypto.decrypt_field(dek, payee.display_name_enc, "payees.display_name") or label
        else:
            category = categorize(label)
            payee = repo.upsert_payee(Payee(
                id=str(uuid.uuid4()), user_id=uid, match_hmac=payee_hmac, display_name_enc=None,
                raw_name_enc=crypto.encrypt_field(dek, label, "payees.raw_name"), default_category=category))
        if category is None and many:
            category = "Other"  # don't ask several questions at once
        note = parsed.note if (i == 0 and parsed.note) else None
        exp = _track(repo.insert_expense(Expense(
            id=str(uuid.uuid4()), user_id=uid, direction="debit", is_refund=False,
            amount_paise=entry.amount_paise, occurred_at=now + timedelta(days=entry.day_offset),
            category=category, payee_id=payee.id, source=source, app=None, utr_hmac=None,
            dedupe_hmac=crypto.keyed_hash(deps.hmac_key, "msg", f"{msg_id}:{i}"),
            note_enc=crypto.encrypt_field(dek, note, "expenses.note") if note else None,
            status="confirmed" if category else "needs_review", group_id=group_id)))
        if category is None:
            ask_for = exp
        saved.append((entry.amount_paise, label, category))

    if ask_for is not None:
        repo.ask(uid, "new_payee", ask_for.id)
        body = replies.who_is(saved[0][1], saved[0][0])
    else:
        body = replies.logged_many(saved, now + timedelta(days=parsed.entries[0].day_offset), parsed.note,
                                   shared=bool(group_id))
    return (note_reply + "\n\n" + body) if note_reply else body


# ---------------- text commands ----------------

def _handle_text(text: str, msg: dict, user: dict, phone: str, deps: Deps, send) -> None:
    uid = user["id"]
    repo = deps.repo
    c = compact(text)
    low = " ".join(text.lower().split())
    q = repo.open_question(uid)

    if c in ("confirmdelete", "deleteconfirm") and q and q.kind == "confirm_delete":
        _delete_everything(user, deps)
        send(replies.DELETED)
        return
    if c in ("deletemydata", "deleteall", "deleteeverything", "deleteaccount"):
        repo.ask(uid, "confirm_delete", None)
        send(replies.DELETE_CONFIRM)
        return
    if c in ("help", "?", "hi", "hello", "namaste", "menu", "start"):
        send(replies.HELP)
        return
    if c in ("undo", "cancel", "galat", "remove", "hatao"):
        last = repo.last_expense(uid)
        if not last:
            send(replies.NOTHING_TO_UNDO)
            return
        repo.delete_expense(last.id)
        name = payee_label(deps, repo.get_payee(last.payee_id)) if last.payee_id else "entry"
        send(replies.undone(last.amount_paise, name))
        return
    if c in ("summary", "hisaab", "hisab", "total", "report"):
        send(month_summary(deps, uid))
        return
    if c in ("dashboard", "login", "link", "web", "charts"):
        send(replies.dashboard_link(make_login_link(deps, uid)))
        return
    if c in ("export", "download", "csv", "excel"):
        send(replies.export_link(make_login_link(deps, uid)))
        return
    if low.startswith("family") or c in ("join", "ghar", "share", "decline"):
        send(_family(low, user, phone, deps))
        return
    is_option = c.isdigit() and 1 <= int(c) <= len(QUESTION_OPTIONS)
    if q and q.kind == "new_payee" and q.ref_id and (is_option or not looks_like_amount(text)):
        _answer_new_payee(text, q, uid, deps, send)
        return
    if looks_like_amount(text):
        send(record_entries(text, msg, user, deps, source="text"))
        return
    send(replies.HELP)


def _answer_new_payee(text: str, q, uid: str, deps: Deps, send) -> None:
    repo = deps.repo
    category, label = category_from_reply(text)
    expense = repo.get_expense(q.ref_id)
    if expense is None or expense.user_id != uid:
        repo.resolve(q.id)
        send(replies.HELP)
        return
    dek = dek_for(deps, uid)
    payee = repo.get_payee(expense.payee_id) if expense.payee_id else None
    raw = crypto.decrypt_field(dek, payee.raw_name_enc, "payees.raw_name") if payee else "this payee"
    if payee:
        payee.default_category = category
        if label:
            payee.display_name_enc = crypto.encrypt_field(dek, label, "payees.display_name")
        repo.upsert_payee(payee)
    repo.update_expense(expense.id, category=category, status="confirmed")
    expense.status, expense.category = "confirmed", category
    _track(expense)
    repo.resolve(q.id)
    send(replies.payee_saved(raw, category, label))


def month_bounds(now: datetime, offset: int = 0) -> tuple[datetime, datetime]:
    y, m = now.year, now.month + offset
    while m < 1:
        y, m = y - 1, m + 12
    while m > 12:
        y, m = y + 1, m - 12
    start = datetime(y, m, 1, tzinfo=IST)
    end = datetime(y + (m == 12), m % 12 + 1, 1, tzinfo=IST)
    return start, end


def totals(rows: list[Expense]) -> tuple[int, int, dict[str, int], int]:
    spent = sum(e.amount_paise for e in rows if e.direction == "debit")
    refunds = sum(e.amount_paise for e in rows if e.direction == "credit" and e.is_refund)
    by_cat: dict[str, int] = defaultdict(int)
    for e in rows:
        if e.direction == "debit":
            by_cat[e.category or "Uncategorised"] += e.amount_paise
        elif e.is_refund:
            by_cat[e.category or "Uncategorised"] -= e.amount_paise
    entries = sum(1 for e in rows if e.direction == "debit")
    return spent, refunds, by_cat, entries


def month_summary(deps: Deps, uid: str) -> str:
    start, end = month_bounds(deps.now())
    spent, refunds, by_cat, entries = totals(deps.repo.month_expenses(uid, start, end))
    ordered = sorted(((k, v) for k, v in by_cat.items() if v > 0), key=lambda kv: -kv[1])
    return replies.summary(f"{start.strftime('%B')} so far", spent, refunds, ordered, entries)


def make_login_link(deps: Deps, uid: str) -> str:
    token = secrets.token_urlsafe(32)
    deps.repo.create_login_link(hashlib.sha256(token.encode()).hexdigest(), uid,
                                datetime.now(timezone.utc) + LOGIN_TTL)
    deps.repo.audit(uid, "login_link")
    return f"{deps.dashboard_url.rstrip('/')}/login?t={token}"


def _delete_everything(user: dict, deps: Deps) -> None:
    uid = user["id"]
    g = deps.repo.active_group(uid)
    if g:
        _leave_group(g, uid, deps)
    deps.repo.audit(uid, "delete_all")
    deps.repo.delete_user(uid)


# ---------------- family ----------------

def group_name(deps: Deps, g: dict) -> str:
    try:
        return crypto.decrypt_field(dek_for(deps, g["created_by"]), g["name_enc"], "groups.name") or "your family"
    except Exception:  # noqa: BLE001
        return "your family"


def member_label(deps: Deps, member_uid: str, viewer_uid: str) -> str:
    if member_uid == viewer_uid:
        return "You"
    enc = deps.repo.get_phone_enc(member_uid)
    if enc:
        try:
            digits = crypto.decrypt_field(dek_for(deps, member_uid), enc, "users.phone") or ""
            return f"••{digits[-4:]}"
        except Exception:  # noqa: BLE001
            pass
    return "Member"


def _leave_group(g: dict, uid: str, deps: Deps) -> None:
    repo = deps.repo
    others = [m["user_id"] for m in repo.group_members(g["id"]) if m["user_id"] != uid]
    if g.get("created_by") == uid and others:
        # Hand the group to another member; re-encrypt its name with their key.
        name = group_name(deps, g)
        new_owner = others[0]
        repo.update_group(g["id"], created_by=new_owner,
                          name_enc=crypto.encrypt_field(dek_for(deps, new_owner), name, "groups.name"))
    repo.remove_member(g["id"], uid)


def _family(low: str, user: dict, phone: str, deps: Deps) -> str:
    repo = deps.repo
    uid = user["id"]
    g = repo.active_group(uid)
    words = low.split()
    sub = words[1] if len(words) > 1 and words[0] == "family" else words[0]

    if sub in ("family", "help"):
        if g:
            n = len(repo.group_members(g["id"]))
            return f"You're in *{group_name(deps, g)}* ({n} member{'s' if n != 1 else ''}).\n\n" + replies.FAMILY_HELP
        return replies.FAMILY_HELP

    if sub == "create":
        if g:
            return replies.FAMILY_ALREADY
        name = " ".join(words[2:]).strip().title()[:40] or "My Family"
        gid = repo.create_group(crypto.encrypt_field(dek_for(deps, uid), name, "groups.name"), uid)
        repo.add_member(gid, uid, "owner")
        repo.audit(uid, "group_create")
        return replies.family_created(name)

    if sub == "invite":
        if not g:
            return replies.FAMILY_NONE
        if g.get("created_by") != uid:
            return replies.FAMILY_NOT_OWNER
        number = normalize_phone(" ".join(words[2:]))
        if not (11 <= len(number) <= 15):
            return replies.FAMILY_BAD_NUMBER
        if number == normalize_phone(phone):
            return "That's your own number."
        invitee_hash = crypto.keyed_hash(deps.hmac_key, "phone", number)
        repo.create_invite(g["id"], invitee_hash, uid,
                           crypto.encrypt_field(dek_for(deps, uid), number, "group_invites.phone"))
        repo.audit(uid, "group_invite")
        sent = tried = False
        if repo.get_user_by_phone_hmac(invitee_hash):  # they've talked to Bhejo, so a message may reach them
            tried = True
            try:
                deps.messenger.send_text(number, replies.family_invite_message(
                    f"••{normalize_phone(phone)[-4:]}", group_name(deps, g)))
                sent = True
            except Exception as exc:  # noqa: BLE001
                log.warning("invite message failed: %s", exc.__class__.__name__)
        if sent:
            inv = repo.pending_invite(invitee_hash)
            if inv:
                repo.mark_invite_notified(inv["id"], deps.now())
        return replies.family_invited(sent, tried)

    if sub == "decline":
        inv = repo.pending_invite(phone_hash(deps, phone))
        if not inv:
            return replies.FAMILY_NO_INVITE
        repo.delete_invite(inv["id"])
        repo.audit(uid, "group_decline")
        return replies.FAMILY_DECLINED

    if sub == "join":
        inv = repo.pending_invite(phone_hash(deps, phone))
        if not inv:
            return replies.FAMILY_NO_INVITE
        if g:
            return replies.FAMILY_ALREADY
        group = repo.get_group(inv["group_id"])
        if not group:
            repo.delete_invite(inv["id"])
            return replies.FAMILY_NO_INVITE
        repo.add_member(group["id"], uid, "member")
        repo.delete_invite(inv["id"])
        repo.audit(uid, "group_join")
        name = group_name(deps, group)
        enc = repo.get_phone_enc(group["created_by"])
        if enc:
            try:
                owner_phone = crypto.decrypt_field(dek_for(deps, group["created_by"]), enc, "users.phone")
                deps.messenger.send_text(owner_phone, replies.family_member_joined(name))
            except Exception as exc:  # noqa: BLE001
                log.warning("join notice failed: %s", exc.__class__.__name__)
        return replies.family_joined(name)

    if not g:
        return replies.FAMILY_NONE
    name = group_name(deps, g)

    if sub in ("ghar", "share"):
        last = repo.last_expense(uid)
        if not last:
            return "Nothing to share yet."
        repo.update_expense(last.id, group_id=g["id"])
        label = payee_label(deps, repo.get_payee(last.payee_id)) if last.payee_id else "entry"
        return replies.family_shared(last.amount_paise, label, name)

    if sub == "auto":
        on = len(words) > 2 and words[2] in ("on", "haan", "yes", "chalu")
        repo.update_user(uid, auto_share_group_id=g["id"] if on else None)
        return replies.AUTO_ON if on else replies.AUTO_OFF

    if sub in ("summary", "hisaab", "total"):
        start, end = month_bounds(deps.now())
        rows = repo.group_expenses(g["id"], start, end)
        spent, refunds, by_cat, entries = totals(rows)
        per: dict[str, int] = {m["user_id"]: 0 for m in repo.group_members(g["id"])}
        for e in rows:
            per[e.user_id] = per.get(e.user_id, 0) + (
                e.amount_paise if e.direction == "debit" else (-e.amount_paise if e.is_refund else 0))
        by_member = [(member_label(deps, m, uid), v) for m, v in sorted(per.items(), key=lambda kv: -kv[1])]
        ordered = sorted(((k, v) for k, v in by_cat.items() if v > 0), key=lambda kv: -kv[1])
        return replies.summary(f"{name} · {start.strftime('%B')} so far", spent, refunds, ordered, entries, by_member)

    if sub == "leave":
        _leave_group(g, uid, deps)
        repo.audit(uid, "group_leave")
        return replies.family_left(name)

    return replies.FAMILY_HELP
