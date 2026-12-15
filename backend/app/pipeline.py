"""What happens to one incoming WhatsApp message. Media is processed in memory and
dropped; only the extracted fields are stored, encrypted with the user's key."""

from __future__ import annotations

import logging
import uuid
from collections import defaultdict
from dataclasses import dataclass
from datetime import datetime
from typing import Callable

from . import crypto, replies
from .categorize import categorize, category_from_reply
from .kapso import Messenger
from .parsing import App, Direction, ParsedPayment, Status, parse_lines
from .parsing.common import IST, compact, display_name
from .repo import Expense, Payee, Repo

log = logging.getLogger("bhejo")

CONSENT_WORDS = {"yes", "haan", "ha", "han", "ok", "okay", "agree", "y", "हाँ", "हां"}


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


def _dek(deps: Deps, user_id: str) -> bytes:
    return crypto.unwrap_key(deps.master_key, deps.repo.get_wrapped_dek(user_id), user_id)


def _get_or_create_user(deps: Deps, phone: str) -> tuple[dict, bool]:
    phone_hmac = crypto.keyed_hash(deps.hmac_key, "phone", phone)
    user = deps.repo.get_user_by_phone_hmac(phone_hmac)
    if user:
        return user, False
    dek = crypto.new_data_key()

    def wrapped(uid):
        return crypto.wrap_key(deps.master_key, dek, uid), crypto.KEY_VERSION

    def phone_enc(uid):
        return crypto.encrypt_field(dek, phone, "users.phone")

    return deps.repo.create_user(phone_hmac, phone_enc, wrapped), True


def handle_message(msg: dict, deps: Deps) -> None:
    phone = msg.get("from") or (msg.get("_conversation") or {}).get("phone_number")
    if not phone:
        log.warning("message without sender; skipped")
        return
    send = lambda body: deps.messenger.send_text(phone, body)  # noqa: E731

    user, is_new = _get_or_create_user(deps, phone)
    kind = msg.get("type")
    text = ((msg.get("text") or {}).get("body") or "").strip()

    if not user.get("consent_at"):
        if not is_new and compact(text) in CONSENT_WORDS:
            deps.repo.set_consent(user["id"])
            deps.repo.audit(user["id"], "consent")
            send(replies.CONSENT_THANKS)
        else:
            send(replies.WELCOME if is_new else replies.NEED_CONSENT)
        return

    if deps.repo.bump_usage(user["id"], deps.now().date()) > deps.max_inputs_per_day:
        send(replies.LIMIT)
        return

    if kind == "image":
        _handle_image(msg, user, deps, send)
    elif kind == "text":
        _handle_text(text, user, deps, send)
    elif kind in ("audio", "document"):
        send(replies.NOT_YET)
    else:
        send(replies.HELP)


# ---------------- screenshots ----------------

def _handle_image(msg: dict, user: dict, deps: Deps, send) -> None:
    try:
        data, _ctype = deps.messenger.download_media(msg, deps.max_media_bytes)
        lines = deps.ocr(data)
        del data  # the image is never kept
    except Exception as exc:  # noqa: BLE001
        # Log the error type and our own safe message only: httpx errors include signed media URLs.
        detail = str(exc) if exc.__class__.__name__ in ("MediaError", "ImportError", "ModuleNotFoundError") else ""
        log.error("media/ocr failed: %s %s", exc.__class__.__name__, detail)
        send(replies.UNREADABLE)
        return
    parsed = parse_lines(lines, now=deps.now())
    send(record_payment(parsed, user, deps))


def _dedupe_key(p: ParsedPayment) -> tuple[str, str]:
    if p.utr:
        return "utr", p.utr
    minute = p.occurred_at.astimezone(IST).strftime("%Y-%m-%dT%H:%M")
    return "fp", f"{p.direction.value}|{p.amount_paise}|{compact(p.payee_name or '')}|{minute}"


def record_payment(p: ParsedPayment, user: dict, deps: Deps) -> str:
    """Save one parsed payment and return the reply text."""
    if p.app == App.UNKNOWN or "unsupported_app" in p.warnings:
        return replies.UNREADABLE if p.app == App.UNKNOWN else replies.UNSUPPORTED_APP
    if p.status in (Status.FAILED, Status.PENDING):
        return replies.status_not_logged(p.status.value, p.amount_paise)
    if not p.is_complete:
        return replies.UNREADABLE  # week 1: the Gemini fallback plugs in here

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

    dek = _dek(deps, uid)
    match_src = p.payee_vpa if p.payee_vpa and "@" in p.payee_vpa else p.payee_name
    payee_hmac = crypto.keyed_hash(hk, "payee", compact(match_src))
    payee = repo.find_payee(uid, payee_hmac)
    if payee:
        category = payee.default_category
        label = crypto.decrypt_field(dek, payee.display_name_enc, "payees.display_name")
        shown = label or shown
    else:
        category = categorize(p.payee_name, p.payee_vpa, p.category_hint)
        payee = repo.upsert_payee(Payee(
            id=str(uuid.uuid4()), user_id=uid, match_hmac=payee_hmac, display_name_enc=None,
            raw_name_enc=crypto.encrypt_field(dek, shown, "payees.raw_name"), default_category=category))

    expense = repo.insert_expense(Expense(
        id=str(uuid.uuid4()), user_id=uid, direction=p.direction.value, is_refund=p.is_refund,
        amount_paise=p.amount_paise, occurred_at=p.occurred_at, category=category, payee_id=payee.id,
        source="screenshot", app=p.app.value, utr_hmac=utr_hmac, dedupe_hmac=dedupe_hmac,
        status="confirmed" if category else "needs_review"))

    if p.direction == Direction.CREDIT:
        return replies.refund_noted(p.amount_paise, shown, category) if p.is_refund \
            else replies.money_received(p.amount_paise, shown)
    if category is None:
        repo.ask(uid, "new_payee", expense.id)
        return replies.who_is(shown, p.amount_paise)
    return replies.logged(p.amount_paise, shown, category, p.occurred_at)


# ---------------- text ----------------

def _handle_text(text: str, user: dict, deps: Deps, send) -> None:
    uid = user["id"]
    repo = deps.repo
    c = compact(text)
    q = repo.open_question(uid)

    if c in ("confirmdelete", "deleteconfirm") and q and q.kind == "confirm_delete":
        repo.audit(uid, "delete_all")
        repo.delete_user(uid)
        send(replies.DELETED)
        return
    if c in ("deletemydata", "deleteall", "deleteeverything"):
        repo.ask(uid, "confirm_delete", None)
        send(replies.DELETE_CONFIRM)
        return
    if c in ("help", "?", "hi", "hello", "namaste"):
        send(replies.HELP)
        return
    if c in ("undo", "cancel", "galat", "remove"):
        last = repo.last_expense(uid)
        if not last:
            send(replies.NOTHING_TO_UNDO)
            return
        repo.delete_expense(last.id)
        send(replies.undone(last.amount_paise, _payee_label(deps, uid, last.payee_id)))
        return
    if c in ("summary", "hisaab", "hisab", "total"):
        send(_summary(deps, uid))
        return
    if q and q.kind == "new_payee" and q.ref_id:
        _answer_new_payee(text, q, uid, deps, send)
        return
    send(replies.HELP)


def _payee_label(deps: Deps, uid: str, payee_id: str | None) -> str:
    p = deps.repo.get_payee(payee_id) if payee_id else None
    if not p:
        return "payee"
    dek = _dek(deps, uid)
    return crypto.decrypt_field(dek, p.display_name_enc, "payees.display_name") or \
        crypto.decrypt_field(dek, p.raw_name_enc, "payees.raw_name") or "payee"


def _answer_new_payee(text: str, q, uid: str, deps: Deps, send) -> None:
    repo = deps.repo
    category, label = category_from_reply(text)
    expense = repo.get_expense(q.ref_id)
    if expense is None or expense.user_id != uid:
        repo.resolve(q.id)
        send(replies.HELP)
        return
    dek = _dek(deps, uid)
    payee = repo.get_payee(expense.payee_id) if expense.payee_id else None
    raw = crypto.decrypt_field(dek, payee.raw_name_enc, "payees.raw_name") if payee else "this payee"
    if payee:
        payee.default_category = category
        if label:
            payee.display_name_enc = crypto.encrypt_field(dek, label, "payees.display_name")
        repo.upsert_payee(payee)
    repo.update_expense(expense.id, category=category, status="confirmed")
    repo.resolve(q.id)
    send(replies.payee_saved(raw, category, label))


def _summary(deps: Deps, uid: str) -> str:
    now = deps.now()
    start = now.replace(day=1, hour=0, minute=0, second=0, microsecond=0)
    end = (start.replace(month=start.month % 12 + 1, year=start.year + (start.month == 12)))
    rows = deps.repo.month_expenses(uid, start, end)
    spent = sum(e.amount_paise for e in rows if e.direction == "debit")
    refunds = sum(e.amount_paise for e in rows if e.direction == "credit" and e.is_refund)
    by_cat: dict[str, int] = defaultdict(int)
    for e in rows:
        if e.direction == "debit":
            by_cat[e.category or "Uncategorised"] += e.amount_paise
        elif e.is_refund:
            by_cat[e.category or "Uncategorised"] -= e.amount_paise
    ordered = sorted(((k, v) for k, v in by_cat.items() if v > 0), key=lambda kv: -kv[1])
    entries = sum(1 for e in rows if e.direction == "debit")
    return replies.summary(start.strftime("%B"), spent, refunds, ordered, entries)
