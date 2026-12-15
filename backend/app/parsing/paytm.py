"""Paytm 'Paid Successfully' and 'Money Received' screens."""

from __future__ import annotations

import re
from datetime import datetime

from .common import amount_only, compact, find_datetime, find_vpa, tidy_name, utr_after, words_to_rupees
from .models import App, Direction, ParsedPayment, Status

_AVATAR = re.compile(r"^[A-Z]{1,3}$")
_KNOWN_TAGS = {"food", "groceries", "shopping", "travel", "bills", "fuel", "entertainment",
               "health", "education", "rent", "transfers", "moneyreceived", "others"}


def _party_after(lines: list[str], label: str) -> tuple[str | None, str | None]:
    for i, line in enumerate(lines):
        if compact(line) == label:
            name, vpa = None, None
            for nxt in lines[i + 1:i + 5]:
                if _AVATAR.match(nxt.strip()):
                    continue
                if name is None:
                    name = tidy_name(nxt)
                    continue
                if "@" in nxt:
                    vpa = find_vpa(nxt)
                break
            return name, vpa
    return None, None


def parse(lines: list[str], now: datetime | None = None) -> ParsedPayment:
    p = ParsedPayment(app=App.PAYTM)
    text = compact(" ".join(lines))

    if "moneyreceived" in text or "receivedat" in text:
        p.direction = Direction.CREDIT
    if "failed" in text:
        p.status = Status.FAILED
    elif "pending" in text:
        p.status = Status.PENDING
    elif "paidsuccessfully" in text or "moneyreceived" in text or "receivedat" in text or "paidat" in text:
        p.status = Status.SUCCESS

    for i, line in enumerate(lines):
        if compact(line) == "amount":
            for nxt in lines[i + 1:i + 3]:
                a = amount_only(nxt)
                if a:
                    p.amount_paise = a
                    break
            break

    words = []
    collecting = False
    for line in lines:
        c = compact(line)
        if c.startswith("rupees"):
            collecting = True
        if collecting:
            words.append(line)
            if c.endswith("only"):
                break
    if words:
        w = words_to_rupees(" ".join(words))
        if w:
            if p.amount_paise is None:
                p.amount_paise = w * 100
            p.amount_confirmed = p.amount_paise == w * 100
            if not p.amount_confirmed:
                p.warnings.append("amount_words_disagree")

    label = "from" if p.direction == Direction.CREDIT else "to"
    p.payee_name, p.payee_vpa = _party_after(lines, label)

    for line in lines:
        c = compact(line)
        if c.startswith("refundfor"):
            p.is_refund = True
        if c in _KNOWN_TAGS and c != "moneyreceived" and p.category_hint is None:
            p.category_hint = line.strip().title()

    p.utr = utr_after(lines, "UPI Ref No")
    p.occurred_at = find_datetime(lines, now)
    return p
