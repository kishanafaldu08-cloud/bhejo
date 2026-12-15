"""Google Pay transaction screens (history detail and the post-payment screen)."""

from __future__ import annotations

import re
from datetime import datetime

from .common import (amount_only, compact, find_datetime, find_vpa, payment_of_amount,
                     spacing_score, tidy_name, utr_after)
from .models import App, Direction, ParsedPayment, Status

_TO = re.compile(r"^\s*to\s*(?!:)(.+)$", re.I)
_FROM = re.compile(r"^\s*from\s*(?!:)(.+)$", re.I)
_LEGAL = re.compile(r"^\s*to\s*:\s*(.+)$", re.I)


def _deposit_name(lines: list[str]) -> str | None:
    """Name from "deposit of money to X's bank account", which may span two lines."""
    joined = " ".join(lines)
    m = re.search(r"deposit\s*of\s*money\s*to\s*(.+?)['’]s\s*bank", joined, re.I)
    return tidy_name(m.group(1)) if m else None


def parse(lines: list[str], now: datetime | None = None) -> ParsedPayment:
    p = ParsedPayment(app=App.GPAY)
    text = compact(" ".join(lines))

    if "failed" in text or "declined" in text:
        p.status = Status.FAILED
    elif "pending" in text or "processing" in text:
        p.status = Status.PENDING
    elif "completed" in text or "paymentsuccessful" in text or "paid" in text:
        p.status = Status.SUCCESS

    header_idx = None
    for i, line in enumerate(lines):
        if _LEGAL.match(line):
            continue
        m = _TO.match(line)
        if m and len(m.group(1).strip()) >= 2:
            p.payee_name = tidy_name(m.group(1))
            header_idx = i
            break
        m = _FROM.match(line)
        if m and len(m.group(1).strip()) >= 2:
            p.payee_name = tidy_name(m.group(1))
            p.direction = Direction.CREDIT
            header_idx = i
            break

    # OCR sometimes drops spaces in the header ("ToSWADLIVEDHOKLA"); the deposit
    # sentence often keeps them. Use whichever reads better when they're the same name.
    dep = _deposit_name(lines)
    if dep and p.payee_name and compact(dep) == compact(p.payee_name):
        if spacing_score(dep) > spacing_score(p.payee_name):
            p.payee_name = dep
    elif dep and not p.payee_name:
        p.payee_name = dep

    header_amount = None
    start = header_idx + 1 if header_idx is not None else 0
    for line in lines[start:start + 4]:
        header_amount = amount_only(line)
        if header_amount:
            break
    card_amount = payment_of_amount(lines)

    if card_amount and header_amount and card_amount != header_amount:
        p.warnings.append("amount_mismatch_used_card")
        p.amount_paise, p.amount_confirmed = card_amount, True
    elif card_amount:
        # The "Payment of ₹X completed" card is written in plain text, so it is reliable on its own.
        p.amount_paise, p.amount_confirmed = card_amount, True
    else:
        p.amount_paise = header_amount

    for line in lines:
        m = _LEGAL.match(line)
        if m:
            p.payee_legal_name = tidy_name(m.group(1))
        if "@" in line:
            p.payee_vpa = find_vpa(line)

    p.utr = utr_after(lines, "UPI transaction ID")
    p.occurred_at = find_datetime(lines, now)
    if "razorpay" in text:
        p.warnings.append("paid_via_gateway")
    return p
