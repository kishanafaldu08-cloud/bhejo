"""CRED payment screens: merchant payments (amazon, ajio) and bill payments."""

from __future__ import annotations

import re
from datetime import datetime

from .common import amount_only, compact, find_datetime, tidy_name, utr_after
from .models import App, Direction, ParsedPayment, Status

_NOISE = {"amount", "paymentsuccessful", "successful", "transactiondetail", "upi", "checkbalance"}
_CRED_ID = re.compile(r"[0-9a-z]{8}-[0-9a-z]{4}-[0-9a-z]{4}-[0-9a-z]{4}-?[0-9a-z]{0,12}", re.I)


def _is_name(line: str) -> bool:
    c = compact(line)
    return (c not in _NOISE and sum(ch.isalpha() for ch in line) >= 2
            and not re.search(r"\d{1,2}:\d{2}", line) and "%" not in line)


def parse(lines: list[str], now: datetime | None = None) -> ParsedPayment:
    p = ParsedPayment(app=App.CRED, direction=Direction.DEBIT)
    text = compact(" ".join(lines))

    if "failed" in text:
        p.status = Status.FAILED
    elif "pending" in text or "processing" in text:
        p.status = Status.PENDING
    elif "successful" in text or "billpaid" in text:
        p.status = Status.SUCCESS

    amt_idx = None
    for i, line in enumerate(lines):
        a = amount_only(line)
        if a and not re.fullmatch(r"\d{6,}", line.strip()):  # skip service/account numbers
            p.amount_paise, amt_idx = a, i
            break

    # Bill payment: "biller" then the biller's name.
    for i, line in enumerate(lines):
        if compact(line) == "biller" and i + 1 < len(lines):
            p.payee_name = tidy_name(lines[i + 1])
            p.category_hint = "Bills"
            break

    if not p.payee_name and amt_idx is not None:
        for line in reversed(lines[:amt_idx]):
            if _is_name(line):
                p.payee_name = tidy_name(line)
                break

    joined = "".join(lines)
    m = _CRED_ID.search(joined.replace(" ", ""))
    if m and "credtransactionid" in text:
        p.provider_ref = m.group(0)
    p.utr = utr_after(lines, "UPI Reference Number")
    p.occurred_at = find_datetime(lines, now)
    return p
