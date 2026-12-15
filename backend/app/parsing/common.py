"""Helpers shared by the app parsers. OCR text is messy: the rupee sign is often read
as R, ? or #, spaces vanish, and lines split in odd places. Everything here is
written to tolerate that."""

from __future__ import annotations

import re
from datetime import datetime, timedelta, timezone

IST = timezone(timedelta(hours=5, minutes=30))

MONTHS = {m: i for i, m in enumerate(
    ["jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec"], start=1)}


def compact(s: str) -> str:
    """Lowercase with all whitespace removed, for keyword matching."""
    return re.sub(r"\s+", "", s).lower()


def has(lines: list[str], *needles: str) -> bool:
    joined = compact(" ".join(lines))
    return any(compact(n) in joined for n in needles)


# ---------- amounts ----------

_CURRENCY_PREFIX = r"(?:₹|rs\.?|inr|r|\?|#|z|%)?"
_AMOUNT_BODY = r"(\d{1,3}(?:,\d{2,3})+(?:\.\d{1,2})?|\d+(?:\.\d{1,2})?)"
_AMOUNT_ONLY = re.compile(rf"^\s*{_CURRENCY_PREFIX}\s*{_AMOUNT_BODY}\s*$", re.I)


def to_paise(body: str) -> int:
    body = body.replace(",", "")
    if "." in body:
        rupees, frac = body.split(".")
        return int(rupees) * 100 + int(frac.ljust(2, "0")[:2])
    return int(body) * 100


def amount_only(line: str) -> int | None:
    """Paise if the whole line is just an amount (with an optional mangled ₹)."""
    m = _AMOUNT_ONLY.match(line)
    if not m:
        return None
    paise = to_paise(m.group(1))
    return paise if paise > 0 else None


_PAYMENT_OF = re.compile(rf"paymentof{_CURRENCY_PREFIX}{_AMOUNT_BODY}completed", re.I)


def payment_of_amount(lines: list[str]) -> int | None:
    """Google Pay's 'Payment of ₹362.52 completed' card: the most reliable amount."""
    for line in lines:
        m = _PAYMENT_OF.search(compact(line))
        if m:
            return to_paise(m.group(1))
    return None


# ---------- amount in words (Paytm: "Rupees Three Hundred Eighteen Only") ----------

_UNITS = {
    "zero": 0, "one": 1, "two": 2, "three": 3, "four": 4, "five": 5, "six": 6, "seven": 7,
    "eight": 8, "nine": 9, "ten": 10, "eleven": 11, "twelve": 12, "thirteen": 13,
    "fourteen": 14, "fifteen": 15, "sixteen": 16, "seventeen": 17, "eighteen": 18,
    "nineteen": 19, "twenty": 20, "thirty": 30, "forty": 40, "fifty": 50, "sixty": 60,
    "seventy": 70, "eighty": 80, "ninety": 90,
}
_SCALES = {"hundred": 100, "thousand": 1_000, "lakh": 100_000, "lakhs": 100_000,
           "crore": 10_000_000, "crores": 10_000_000}
_TOKENS = sorted(list(_UNITS) + list(_SCALES) + ["and", "paise"], key=len, reverse=True)


def words_to_rupees(text: str) -> int | None:
    """Parse an amount written in words, even with spaces missing ('TwoHundredSixtySix')."""
    s = compact(text)
    s = s.removeprefix("rupees").removesuffix("only")
    if "paise" in s:
        s = s.split("and")[0] if "and" in s else s.split("paise")[0]
    total, current, i = 0, 0, 0
    while i < len(s):
        for tok in _TOKENS:
            if s.startswith(tok, i):
                break
        else:
            return None
        i += len(tok)
        if tok == "and":
            continue
        if tok in _UNITS:
            current += _UNITS[tok]
        elif tok == "hundred":
            current = max(current, 1) * 100
        else:
            total += max(current, 1) * _SCALES[tok]
            current = 0
    value = total + current
    return value or None


# ---------- dates ----------

def _mk(day: int, mon: str, year: int, hour: int, minute: int, ampm: str | None) -> datetime | None:
    month = MONTHS.get(mon.lower()[:3])
    if not month:
        return None
    if ampm:
        ampm = ampm.lower()
        hour = hour % 12 + (12 if ampm == "pm" else 0)
    try:
        return datetime(year, month, day, hour, minute, tzinfo=IST)
    except ValueError:
        return None


_DATE_PATTERNS = [
    # Google Pay: "15 Dec 2026, 4:23pm" / "14 Dec2026,10:59am"
    re.compile(r"(?P<d>\d{1,2})(?P<mon>[a-z]{3})(?P<y>\d{4}),?(?P<h>\d{1,2}):(?P<mi>\d{2})(?P<ap>[ap]m)?"),
    # Paytm: "Paid at 05:16 PM, 28 Nov 2026" / "Receivedat03:55PM,15Dec2026"
    re.compile(r"(?P<h>\d{1,2}):(?P<mi>\d{2})(?P<ap>[ap]m)?,?(?P<d>\d{1,2})(?P<mon>[a-z]{3})(?P<y>\d{4})"),
    # CRED: "04:11pm,21stsep'26"
    re.compile(r"(?P<h>\d{1,2}):(?P<mi>\d{2})(?P<ap>[ap]m),?(?P<d>\d{1,2})(?:st|nd|rd|th)?(?P<mon>[a-z]{3})'(?P<y2>\d{2})"),
]
# CRED bill: "8DEC,4:53PM" (no year)
_NO_YEAR = re.compile(r"(?P<d>\d{1,2})(?P<mon>[a-z]{3}),(?P<h>\d{1,2}):(?P<mi>\d{2})(?P<ap>[ap]m)")


def find_datetime(lines: list[str], now: datetime | None = None) -> datetime | None:
    now = now or datetime.now(IST)
    for line in lines:
        c = compact(line)
        for pat in _DATE_PATTERNS:
            m = pat.search(c)
            if m:
                g = m.groupdict()
                year = int(g["y"]) if g.get("y") else 2000 + int(g["y2"])
                dt = _mk(int(g["d"]), g["mon"], year, int(g["h"]), int(g["mi"]), g.get("ap"))
                if dt:
                    return dt
    for line in lines:
        m = _NO_YEAR.search(compact(line))
        if m:
            g = m.groupdict()
            dt = _mk(int(g["d"]), g["mon"], now.year, int(g["h"]), int(g["mi"]), g["ap"])
            if dt and dt > now + timedelta(days=1):  # a future date means it was last year
                dt = dt.replace(year=now.year - 1)
            if dt:
                return dt
    return None


# ---------- ids ----------

_UTR = re.compile(r"(?<!\d)(\d{12})(?!\d)")


def utr_after(lines: list[str], label: str) -> str | None:
    """A 12-digit UPI reference on the label's line or the line after it."""
    lab = compact(label)
    for i, line in enumerate(lines):
        if lab in compact(line):
            for cand in (line, lines[i + 1] if i + 1 < len(lines) else ""):
                m = _UTR.search(cand.replace(" ", ""))
                if m:
                    return m.group(1)
    return None


_VPA = re.compile(r"([a-z0-9.\-_*•]*@[a-z0-9]+?)(?=ongoo|ongpay|$)", re.I)


def find_vpa(line: str) -> str | None:
    c = compact(line).replace("upiid:", "").replace("upiid", "")
    c = c.replace("upl", "upi")
    m = _VPA.search(c)
    if not m:
        return None
    vpa = m.group(1).replace("…", "").lstrip(".")
    vpa = re.sub(r"^[.•*]+", "", vpa)
    return vpa or None


# ---------- names ----------

def tidy_name(name: str) -> str:
    name = re.sub(r"\s+", " ", name).strip(" .:-")
    return name


def spacing_score(name: str) -> float:
    """Higher when a name keeps its word spaces (OCR sometimes drops them)."""
    letters = sum(ch.isalpha() for ch in name) or 1
    return name.count(" ") / letters


def display_name(name: str) -> str:
    """'SWAD LIVE DHOKLA' -> 'Swad Live Dhokla'; leaves mixed case alone."""
    if name.isupper():
        return " ".join(w.capitalize() for w in name.split())
    return name
