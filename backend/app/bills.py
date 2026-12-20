"""PDF bills and invoices: electricity bills, online order invoices, restaurant bills.
Text PDFs are read directly; scanned PDFs are rendered to an image and OCR'd."""

from __future__ import annotations

import io
import re
from datetime import datetime

from .parsing.common import IST, MONTHS, tidy_name
from .parsing.models import App, Direction, ParsedPayment, Status

_TOTAL_KEYS = [  # most specific first
    "grand total", "amount payable", "net payable", "total payable", "total amount payable",
    "amount due", "total due", "bill amount", "invoice total", "total amount", "net amount",
    "amount paid", "total",
]
_SKIP_TOTAL = ("sub total", "subtotal", "total tax", "total gst", "total discount", "total items",
               "total qty", "total quantity", "total savings")
_AMOUNT = re.compile(r"(?:₹|rs\.?|inr)?\s*(\d{1,3}(?:,\d{2,3})+(?:\.\d{1,2})?|\d+\.\d{2}|\d{2,7})(?![\d/%-])", re.I)
_BRANDS = ["Amazon", "Flipkart", "Swiggy", "Zomato", "Blinkit", "Zepto", "BigBasket", "Myntra", "Ajio",
           "Meesho", "Nykaa", "Uber", "Ola", "Rapido", "Torrent Power", "Tata Power", "Adani Electricity",
           "BESCOM", "MSEDCL", "Airtel", "Jio", "Vodafone Idea", "Apollo", "PharmEasy", "1mg", "Netmeds",
           "DMart", "Reliance", "IRCTC", "MakeMyTrip", "BookMyShow", "Domino's", "McDonald's", "KFC"]
_HEADER_NOISE = ("tax invoice", "invoice", "bill of supply", "receipt", "original for recipient",
                 "duplicate", "page", "gstin", "cin", "pan", "order", "date", "www.", "http")


def pdf_to_lines(data: bytes, ocr=None, max_pages: int = 2) -> list[str]:
    from pypdf import PdfReader

    reader = PdfReader(io.BytesIO(data))
    if reader.is_encrypted:
        try:
            reader.decrypt("")
        except Exception:  # noqa: BLE001
            raise ValueError("password-protected PDF")
    text = "\n".join((p.extract_text() or "") for p in reader.pages[:max_pages])
    lines = [ln.strip() for ln in text.splitlines() if ln.strip()]
    if sum(len(ln) for ln in lines) >= 40 or ocr is None:
        return lines
    # Scanned PDF: render the first page and OCR it.
    import pypdfium2 as pdfium

    page = pdfium.PdfDocument(data)[0]
    pil = page.render(scale=2).to_pil()
    buf = io.BytesIO()
    pil.save(buf, format="PNG")
    return ocr(buf.getvalue())


def _money(s: str) -> int | None:
    vals = []
    for m in _AMOUNT.finditer(s):
        body = m.group(1).replace(",", "")
        if re.fullmatch(r"(19|20)\d{2}", body):  # a year, not an amount
            continue
        rupees, _, frac = body.partition(".")
        vals.append(int(rupees) * 100 + int(frac.ljust(2, "0")[:2] or 0))
    return max(vals) if vals else None


def _total(lines: list[str]) -> int | None:
    low = [ln.lower() for ln in lines]
    for key in _TOTAL_KEYS:
        for i, ln in enumerate(low):
            if key in ln and not any(s in ln for s in _SKIP_TOTAL):
                v = _money(lines[i].split(":")[-1]) or _money(lines[i])
                if v is None and i + 1 < len(lines):
                    v = _money(lines[i + 1])
                if v:
                    return v
    return None


def _date(lines: list[str], now: datetime) -> datetime | None:
    def parse(s: str) -> datetime | None:
        s = s.lower()
        m = re.search(r"\b(\d{1,2})[/\-.](\d{1,2})[/\-.](\d{2,4})\b", s)
        if m:
            d, mo, y = int(m.group(1)), int(m.group(2)), int(m.group(3))
            y += 2000 if y < 100 else 0
            try:
                return datetime(y, mo, d, 12, 0, tzinfo=IST)
            except ValueError:
                return None
        m = re.search(r"\b(\d{4})-(\d{2})-(\d{2})\b", s)
        if m:
            try:
                return datetime(int(m.group(1)), int(m.group(2)), int(m.group(3)), 12, 0, tzinfo=IST)
            except ValueError:
                return None
        m = re.search(r"\b(\d{1,2})(?:st|nd|rd|th)?[\s\-]*([a-z]{3})[a-z]*[\s\-,']*(\d{2,4})\b", s)
        if m and m.group(2) in MONTHS:
            y = int(m.group(3))
            y += 2000 if y < 100 else 0
            try:
                return datetime(y, MONTHS[m.group(2)], int(m.group(1)), 12, 0, tzinfo=IST)
            except ValueError:
                return None
        return None

    preferred = [ln for ln in lines if re.search(r"(invoice|bill|order|payment|txn|transaction)\s*date|dated", ln, re.I)]
    for ln in preferred + [ln for ln in lines if "date" in ln.lower()] + lines:
        dt = parse(ln)
        if dt and dt <= now and dt.year >= now.year - 2:
            return dt
    return None


def _merchant(lines: list[str]) -> str | None:
    text = " ".join(lines).lower()
    for brand in _BRANDS:
        if re.search(rf"(?<![a-z]){re.escape(brand.lower())}(?![a-z])", text):
            return brand
    for key in ("sold by", "seller", "biller", "restaurant", "from"):
        for i, ln in enumerate(lines):
            if ln.lower().startswith(key):
                rest = ln.split(":", 1)[-1].strip() if ":" in ln else (lines[i + 1] if i + 1 < len(lines) else "")
                if sum(c.isalpha() for c in rest) >= 3:
                    return tidy_name(rest.split(",")[0])[:60]
    for ln in lines[:8]:
        low = ln.lower()
        if sum(c.isalpha() for c in ln) >= 3 and not any(n in low for n in _HEADER_NOISE) and not re.search(r"\d{4,}", ln):
            return tidy_name(ln)[:60]
    return None


def parse_bill(lines: list[str], now: datetime | None = None) -> ParsedPayment:
    now = now or datetime.now(IST)
    p = ParsedPayment(app=App.UNKNOWN, direction=Direction.DEBIT, status=Status.SUCCESS)
    p.amount_paise = _total(lines)
    p.payee_name = _merchant(lines)
    p.occurred_at = _date(lines, now)
    text = " ".join(lines).lower()
    if re.search(r"\b(electricity|power|units consumed|kwh|meter)\b", text):
        p.category_hint = "Bills"
    if "refund" in text and "refund policy" not in text:
        p.warnings.append("mentions_refund")
    return p
