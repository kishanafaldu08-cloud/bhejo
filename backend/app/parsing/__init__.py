"""Turn OCR lines from a payment screenshot into a ParsedPayment."""

from __future__ import annotations

from datetime import datetime

from . import cred, gpay, paytm
from .detect import detect_app
from .models import App, Direction, ParsedPayment, Status

__all__ = ["parse_lines", "ParsedPayment", "App", "Direction", "Status"]

_PARSERS = {App.GPAY: gpay.parse, App.CRED: cred.parse, App.PAYTM: paytm.parse}


def parse_lines(lines: list[str], now: datetime | None = None) -> ParsedPayment:
    lines = [ln.strip() for ln in lines if ln and ln.strip()]
    app = detect_app(lines)
    parser = _PARSERS.get(app)
    if parser is None:
        return ParsedPayment(app=app, warnings=["unsupported_app"])
    return parser(lines, now)
