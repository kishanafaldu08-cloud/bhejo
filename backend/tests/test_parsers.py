"""Parser tests against OCR text from real screenshots (names and numbers anonymised)."""

import json
from datetime import datetime
from pathlib import Path

import pytest

from app.categorize import categorize
from app.parsing import parse_lines
from app.parsing.common import compact, words_to_rupees

DATA = json.loads((Path(__file__).parent / "fixtures" / "screenshots_ocr.json").read_text())
NOW = datetime.fromisoformat(DATA["reference_now"])


@pytest.mark.parametrize("case", DATA["cases"], ids=[c["name"] for c in DATA["cases"]])
def test_screenshot(case):
    exp = case["expected"]
    p = parse_lines(case["lines"], now=NOW)
    assert p.app.value == exp["app"]
    assert p.direction.value == exp["direction"]
    assert p.status.value == "success"
    assert p.amount_paise == exp["amount_paise"]
    assert compact(p.payee_name) == compact(exp["payee"])
    assert p.occurred_at.strftime("%Y-%m-%dT%H:%M") == exp["at"]
    assert p.utr == exp["utr"]
    if "vpa_contains" in exp:
        assert exp["vpa_contains"] in (p.payee_vpa or "")
    assert p.is_refund == exp.get("is_refund", False)
    assert categorize(p.payee_name, p.payee_vpa, p.category_hint) == exp["category"]


def test_misread_header_amount_uses_card():
    case = next(c for c in DATA["cases"] if c["name"] == "gpay_person_c_misread_amount")
    p = parse_lines(case["lines"], now=NOW)
    assert p.amount_paise == 9000
    assert p.amount_confirmed


@pytest.mark.parametrize("text,value", [
    ("RupeesTwo HundredSixtySix Only", 266),
    ("Rupees Three Hundred FiftyFive Only", 355),
    ("Rupees One Lakh Twenty Thousand Five Hundred Only", 120500),
    ("Rupees Eighteen Only", 18),
])
def test_words_to_rupees(text, value):
    assert words_to_rupees(text) == value


def test_failed_gpay_is_not_success():
    lines = ["To Some Shop", "R250", "Failed", "15 Dec 2026, 4:23pm", "Having issues?"]
    p = parse_lines(lines, now=NOW)
    assert p.status.value == "failed"


def test_unknown_app():
    p = parse_lines(["hello world", "nothing here"], now=NOW)
    assert p.app.value == "unknown"
