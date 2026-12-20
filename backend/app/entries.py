"""Expenses typed or spoken in Hinglish: '50 chai, 300 petrol', 'kal 200 ka doodh',
'ye mummy ki dawai thi aur 50 ki chai cash mein'. Rules first; the optional AI
extractor is used only when the rules find nothing but the text clearly has an amount."""

from __future__ import annotations

import re
from dataclasses import dataclass, field

_NUM_WORDS = {
    "ek": 1, "do": 2, "teen": 3, "char": 4, "chaar": 4, "paanch": 5, "panch": 5, "chhe": 6, "che": 6,
    "saat": 7, "aath": 8, "nau": 9, "das": 10, "bees": 20, "tees": 30, "chalis": 40, "pachas": 50,
    "pachaas": 50, "saath": 60, "sattar": 70, "assi": 80, "nabbe": 90,
    "one": 1, "two": 2, "three": 3, "four": 4, "five": 5, "six": 6, "seven": 7, "eight": 8, "nine": 9,
    "ten": 10, "twenty": 20, "thirty": 30, "forty": 40, "fifty": 50, "sixty": 60, "seventy": 70,
    "eighty": 80, "ninety": 90,
}
_FRACTION_HUNDREDS = {"dedh": 150, "dhai": 250, "dhaai": 250, "sava": 125, "saade": None}
_SPLIT = re.compile(r"\s*(?:(?<!\d),|,(?!\d)|;|\n|\+|\band\b|\baur\b|\bor\b(?=\s+\d)|\bphir\b|\bthen\b|&)\s*", re.I)
_FILLER = {
    "rs", "rs.", "₹", "inr", "rupees", "rupee", "rupaye", "rupay", "rupiya", "ka", "ki", "ke", "ko", "for",
    "on", "me", "mein", "mai", "main", "diya", "diye", "di", "paid", "pay", "kiya", "kiye", "kharcha",
    "spent", "spend", "liya", "liye", "lia", "the", "tha", "thi", "a", "an", "of", "wala", "wali", "cash",
    "upi", "online", "se", "aaj", "today", "kal", "yesterday", "parso", "hua", "hue", "gaya", "gaye",
    "ye", "yeh", "woh", "wo", "is", "was", "bhi", "only", "sirf", "total", "hai", "hain",
}


@dataclass
class Entry:
    amount_paise: int
    label: str
    day_offset: int = 0


@dataclass
class ParsedText:
    entries: list[Entry] = field(default_factory=list)
    note: str | None = None
    day_offset: int = 0

    @property
    def has_amount_words(self) -> bool:
        return bool(self.entries)


def _day_word(text: str) -> int | None:
    """-2, -1 or 0 when the text names a day ('parso', 'kal', 'aaj'); None when it doesn't."""
    t = f" {text.lower()} "
    if re.search(r"\b(parso|parson|day before yesterday)\b", t):
        return -2
    if re.search(r"\b(kal|yesterday)\b", t):
        return -1
    if re.search(r"\b(aaj|today)\b", t):
        return 0
    return None


def _day_offset(text: str) -> int:
    return _day_word(text) or 0


def _amount(segment: str) -> tuple[int | None, str]:
    """Find one amount in a segment; return (paise, segment with the amount removed)."""
    s = segment.lower()
    m = re.search(r"(?:₹|rs\.?\s*|inr\s*)?(\d{1,3}(?:,\d{2,3})+|\d+)(?:\.(\d{1,2}))?\s*(k|hazaar|hazar|thousand)?\b", s)
    if m:
        rupees = int(m.group(1).replace(",", ""))
        paise = int((m.group(2) or "0").ljust(2, "0"))
        total = rupees * 100 + paise
        if m.group(3):
            total *= 1000
        return total, (s[:m.start()] + " " + s[m.end():])
    # Hindi/English number words: 'do sau', 'dedh sau', 'paanch hazaar', 'pachas'
    words = s.split()
    for i, w in enumerate(words):
        if w in _FRACTION_HUNDREDS and i + 1 < len(words) and words[i + 1] == "sau" and _FRACTION_HUNDREDS[w]:
            return _FRACTION_HUNDREDS[w] * 100, " ".join(words[:i] + words[i + 2:])
        if w in _NUM_WORDS:
            n, j = _NUM_WORDS[w], i + 1
            if j < len(words) and words[j] in ("hazaar", "hazar", "thousand"):
                n, j = n * 1000, j + 1
                if j + 1 < len(words) and words[j] in _NUM_WORDS and words[j + 1] in ("sau", "hundred"):
                    n, j = n + _NUM_WORDS[words[j]] * 100, j + 2
            elif j < len(words) and words[j] in ("sau", "hundred"):
                n, j = n * 100, j + 1
            elif n < 10:
                continue  # 'ek', 'do' alone are too ambiguous ('do' is also a verb)
            if n >= 100 and j < len(words) and words[j] in _NUM_WORDS:  # 'teen sau bees' = 320
                n, j = n + _NUM_WORDS[words[j]], j + 1
            return n * 100, " ".join(words[:i] + words[j:])
        if w == "sau":
            return 10000, " ".join(words[:i] + words[i + 1:])
    return None, s


def _label(rest: str) -> str:
    words = [w for w in re.findall(r"[a-zA-Z\u0900-\u097F]+", rest) if w.lower() not in _FILLER]
    return " ".join(words[:4]).strip().title()


def parse_text(text: str) -> ParsedText:
    out = ParsedText(day_offset=_day_offset(text))
    notes = []
    current = 0  # a day word applies to its own item and the items after it
    for seg in _SPLIT.split(text.strip()):
        if not seg or not seg.strip():
            continue
        word = _day_word(seg)
        if word is not None:
            current = word
        paise, rest = _amount(seg)
        label = _label(rest)
        if paise and paise > 0:
            out.entries.append(Entry(paise, label or "Cash", current))
        elif label:
            # Keep the user's own words for notes ("mummy ki dawai"), minus edge fillers.
            words = re.findall(r"[^\s,.!?]+", seg)
            while words and words[0].lower() in ("ye", "yeh", "woh", "wo", "this", "that", "was", "it"):
                words.pop(0)
            while words and words[-1].lower() in ("thi", "tha", "the", "hai", "hain", "was", "tho"):
                words.pop()
            notes.append(" ".join(words))
    if notes:
        out.note = ", ".join(notes)[:120]
    return out


def looks_like_amount(text: str) -> bool:
    t = text.lower()
    return bool(re.search(r"\d", t) or any(w in t.split() for w in list(_NUM_WORDS) + ["sau", "hazaar", "hazar"]))
