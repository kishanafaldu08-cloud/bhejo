"""Rule-based categories. Payee memory (what the user told us) always wins over these."""

from __future__ import annotations

import re

CATEGORIES = ["Groceries", "Food", "Transport", "Bills", "Shopping", "Health",
              "Household", "Rent", "Education", "Entertainment", "Personal", "Other"]

# The order matters: the first rule that matches wins.
_RULES: list[tuple[str, tuple[str, ...]]] = [
    ("Bills", ("torrent power", "electricity", "power", "bescom", "msedcl", "tata power", "adani electricity",
               "gas", "water", "broadband", "recharge", "airtel", "jio", "vodafone", "vi ", "dth", "bill", "bijli",
               "cylinder", "wifi", "internet", "mobile recharge", "emi", "insurance")),
    ("Rent", ("rent", "kiraya", "kiraaya", "pg", "hostel", "maintenance")),
    ("Transport", ("petroleum", "petrol", "fuel", "filling station", "indian oil", "iocl", "hpcl", "bpcl",
                   "uber", "ola", "rapido", "metro", "irctc", "redbus", "fastag", "parking", "auto", "rickshaw",
                   "taxi", "cab", "bus", "train", "diesel", "cng", "toll")),
    ("Food", ("swiggy", "zomato", "dhokla", "restaurant", "cafe", "café", "dhaba", "momo", "pizza",
              "burger", "bakery", "sweets", "mithai", "tea", "chai", "food", "hotel", "eatery", "kitchen",
              "nashta", "khana", "lunch", "dinner", "breakfast", "coffee", "samosa", "pani puri", "snacks")),
    ("Groceries", ("blinkit", "zepto", "instamart", "bigbasket", "jiomart", "dmart", "kirana", "grocery",
                   "provision", "general store", "stores", "supermarket", "mart", "dairy", "milk",
                   "vegetable", "vegetables", "sabzi", "sabji", "fruits", "doodh", "anda", "eggs", "atta", "rashan",
                   "ration", "grocery", "groceries", "bread")),
    ("Shopping", ("amazon", "flipkart", "myntra", "ajio", "meesho", "nykaa", "tata cliq", "decathlon")),
    ("Health", ("medical", "pharmacy", "chemist", "medicos", "hospital", "clinic", "apollo", "1mg",
                "netmeds", "pharmeasy", "diagnostic", "lab", "dawai", "dawa", "medicine", "medicines",
                "doctor", "checkup")),
    ("Entertainment", ("netflix", "hotstar", "spotify", "bookmyshow", "pvr", "inox", "prime video")),
    ("Education", ("school", "college", "tuition", "classes", "academy", "udemy", "coursera", "fees", "books")),
    ("Household", ("dhobi", "maid", "bai", "kaamwali", "cook", "laundry", "ironing", "plumber", "electrician")),
    ("Shopping", ("shopping", "clothes", "kapde", "shoes", "gold", "gift")),
]

_PAYTM_HINTS = {"Food": "Food", "Groceries": "Groceries", "Shopping": "Shopping", "Travel": "Transport",
                "Fuel": "Transport", "Bills": "Bills", "Health": "Health", "Entertainment": "Entertainment",
                "Education": "Education", "Rent": "Rent"}


def categorize(payee: str | None, vpa: str | None = None, hint: str | None = None) -> str | None:
    """A category, or None when we should ask the user (usually a person, not a shop)."""
    text = f" {(payee or '').lower()} {(vpa or '').lower()} "
    text = re.sub(r"\s+", " ", text)
    for category, words in _RULES:
        if any(re.search(rf"(?<![a-z]){re.escape(w.strip())}(?![a-z])", text) for w in words):
            return category
    if hint and hint in _PAYTM_HINTS:
        return _PAYTM_HINTS[hint]
    if hint in CATEGORIES:
        return hint
    return None


def category_from_reply(text: str) -> tuple[str, str | None]:
    """User's answer to 'Who is this?': a number from the list, or a word like 'dhobi'.
    Returns (category, label) where label is a friendly payee name if they gave one."""
    t = text.strip()
    if t.isdigit() and 1 <= int(t) <= len(QUESTION_OPTIONS):
        return QUESTION_OPTIONS[int(t) - 1], None
    for c in CATEGORIES:
        if t.lower() == c.lower():
            return c, None
    word_map = {"dhobi": "Household", "maid": "Household", "bai": "Household", "cook": "Household",
                "driver": "Transport", "milk": "Groceries", "doodh": "Groceries", "sabzi": "Groceries",
                "rent": "Rent", "kiraya": "Rent", "doctor": "Health", "tuition": "Education",
                "friend": "Personal", "family": "Personal", "kirana": "Groceries"}
    cat = word_map.get(t.lower()) or categorize(t) or "Other"
    return cat, t.strip().title()


QUESTION_OPTIONS = ["Groceries", "Food", "Household", "Transport", "Bills", "Health", "Personal", "Other"]
