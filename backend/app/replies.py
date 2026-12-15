"""Every WhatsApp message Bhejo sends, in one place. One reply per input keeps us
inside the free message allowance."""

from __future__ import annotations

from datetime import datetime

from .categorize import QUESTION_OPTIONS


def inr(paise: int) -> str:
    """Indian digit grouping: 123456789 paise -> '₹12,34,567.89'."""
    rupees, p = divmod(abs(paise), 100)
    s = str(rupees)
    if len(s) > 3:
        head, tail = s[:-3], s[-3:]
        groups = []
        while len(head) > 2:
            groups.insert(0, head[-2:])
            head = head[:-2]
        if head:
            groups.insert(0, head)
        s = ",".join(groups + [tail])
    out = f"₹{s}" + (f".{p:02d}" if p else "")
    return f"-{out}" if paise < 0 else out


def when(dt: datetime) -> str:
    return dt.strftime("%-d %b, %-I:%M %p").replace("AM", "am").replace("PM", "pm")


WELCOME = (
    "Namaste! I'm *Bhejo*. Forward me a UPI payment screenshot and I'll log the expense.\n\n"
    "*Privacy:* I read each screenshot once and delete it within seconds. I keep only the amount, "
    "date, payee and category, encrypted with a key unique to you. Type *delete my data* any time.\n\n"
    "Reply *yes* (or *haan*) to start."
)
CONSENT_THANKS = "Shukriya! You're set. Forward any UPI payment screenshot to log it."
NEED_CONSENT = "Please reply *yes* (or *haan*) first, then send the screenshot again."
HELP = (
    "Forward a UPI payment screenshot (Google Pay, Paytm, CRED) and I'll log it.\n\n"
    "Commands:\n• *summary* – this month so far\n• *undo* – remove the last entry\n"
    "• *delete my data* – erase everything"
)
LIMIT = "You've reached today's limit. Please try again tomorrow."
UNREADABLE = ("I couldn't read a payment in this image. Please forward the payment confirmation "
              "screenshot from your UPI app.")
UNSUPPORTED_APP = ("I can read Google Pay, Paytm and CRED screenshots right now. "
                   "PhonePe is coming soon.")
NOT_YET = "Voice notes and PDF bills are coming soon. For now, please forward a payment screenshot."
NOTHING_TO_UNDO = "Nothing to undo."
DELETE_CONFIRM = ("This will permanently erase all your expenses, payees and keys. "
                  "Reply *confirm delete* within 24 hours to go ahead.")
DELETED = "All your data has been erased. Send any message to start again."


def status_not_logged(status: str, amount: int | None) -> str:
    amt = f" of {inr(amount)}" if amount else ""
    word = "failed" if status == "failed" else "still pending"
    return f"This payment{amt} shows as *{word}*, so I haven't logged it."


def logged(amount: int, payee: str, category: str | None, at: datetime) -> str:
    cat = category or "Uncategorised"
    return f"✅ Logged {inr(amount)} · {payee}\n{cat} · {when(at)}\nReply *undo* to remove"


def refund_noted(amount: int, payee: str, category: str | None) -> str:
    return f"↩️ Refund noted: {inr(amount)} from {payee}" + (f" ({category})" if category else "") + \
        "\nIt reduces this month's spending."


def money_received(amount: int, payee: str) -> str:
    return f"Money received: {inr(amount)} from {payee}. Noted, but not counted as spending."


def already_logged(amount: int, payee: str, at: datetime) -> str:
    return f"Already logged: {inr(amount)} · {payee} · {when(at)}"


def who_is(payee: str, amount: int) -> str:
    opts = "\n".join(f"{i}. {name}" for i, name in enumerate(QUESTION_OPTIONS, start=1))
    return (f"✅ Logged {inr(amount)} · {payee}\n\n*New payee:* what is {payee} for? "
            f"Reply with a number, or a word like *dhobi* or *milk*.\n{opts}")


def payee_saved(payee: str, category: str, label: str | None) -> str:
    name = f"{label} ({payee})" if label else payee
    return f"Saved: {name} → {category}. Next time it's automatic."


def undone(amount: int, payee: str) -> str:
    return f"Removed {inr(amount)} · {payee}."


def summary(month_label: str, spent: int, refunds: int, by_cat: list[tuple[str, int]], entries: int) -> str:
    lines = [f"*{month_label} so far:* {inr(spent - refunds)}", f"{entries} entries"]
    if refunds:
        lines.append(f"(after {inr(refunds)} refunds)")
    if by_cat:
        lines.append("")
        lines += [f"{c}: {inr(v)}" for c, v in by_cat[:6]]
    return "\n".join(lines)
