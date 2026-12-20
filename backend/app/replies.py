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


def day(dt: datetime) -> str:
    return dt.strftime("%-d %b")


WELCOME = (
    "Namaste! I'm *Bhejo*. Forward me a UPI payment screenshot, a PDF bill or a voice note, "
    "or just type *50 chai*, and I'll log the expense.\n\n"
    "*Privacy:* I read each screenshot, bill or voice note once and delete it within seconds. "
    "I keep only the amount, date, payee and category, encrypted with a key unique to you. "
    "Type *delete my data* any time.\n\n"
    "Reply *yes* (or *haan*) to start."
)
CONSENT_THANKS = ("Shukriya! You're set. Forward a UPI screenshot or bill, send a voice note, "
                  "or type something like *50 chai, 300 petrol*. Type *help* for all commands.")
NEED_CONSENT = "Please reply *yes* (or *haan*) first, then send it again."
HELP = (
    "*Log expenses*\n"
    "• Forward a UPI screenshot (Google Pay, Paytm, CRED) or a PDF bill\n"
    "• Type *50 chai, 300 petrol* or *kal 200 doodh*\n"
    "• Send a voice note in Hindi or English\n\n"
    "*Commands*\n"
    "• *summary* – this month so far\n"
    "• *undo* – remove the last entry\n"
    "• *dashboard* – open your charts and full list\n"
    "• *export* – download everything as a spreadsheet\n"
    "• *family* – see family commands\n"
    "• *delete my data* – erase everything"
)
FAMILY_HELP = (
    "*Family*\n"
    "• *family create Sharma Ghar* – start a family group\n"
    "• *family invite +91XXXXXXXXXX* – invite someone\n"
    "• *join* – accept an invite\n"
    "• *ghar* – share your last expense with the family\n"
    "• *family auto on* / *off* – share every new expense automatically\n"
    "• *family summary* – the family's month so far\n"
    "• *family leave* – leave the group\n\n"
    "Your expenses stay private unless you share them."
)
LIMIT = "You've reached today's limit. Please try again tomorrow."
UNREADABLE = ("I couldn't read a payment in this image. Please forward the payment confirmation "
              "screenshot from your UPI app.")
UNREADABLE_PDF = "I couldn't find a total and date in this PDF. Is it a bill or invoice?"
UNSUPPORTED_APP = "I can read Google Pay, Paytm and CRED screenshots right now."
UNSUPPORTED_FILE = "Please send a screenshot, a PDF bill, a voice note or a text like *50 chai*."
VOICE_UNAVAILABLE = "Sorry, I couldn't understand that voice note. Please try again or type it, like *50 chai*."
NO_AMOUNT = "I couldn't find an amount. Try something like *50 chai* or *300 petrol*."
NOTHING_TO_UNDO = "Nothing to undo."
DELETE_CONFIRM = ("This will permanently erase all your expenses, payees and keys. "
                  "Reply *confirm delete* within 24 hours to go ahead.")
DELETED = "All your data has been erased. Send any message to start again."


def status_not_logged(status: str, amount: int | None) -> str:
    amt = f" of {inr(amount)}" if amount else ""
    word = "failed" if status == "failed" else "still pending"
    return f"This payment{amt} shows as *{word}*, so I haven't logged it."


def logged(amount: int, payee: str, category: str | None, at: datetime, shared: bool = False) -> str:
    cat = category or "Uncategorised"
    extra = "\nShared with family" if shared else ""
    return f"✅ Logged {inr(amount)} · {payee}\n{cat} · {when(at)}{extra}\nReply *undo* to remove"


def logged_many(items: list[tuple[int, str, str | None]], at: datetime, note: str | None = None,
                shared: bool = False) -> str:
    when_txt = "today" if at.date() == datetime.now(at.tzinfo).date() else day(at)
    if len(items) == 1:
        a, label, cat = items[0]
        head = f"✅ Logged {inr(a)} · {label} ({cat or 'Uncategorised'}) · {when_txt}"
    else:
        rows = "\n".join(f"• {inr(a)} · {label} ({cat or 'Uncategorised'})" for a, label, cat in items)
        head = f"✅ Logged {len(items)} entries · {when_txt}\n{rows}"
    if note:
        head += f"\n📝 Note: {note}"
    if shared:
        head += "\nShared with family"
    return head + "\nReply *undo* to remove the last one"


def note_added(note: str, amount: int, payee: str) -> str:
    return f"📝 Note added to {inr(amount)} · {payee}: {note}"


def heard(transcript: str) -> str:
    t = transcript if len(transcript) <= 160 else transcript[:157] + "…"
    return f'🎙️ Heard: "{t}"\n'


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


def summary(title: str, spent: int, refunds: int, by_cat: list[tuple[str, int]], entries: int,
            by_member: list[tuple[str, int]] | None = None) -> str:
    lines = [f"*{title}:* {inr(spent - refunds)}", f"{entries} entries"]
    if refunds:
        lines.append(f"(after {inr(refunds)} refunds)")
    if by_member:
        lines.append("")
        lines += [f"{name}: {inr(v)}" for name, v in by_member]
    if by_cat:
        lines.append("")
        lines += [f"{c}: {inr(v)}" for c, v in by_cat[:6]]
    return "\n".join(lines)


def dashboard_link(url: str) -> str:
    return (f"Here's your dashboard link:\n{url}\n\n"
            "It works once, for 10 minutes. Don't share it: it opens your account.")


def export_link(url: str) -> str:
    return (f"Open this link, then tap *Export CSV* to download everything:\n{url}\n\n"
            "It works once, for 10 minutes.")


# ---- family ----
FAMILY_NONE = "You're not in a family group yet. Type *family* to see how to start one."
FAMILY_ALREADY = "You're already in a family group. Type *family leave* first to start a new one."
FAMILY_NOT_OWNER = "Only the person who created the group can invite people."
FAMILY_BAD_NUMBER = "Please include the full number, like *family invite +919876543210*."
FAMILY_NO_INVITE = "There's no pending invite for your number."
AUTO_ON = "Auto-share is *on*: every new expense will be shared with your family."
AUTO_OFF = "Auto-share is *off*: expenses stay private unless you reply *ghar*."


def family_created(name: str) -> str:
    return f"Created *{name}*. Invite people with *family invite +91XXXXXXXXXX*."


def family_invited(sent: bool, tried: bool = False) -> str:
    if sent:
        return "Invite sent on WhatsApp. Nothing is shared until they reply *join*."
    if tried:
        return ("Invite saved. WhatsApp only lets Bhejo message people who wrote to it in the last 24 hours, "
                "so ask them to send Bhejo any message (even *hi*). Bhejo will show them the invite and they "
                "reply *join*.")
    return ("Invite saved. Ask them to message Bhejo; Bhejo will show them the invite and they reply *join*. "
            "Nothing is shared until they do.")


def share_question(group: str, n: int) -> str:
    what = "this" if n == 1 else f"these {n}"
    return f"👪 Share {what} with *{group}*?"


def share_fallback(group: str) -> str:
    return f"👪 Reply *ghar* to share with *{group}*, or *family auto on* to share everything."


def shared_now(n: int, group: str, always: bool = False) -> str:
    what = "it" if n == 1 else f"all {n}"
    tail = "\nFrom now on every new expense is shared automatically. Turn it off with *family auto off*." if always else ""
    return f"👪 Shared {what} with *{group}*.{tail}"


KEPT_PRIVATE = "🔒 Kept private. Only you can see it."
SHARE_GONE = "That expense isn't there any more, so there's nothing to share."


FAMILY_DECLINED = "Invite declined. Nobody was told; your expenses stay private."


def family_invite_reminder(group: str, inviter_hint: str) -> str:
    return (f"👪 You've been invited to the family group *{group}* by {inviter_hint}.\n"
            "Reply *join* to accept, or *family decline* to ignore it. Your expenses stay private unless you share them.")


def family_invite_message(inviter_hint: str, group: str) -> str:
    return (f"You've been invited to the family group *{group}* on Bhejo by {inviter_hint}. "
            "Reply *join* to accept. Your expenses stay private unless you share them.")


def family_joined(group: str) -> str:
    return (f"You joined *{group}*. Your expenses stay private: reply *ghar* to share one, "
            "or *family auto on* to share every new expense.")


def family_member_joined(group: str) -> str:
    return f"Someone joined *{group}*. Type *family summary* to see the family's month."


def family_shared(amount: int, payee: str, group: str) -> str:
    return f"Shared {inr(amount)} · {payee} with *{group}*."


def family_left(group: str) -> str:
    return f"You left *{group}*. Your shared expenses are private again."
