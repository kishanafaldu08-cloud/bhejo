"""Web dashboard, served by the same backend. Pages are rendered on the server and
every value is HTML-escaped. Login is a one-time link sent on WhatsApp; the session
is an HMAC-signed cookie (HttpOnly, Secure, SameSite=Lax); every form post must
come from our own origin."""

from __future__ import annotations

import csv
import hashlib
import hmac
import html
import io
import time
from collections import defaultdict
from datetime import datetime
from typing import Callable
from urllib.parse import urlencode

from fastapi import APIRouter, Form, Request
from fastapi.responses import HTMLResponse, RedirectResponse, Response

from . import crypto
from .categorize import CATEGORIES
from .parsing.common import IST
from .pipeline import Deps, dek_for, group_name, member_label, month_bounds, totals
from .replies import inr

COOKIE = "bhejo_session"
SESSION_SECONDS = 7 * 24 * 3600

SECURITY_HEADERS = {
    "Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'; img-src data:; "
                               "form-action 'self'; frame-ancestors 'none'; base-uri 'none'",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "same-origin",
    "Cache-Control": "no-store",
    "X-Content-Type-Options": "nosniff",
}


def build_router(get_deps: Callable[[], Deps], get_secret: Callable[[], bytes]) -> APIRouter:
    r = APIRouter()

    # ---------- session ----------
    def sign(uid: str, exp: int) -> str:
        mac = hmac.new(get_secret(), f"{uid}.{exp}".encode(), hashlib.sha256).hexdigest()
        return f"{uid}.{exp}.{mac}"

    def session_user(request: Request) -> str | None:
        raw = request.cookies.get(COOKIE, "")
        try:
            uid, exp, mac = raw.split(".")
            if int(exp) < time.time():
                return None
        except ValueError:
            return None
        good = hmac.new(get_secret(), f"{uid}.{exp}".encode(), hashlib.sha256).hexdigest()
        return uid if hmac.compare_digest(good, mac) else None

    def same_origin(request: Request) -> bool:
        origin = request.headers.get("origin") or request.headers.get("referer") or ""
        host = request.headers.get("host", "")
        return bool(host) and (origin.startswith(f"https://{host}") or origin.startswith(f"http://{host}"))

    def page(body: str, title: str = "Bhejo", status: int = 200) -> HTMLResponse:
        return HTMLResponse(_shell(title, body), status_code=status, headers=SECURITY_HEADERS)

    # ---------- login ----------
    @r.get("/login")
    def login_page(t: str = ""):
        if not t:
            return page(_message("Link missing", "Send <b>dashboard</b> to Bhejo on WhatsApp for a new link."), status=400)
        # A button press (POST) uses up the link, so WhatsApp's link preview can't spend it.
        return page(f"""
<div class="center"><div class="card narrow">
  <div class="logo big">B</div>
  <h1>Open your Bhejo dashboard</h1>
  <p class="muted">This link works once. You'll stay signed in on this device for 7 days.</p>
  <form method="post" action="/login"><input type="hidden" name="t" value="{html.escape(t)}">
  <button class="primary wide" type="submit">Continue</button></form>
</div></div>""", "Sign in · Bhejo")

    @r.post("/login")
    def login(request: Request, t: str = Form("")):
        if not same_origin(request):
            return page(_message("Not allowed", "Please open the link from WhatsApp again."), status=403)
        uid = get_deps().repo.consume_login_link(hashlib.sha256(t.encode()).hexdigest()) if t else None
        if not uid:
            return page(_message("This link has expired",
                                 "Links work once, for 10 minutes. Send <b>dashboard</b> to Bhejo for a new one."),
                        status=400)
        get_deps().repo.audit(uid, "dashboard_login")
        resp = RedirectResponse("/app", status_code=303, headers=SECURITY_HEADERS)
        exp = int(time.time()) + SESSION_SECONDS
        resp.set_cookie(COOKIE, sign(uid, exp), max_age=SESSION_SECONDS, httponly=True,
                        secure=request.url.scheme == "https" or request.headers.get("x-forwarded-proto") == "https",
                        samesite="lax", path="/")
        return resp

    @r.post("/logout")
    def logout(request: Request):
        resp = RedirectResponse("/signed-out", status_code=303, headers=SECURITY_HEADERS)
        resp.delete_cookie(COOKIE, path="/")
        return resp

    @r.get("/signed-out")
    def signed_out():
        return page(_message("Signed out", "Send <b>dashboard</b> to Bhejo on WhatsApp to sign in again."))

    # ---------- dashboard ----------
    @r.get("/app")
    def app_home(request: Request, m: str = "", scope: str = "me"):
        uid = session_user(request)
        if not uid:
            return page(_message("Please sign in", "Send <b>dashboard</b> to Bhejo on WhatsApp for a sign-in link."),
                        status=401)
        deps = get_deps()
        return page(_render_dashboard(deps, uid, m, scope), "Dashboard · Bhejo")

    @r.post("/app/expense/{expense_id}/category")
    def set_category(request: Request, expense_id: str, category: str = Form(...), back: str = Form("/app")):
        uid = session_user(request)
        if not uid or not same_origin(request) or category not in CATEGORIES:
            return Response(status_code=403)
        deps = get_deps()
        e = deps.repo.get_expense(expense_id)
        if not e or e.user_id != uid:
            return Response(status_code=404)
        deps.repo.update_expense(expense_id, category=category, status="confirmed")
        if e.payee_id:  # remember for this payee next time
            p = deps.repo.get_payee(e.payee_id)
            if p and p.user_id == uid:
                p.default_category = category
                deps.repo.upsert_payee(p)
        return RedirectResponse(_safe_back(back), status_code=303, headers=SECURITY_HEADERS)

    @r.post("/app/expense/{expense_id}/delete")
    def delete_expense(request: Request, expense_id: str, back: str = Form("/app")):
        uid = session_user(request)
        if not uid or not same_origin(request):
            return Response(status_code=403)
        deps = get_deps()
        e = deps.repo.get_expense(expense_id)
        if not e or e.user_id != uid:
            return Response(status_code=404)
        deps.repo.delete_expense(expense_id)
        return RedirectResponse(_safe_back(back), status_code=303, headers=SECURITY_HEADERS)

    @r.post("/app/expense/{expense_id}/share")
    def toggle_share(request: Request, expense_id: str, back: str = Form("/app")):
        uid = session_user(request)
        if not uid or not same_origin(request):
            return Response(status_code=403)
        deps = get_deps()
        e = deps.repo.get_expense(expense_id)
        g = deps.repo.active_group(uid)
        if not e or e.user_id != uid or not g:
            return Response(status_code=404)
        deps.repo.update_expense(expense_id, group_id=None if e.group_id else g["id"])
        return RedirectResponse(_safe_back(back), status_code=303, headers=SECURITY_HEADERS)

    @r.get("/app/export.csv")
    def export_csv(request: Request):
        uid = session_user(request)
        if not uid:
            return Response(status_code=401)
        deps = get_deps()
        start = datetime(2000, 1, 1, tzinfo=IST)
        end = datetime(2100, 1, 1, tzinfo=IST)
        rows = deps.repo.month_expenses(uid, start, end)
        dek = dek_for(deps, uid)
        payees = deps.repo.get_payees([e.payee_id for e in rows if e.payee_id])
        buf = io.StringIO()
        w = csv.writer(buf)
        w.writerow(["date", "time", "payee", "category", "amount_inr", "type", "note", "added_from", "app",
                    "shared_with_family"])
        for e in rows:
            t = e.occurred_at.astimezone(IST)
            kind = "refund" if e.is_refund else ("received" if e.direction == "credit" else "spent")
            note = crypto.decrypt_field(dek, e.note_enc, "expenses.note") or ""
            w.writerow([t.strftime("%Y-%m-%d"), t.strftime("%H:%M"),
                        _csv_safe(_payee_name(payees.get(e.payee_id), dek)), e.category or "",
                        f"{e.amount_paise / 100:.2f}", kind, _csv_safe(note), e.source, e.app or "",
                        "yes" if e.group_id else "no"])
        deps.repo.audit(uid, "export")
        headers = {**SECURITY_HEADERS, "Content-Disposition": 'attachment; filename="bhejo-expenses.csv"'}
        return Response(buf.getvalue(), media_type="text/csv; charset=utf-8", headers=headers)

    return r


def _csv_safe(s: str) -> str:
    """Stop spreadsheet formula injection from payee names or notes."""
    return "'" + s if s[:1] in ("=", "+", "-", "@", "\t", "\r") else s


def _safe_back(back: str) -> str:
    return back if back.startswith("/app") and "//" not in back else "/app"


def _payee_name(p, dek: bytes | None) -> str:
    if not p or dek is None:
        return "—"
    return crypto.decrypt_field(dek, p.display_name_enc, "payees.display_name") or \
        crypto.decrypt_field(dek, p.raw_name_enc, "payees.raw_name") or "—"


def _render_dashboard(deps: Deps, uid: str, m: str, scope: str) -> str:
    now = deps.now()
    try:
        y, mo = (int(x) for x in m.split("-")) if m else (now.year, now.month)
        anchor = datetime(y, mo, 15, tzinfo=IST)
    except ValueError:
        anchor = now
    start, end = month_bounds(anchor)
    prev_start, prev_end = month_bounds(anchor, -1)
    group = deps.repo.active_group(uid)
    family = scope == "family" and group is not None

    if family:
        rows = deps.repo.group_expenses(group["id"], start, end)
        prev = deps.repo.group_expenses(group["id"], prev_start, prev_end)
    else:
        rows = deps.repo.month_expenses(uid, start, end)
        prev = deps.repo.month_expenses(uid, prev_start, prev_end)

    spent, refunds, by_cat, entries = totals(rows)
    prev_spent, prev_ref, _, _ = totals(prev)
    net, prev_net = spent - refunds, prev_spent - prev_ref
    cash = sum(e.amount_paise for e in rows if e.source in ("text", "voice") and e.direction == "debit")
    review = [e for e in rows if e.status == "needs_review" and e.user_id == uid]

    # Decrypt payee names with each owner's key (family view may hold several members).
    deks: dict[str, bytes] = {}

    def dek_of(owner: str) -> bytes:
        if owner not in deks:
            deks[owner] = dek_for(deps, owner)
        return deks[owner]

    payees = deps.repo.get_payees([e.payee_id for e in rows if e.payee_id])
    names = {e.id: _payee_name(payees.get(e.payee_id), dek_of(e.user_id)) for e in rows}
    notes = {e.id: crypto.decrypt_field(dek_of(e.user_id), e.note_enc, "expenses.note") for e in rows if e.note_enc}
    members = {e.user_id: member_label(deps, e.user_id, uid) for e in rows} if family else {}

    month_label = start.strftime("%B %Y")
    qs = lambda mm: "/app?" + urlencode({"m": mm, **({"scope": "family"} if family else {})})  # noqa: E731
    prev_link = qs(prev_start.strftime("%Y-%m"))
    next_start, _ = month_bounds(anchor, 1)
    next_link = qs(next_start.strftime("%Y-%m")) if next_start <= now else None
    back = qs(start.strftime("%Y-%m"))
    esc = html.escape

    # --- KPI cards ---
    diff = net - prev_net
    diff_txt = (f"{inr(abs(diff))} {'more' if diff > 0 else 'less'}" if prev_net and diff else
                ("Same as last month" if prev_net else "No data last month"))
    kpis = f"""
<div class="grid4">
  <div class="card"><div class="k">Spent in {esc(start.strftime('%B'))}</div><div class="kv">{inr(net)}</div>
    <div class="k">{entries} entries{(' · after ' + inr(refunds) + ' refunds') if refunds else ''}</div></div>
  <div class="card"><div class="k">Compared with {esc(prev_start.strftime('%B'))}</div>
    <div class="kv {'good' if diff < 0 else ''}">{esc(diff_txt)}</div>
    <div class="k">{esc(prev_start.strftime('%B'))}: {inr(prev_net)}</div></div>
  <div class="card"><div class="k">Cash, from text and voice</div><div class="kv">{inr(cash)}</div>
    <div class="k">{sum(1 for e in rows if e.source in ('text', 'voice'))} entries</div></div>
  <div class="card {'warn' if review else ''}"><div class="k">Needs your answer</div><div class="kv">{len(review)}</div>
    <div class="k">Also asked in WhatsApp</div></div>
</div>"""

    # --- categories ---
    cats = sorted(((c, v) for c, v in by_cat.items() if v > 0), key=lambda kv: -kv[1])
    total_pos = sum(v for _, v in cats) or 1
    bars = "".join(
        f"""<div class="bar"><div class="barhead"><span>{esc(c)}</span><span><b>{inr(v)}</b>
        <span class="muted">· {round(100 * v / total_pos)}%</span></span></div>
        <div class="track"><div class="fill" style="width:{max(2, round(100 * v / total_pos))}%"></div></div></div>"""
        for c, v in cats) or '<p class="muted">No spending yet this month.</p>'

    # --- per member (family) ---
    member_html = ""
    if family:
        per: dict[str, int] = defaultdict(int)
        for e in rows:
            per[e.user_id] += e.amount_paise if e.direction == "debit" else (-e.amount_paise if e.is_refund else 0)
        member_html = "".join(f'<div class="row2"><span>{esc(members[u])}</span><b>{inr(v)}</b></div>'
                              for u, v in sorted(per.items(), key=lambda kv: -kv[1]))
        member_html = f'<section class="card half"><h2>By member</h2>{member_html or "<p class=muted>Nothing shared yet.</p>"}</section>'

    # --- needs review ---
    def cat_form(e, label="Save") -> str:
        opts = "".join(f'<option{" selected" if c == e.category else ""}>{esc(c)}</option>' for c in CATEGORIES)
        return (f'<form method="post" action="/app/expense/{esc(e.id)}/category" class="inline">'
                f'<input type="hidden" name="back" value="{esc(back)}">'
                f'<select name="category" aria-label="Category">{opts}</select>'
                f'<button type="submit">{label}</button></form>')

    review_html = "".join(
        f"""<div class="review"><div><b>{inr(e.amount_paise)}</b> to {esc(names[e.id])} ·
        {esc(e.occurred_at.astimezone(IST).strftime('%-d %b'))}</div>
        <div class="muted small">What was this?</div>{cat_form(e)}</div>""" for e in review)
    review_section = (f'<section class="card half"><h2>Needs your answer</h2>{review_html}</section>'
                      if review else "")

    # --- table ---
    def row(e) -> str:
        t = e.occurred_at.astimezone(IST)
        mine = e.user_id == uid
        amt = inr(e.amount_paise)
        if e.direction == "credit":
            amt = ("−" if e.is_refund else "+") + amt
        kind = {"screenshot": "Screenshot", "pdf": "Bill PDF", "voice": "Voice", "text": "Text"}.get(e.source, e.source)
        if e.is_refund:
            kind += " · refund"
        elif e.direction == "credit":
            kind += " · received"
        note = f'<div class="muted small">{esc(notes[e.id])}</div>' if e.id in notes else ""
        who = f"<td>{esc(members.get(e.user_id, ''))}</td>" if family else ""
        actions = ""
        if mine:
            share = ""
            if group:
                share = (f'<form method="post" action="/app/expense/{esc(e.id)}/share" class="inline">'
                         f'<input type="hidden" name="back" value="{esc(back)}">'
                         f'<button type="submit" class="ghost">{"Unshare" if e.group_id else "Share"}</button></form>')
            actions = (share + f'<form method="post" action="/app/expense/{esc(e.id)}/delete" class="inline">'
                       f'<input type="hidden" name="back" value="{esc(back)}">'
                       f'<button type="submit" class="ghost danger" aria-label="Delete">Delete</button></form>')
        cat_cell = cat_form(e) if mine else esc(e.category or "—")
        return (f"<tr><td>{esc(t.strftime('%-d %b, %-I:%M %p'))}</td><th scope='row'>{esc(names[e.id])}{note}</th>"
                f"{who}<td>{cat_cell}</td><td>{esc(kind)}{' · shared' if e.group_id and not family else ''}</td>"
                f"<td class='num'>{amt}</td><td class='actions'>{actions}</td></tr>")

    table = "".join(row(e) for e in rows) or \
        f'<tr><td colspan="{7 if family else 6}" class="muted">Nothing logged in {esc(month_label)}.</td></tr>'
    who_head = "<th scope='col'>Member</th>" if family else ""

    scope_nav = ""
    if group:
        gname = esc(group_name(deps, group))
        scope_nav = (f'<div class="scope"><a class="{"on" if not family else ""}" href="/app?m={start.strftime("%Y-%m")}">Me</a>'
                     f'<a class="{"on" if family else ""}" href="/app?m={start.strftime("%Y-%m")}&scope=family">{gname}</a></div>')

    nav_next = (f'<a class="iconbtn" href="{esc(next_link)}" aria-label="Next month">›</a>'
                if next_link else '<span class="iconbtn disabled">›</span>')
    return f"""
<div class="layout">
<nav class="side">
  <div class="brand"><div class="logo">B</div><span>Bhejo</span></div>
  {scope_nav}
  <a class="navitem on" href="/app">Overview</a>
  <a class="navitem" href="/app/export.csv">Export CSV</a>
  <form method="post" action="/logout"><button class="navitem asbtn" type="submit">Sign out</button></form>
  <p class="sidenote">Your data is encrypted with your own key. Type <b>delete my data</b> in WhatsApp any time.</p>
</nav>
<main>
  <div class="top">
    <div class="month"><a class="iconbtn" href="{esc(prev_link)}" aria-label="Previous month">‹</a>
      <h1>{esc(month_label)}{' · ' + esc(group_name(deps, group)) if family else ''}</h1>{nav_next}</div>
    <a class="button" href="/app/export.csv">Export CSV</a>
  </div>
  {kpis}
  <div class="split">
    <section class="card half"><h2>Where it went</h2>{bars}</section>
    {review_section}{member_html}
  </div>
  <section class="card flush">
    <h2 class="pad">{'Shared expenses' if family else 'Expenses'}</h2>
    <div class="scroll"><table class="t">
      <thead><tr><th scope="col">Date</th><th scope="col">Payee</th>{who_head}<th scope="col">Category</th>
      <th scope="col">Added from</th><th scope="col" class="num">Amount</th><th scope="col"><span class="sr">Actions</span></th></tr></thead>
      <tbody>{table}</tbody></table></div>
  </section>
</main>
</div>"""


def _message(title: str, body_html: str) -> str:
    return (f'<div class="center"><div class="card narrow"><div class="logo big">B</div>'
            f"<h1>{html.escape(title)}</h1><p class='muted'>{body_html}</p></div></div>")


def _shell(title: str, body: str) -> str:
    return f"""<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1"><meta name="robots" content="noindex">
<title>{html.escape(title)}</title><style>{_CSS}</style></head><body>{body}</body></html>"""


_CSS = """
*{box-sizing:border-box}body{margin:0;font-family:Inter,system-ui,-apple-system,'Segoe UI',Roboto,sans-serif;
color:#16181D;background:#F6F4EF;font-size:15px}a{color:#0F6E55}h1{font-size:26px;margin:0}
h2{font-size:17px;margin:0 0 14px}.muted{color:#5B6166}.small{font-size:13px}.sr{position:absolute;left:-9999px}
.layout{display:flex;flex-wrap:wrap;min-height:100vh}
.side{flex:1 1 220px;max-width:250px;background:#0E3B30;color:#fff;padding:22px 14px;display:flex;flex-direction:column;gap:8px}
.brand{display:flex;align-items:center;gap:10px;font-weight:700;font-size:20px;margin-bottom:12px}
.logo{width:36px;height:36px;border-radius:10px;background:#F2A65A;color:#0E3B30;display:flex;align-items:center;
justify-content:center;font-weight:800;font-size:18px}.logo.big{width:56px;height:56px;font-size:28px;margin:0 auto 14px}
.navitem{display:flex;align-items:center;height:40px;padding:0 12px;border-radius:10px;color:#C9DCD4;text-decoration:none;
font-size:14px;background:none;border:0;width:100%;cursor:pointer;font-family:inherit}.navitem.on{background:#17493D;color:#fff;font-weight:600}
.sidenote{margin-top:auto;font-size:12px;line-height:1.5;color:#A9C4B9;border-top:1px solid #2A5A4D;padding-top:14px}
.scope{display:flex;background:#17493D;border-radius:10px;padding:4px;margin-bottom:8px}
.scope a{flex:1;text-align:center;padding:8px 4px;border-radius:8px;color:#C9DCD4;text-decoration:none;font-size:13px;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.scope a.on{background:#fff;color:#0E3B30;font-weight:600}
main{flex:999 1 560px;min-width:0;padding:28px;display:flex;flex-direction:column;gap:18px;max-width:1180px}
.top{display:flex;flex-wrap:wrap;gap:12px;align-items:center;justify-content:space-between}
.month{display:flex;align-items:center;gap:12px}
.iconbtn{width:36px;height:36px;border:1px solid #E3E0D8;border-radius:10px;background:#fff;display:inline-flex;
align-items:center;justify-content:center;text-decoration:none;color:#16181D;font-size:20px}.iconbtn.disabled{opacity:.35}
.button,button.primary{display:inline-flex;align-items:center;height:40px;padding:0 16px;border-radius:10px;
border:1px solid #0F6E55;background:#fff;color:#0F6E55;font-weight:600;text-decoration:none;font-family:inherit;font-size:14px;cursor:pointer}
button.primary{background:#0F6E55;color:#fff}.wide{width:100%;justify-content:center;margin-top:8px;height:46px}
.card{background:#fff;border:1px solid #E3E0D8;border-radius:14px;padding:18px}.card.warn{background:#FFF8F0;border-color:#E9B98A}
.card.flush{padding:0}.pad{padding:18px 18px 0}.narrow{max-width:420px;text-align:center;padding:32px}
.center{min-height:100vh;display:flex;align-items:center;justify-content:center;padding:20px}
.grid4{display:grid;grid-template-columns:repeat(auto-fit,minmax(200px,1fr));gap:14px}
.k{font-size:13px;color:#5B6166}.kv{font-size:26px;font-weight:700;margin:4px 0}.kv.good{color:#0F6E55}
.split{display:flex;flex-wrap:wrap;gap:14px}.half{flex:1 1 320px;min-width:0}
.bar{margin-bottom:12px}.barhead{display:flex;justify-content:space-between;font-size:14px;margin-bottom:6px}
.track{height:10px;border-radius:5px;background:#EEF3F0}.fill{height:10px;border-radius:5px;background:#0F6E55}
.row2{display:flex;justify-content:space-between;padding:8px 0;border-bottom:1px solid #EFECE5}
.review{border:1px solid #EFECE5;border-radius:10px;padding:12px;margin-bottom:10px}
form.inline{display:inline-flex;gap:6px;align-items:center;margin:0}
select{height:34px;border:1px solid #D5DBD7;border-radius:8px;padding:0 8px;font-family:inherit;background:#fff}
form.inline button{height:34px;border-radius:8px;border:1px solid #CFE3DA;background:#F3FAF6;color:#0F4F3E;font-family:inherit;cursor:pointer;padding:0 10px}
button.ghost{background:#fff;border-color:#E3E0D8;color:#3E4448}button.danger{color:#A03A2C}
.scroll{overflow-x:auto}.t{width:100%;min-width:760px;border-collapse:separate;border-spacing:0}
.t th,.t td{text-align:left;padding:11px 14px;border-bottom:1px solid #EFECE5;vertical-align:middle}
.t thead th{font-size:12px;color:#5B6166;font-weight:600}.t tbody th{font-weight:500}
.t tbody tr:last-child td,.t tbody tr:last-child th{border-bottom:0}.num{text-align:right;white-space:nowrap;font-weight:600}
.actions{white-space:nowrap}
@media (max-width:640px){main{padding:16px}.side{max-width:none}h1{font-size:21px}}
"""
