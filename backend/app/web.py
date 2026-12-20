"""Web dashboard, served by the same backend. Pages are rendered on the server and
every value is HTML-escaped. Login is a one-time link sent on WhatsApp; the session
is an HMAC-signed cookie (HttpOnly, Secure, SameSite=Lax); every form post must
come from our own origin."""

from __future__ import annotations

import base64
import csv
import hashlib
import hmac
import html
import io
import json
import re
import secrets
import time
from collections import defaultdict
from datetime import datetime, timedelta
from typing import Callable
from urllib.parse import urlencode

from fastapi import APIRouter, Form, Request
from fastapi.responses import HTMLResponse, RedirectResponse, Response

from . import crypto
from .categorize import CATEGORIES
from .parsing.common import IST
from .pipeline import (Deps, _family, _leave_group, dek_for, group_name, member_label, month_bounds, phone_hash,
                       totals)
from .replies import inr

COOKIE = "bhejo_session"
FLASH = "bhejo_flash"
SESSION_SECONDS = 7 * 24 * 3600

_CSP = ("default-src 'none'; style-src 'unsafe-inline' https://fonts.googleapis.com; "
        "font-src https://fonts.gstatic.com; img-src data:; connect-src 'self'; "
        "form-action 'self'; frame-ancestors 'none'; base-uri 'none'")
SECURITY_HEADERS = {
    "Content-Security-Policy": _CSP,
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

    def page(body: str, title: str = "Bhejo", status: int = 200, script: str = "") -> HTMLResponse:
        headers = dict(SECURITY_HEADERS)
        nonce = ""
        if script:
            nonce = secrets.token_urlsafe(16)
            headers["Content-Security-Policy"] = _CSP + f"; script-src 'nonce-{nonce}'"
        return HTMLResponse(_shell(title, body, script, nonce), status_code=status, headers=headers)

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
    def app_home(request: Request, m: str = "", scope: str = "me", c: str = "", d: str = ""):
        uid = session_user(request)
        if not uid:
            return page(_message("Please sign in", "Send <b>dashboard</b> to Bhejo on WhatsApp for a sign-in link."),
                        status=401)
        deps = get_deps()
        return page(_render_dashboard(deps, uid, m, scope, c, d), "Dashboard · Bhejo", script=_JS)

    @r.get("/app/version")
    def app_version(request: Request, m: str = "", scope: str = "me"):
        """A short fingerprint of the month's data; the page polls it to update itself."""
        uid = session_user(request)
        if not uid:
            return Response(status_code=401, headers=SECURITY_HEADERS)
        rows, _, _ = _month_rows(get_deps(), uid, m, scope)
        return Response(json.dumps({"v": _fingerprint(rows)}), media_type="application/json",
                        headers=SECURITY_HEADERS)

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

    # ---------- family ----------
    def flash_set(resp, text: str):
        raw = base64.urlsafe_b64encode(text[:600].encode()).decode()
        mac = hmac.new(get_secret(), b"flash." + raw.encode(), hashlib.sha256).hexdigest()[:32]
        resp.set_cookie(FLASH, f"{raw}.{mac}", max_age=60, httponly=True, samesite="lax", path="/app",
                        secure=True)
        return resp

    def flash_get(request: Request) -> str:
        raw, _, mac = request.cookies.get(FLASH, "").partition(".")
        good = hmac.new(get_secret(), b"flash." + raw.encode(), hashlib.sha256).hexdigest()[:32]
        if not raw or not hmac.compare_digest(good, mac):
            return ""
        try:
            return base64.urlsafe_b64decode(raw.encode()).decode()
        except ValueError:
            return ""

    def family_user(request: Request):
        uid = session_user(request)
        if not uid:
            return None, None, ""
        deps = get_deps()
        user = deps.repo.get_user(uid)
        phone = _user_phone(deps, uid)
        return deps, user, phone

    def done(text: str):
        return flash_set(RedirectResponse("/app/family", status_code=303, headers=SECURITY_HEADERS), text)

    @r.get("/app/family")
    def family_page(request: Request):
        deps, user, phone = family_user(request)
        if not user:
            return page(_message("Please sign in", "Send <b>dashboard</b> to Bhejo on WhatsApp for a sign-in link."),
                        status=401)
        resp = page(_render_family(deps, user, phone, flash_get(request)), "Family · Bhejo", script=_JS)
        resp.delete_cookie(FLASH, path="/app")
        return resp

    @r.post("/app/family/{action}")
    def family_action(request: Request, action: str, name: str = Form(""), phone_in: str = Form("", alias="phone"),
                      member: str = Form(""), invite: str = Form("")):
        deps, user, phone = family_user(request)
        if not user or not same_origin(request):
            return Response(status_code=403)
        uid = user["id"]
        g = deps.repo.active_group(uid)
        if action == "create":
            clean = " ".join(re.findall(r"[\w'&.-]+", name))[:40]
            return done(_family(f"family create {clean}", user, phone, deps))
        if action == "invite":
            digits = re.sub(r"\D", "", phone_in)
            return done(_family(f"family invite {digits}", user, phone, deps))
        if action == "join":
            return done(_family("join", user, phone, deps))
        if action in ("auto-on", "auto-off"):
            return done(_family(f"family auto {'on' if action == 'auto-on' else 'off'}", user, phone, deps))
        if action == "leave":
            return done(_family("family leave", user, phone, deps))
        if not g or g.get("created_by") != uid:
            return done("Only the person who created the group can do that.")
        if action == "cancel-invite":
            if any(i["id"] == invite for i in deps.repo.list_invites(g["id"])):
                deps.repo.delete_invite(invite)
                deps.repo.audit(uid, "group_invite_cancel")
                return done("Invite cancelled.")
            return done("That invite has already gone.")
        if action == "remove":
            if member == uid or member not in {m["user_id"] for m in deps.repo.group_members(g["id"])}:
                return done("That person isn't in your group.")
            _leave_group(g, member, deps)
            deps.repo.audit(uid, "group_remove_member")
            return done("Removed from the group. Their expenses are private again.")
        return Response(status_code=404)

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


CAT_STYLE = {  # colour, emoji
    "Groceries": ("#2F8F5B", "🛒"), "Food": ("#E07A3F", "🍲"), "Transport": ("#3A7CA5", "⛽"),
    "Bills": ("#8E6CC7", "💡"), "Shopping": ("#D1547A", "🛍️"), "Health": ("#C94848", "💊"),
    "Household": ("#9A7B4F", "🏠"), "Rent": ("#55606B", "🔑"), "Education": ("#2E86AB", "📚"),
    "Entertainment": ("#B8860B", "🎬"), "Personal": ("#7A8C3A", "🙂"), "Other": ("#8A8F94", "📦"),
    "Uncategorised": ("#B5B9BD", "❔"),
}
SOURCE_LABEL = {"screenshot": ("📷", "Screenshot"), "pdf": ("📄", "Bill PDF"), "voice": ("🎙️", "Voice"),
                "text": ("⌨️", "Text")}


def _month_anchor(deps: Deps, m: str) -> datetime:
    now = deps.now()
    try:
        y, mo = (int(x) for x in m.split("-")) if m else (now.year, now.month)
        return datetime(y, mo, 15, tzinfo=IST)
    except ValueError:
        return now


def _month_rows(deps: Deps, uid: str, m: str, scope: str):
    anchor = _month_anchor(deps, m)
    start, end = month_bounds(anchor)
    group = deps.repo.active_group(uid)
    if scope == "family" and group is not None:
        return deps.repo.group_expenses(group["id"], start, end), group, True
    return deps.repo.month_expenses(uid, start, end), group, False


def _fingerprint(rows) -> str:
    raw = "|".join(sorted(f"{e.id}:{e.category}:{e.status}:{e.group_id}:{e.amount_paise}:{e.note_enc or ''}"
                          for e in rows))
    return hashlib.sha256(raw.encode()).hexdigest()[:16]


def _signed(e) -> int:
    """What an expense adds to 'spent': debits count, refunds take away, money received doesn't count."""
    if e.direction == "debit":
        return e.amount_paise
    return -e.amount_paise if e.is_refund else 0


def _short_inr(paise: int) -> str:
    r = paise / 100
    if abs(r) >= 100000:
        return f"₹{r / 100000:.1f}L".replace(".0L", "L")
    if abs(r) >= 1000:
        return f"₹{r / 1000:.1f}k".replace(".0k", "k")
    return f"₹{r:.0f}"


def _render_dashboard(deps: Deps, uid: str, m: str, scope: str, cat: str = "", day: str = "") -> str:
    esc = html.escape
    now = deps.now()
    anchor = _month_anchor(deps, m)
    start, end = month_bounds(anchor)
    prev_start, prev_end = month_bounds(anchor, -1)
    rows, group, family = _month_rows(deps, uid, m, scope)
    prev = (deps.repo.group_expenses(group["id"], prev_start, prev_end) if family
            else deps.repo.month_expenses(uid, prev_start, prev_end))
    rows = sorted(rows, key=lambda e: e.occurred_at, reverse=True)

    spent, refunds, by_cat, entries = totals(rows)
    prev_spent, prev_ref, _, _ = totals(prev)
    net, prev_net = spent - refunds, prev_spent - prev_ref
    review = [e for e in rows if e.status == "needs_review" and e.user_id == uid]

    deks: dict[str, bytes] = {}

    def dek_of(owner: str) -> bytes:
        if owner not in deks:
            deks[owner] = dek_for(deps, owner)
        return deks[owner]

    payees = deps.repo.get_payees([e.payee_id for e in rows if e.payee_id])
    names = {e.id: _payee_name(payees.get(e.payee_id), dek_of(e.user_id)) for e in rows}
    notes = {e.id: crypto.decrypt_field(dek_of(e.user_id), e.note_enc, "expenses.note") for e in rows if e.note_enc}
    members = {e.user_id: member_label(deps, e.user_id, uid) for e in rows} if family else {}

    # ---------- links ----------
    mm = start.strftime("%Y-%m")

    def link(**over) -> str:
        q = {"m": mm, "scope": "family" if family else "", "c": cat, "d": day}
        q.update(over)
        return "/app?" + urlencode({k: v for k, v in q.items() if v})

    back = link()
    prev_link = link(m=prev_start.strftime("%Y-%m"), c="", d="")
    next_start, _ = month_bounds(anchor, 1)
    next_link = link(m=next_start.strftime("%Y-%m"), c="", d="") if next_start <= now else None
    version_url = "/app/version?" + urlencode({"m": mm, **({"scope": "family"} if family else {})})

    # ---------- daily series ----------
    last_day = (end - timedelta(seconds=1)).astimezone(IST).day
    daily = [0] * (last_day + 1)
    for e in rows:
        daily[e.occurred_at.astimezone(IST).day] += _signed(e)
    is_current = start.year == now.year and start.month == now.month
    elapsed = now.day if is_current else last_day
    avg = round(net / max(1, elapsed) / 100) * 100
    peak = max(daily[1:] or [0]) or 1

    # ---------- hero ----------
    diff = net - prev_net
    if prev_net:
        pct = round(100 * abs(diff) / prev_net)
        cmp_txt = ("Same as " + prev_start.strftime("%B")) if not diff else \
            f"{'▲' if diff > 0 else '▼'} {pct}% vs {prev_start.strftime('%B')} ({inr(prev_net)})"
        cmp_cls = "up" if diff > 0 else "down"
    else:
        cmp_txt, cmp_cls = f"First month on Bhejo — nothing in {prev_start.strftime('%B')}", ""

    bw, gap, h = 14, 6, 96
    bars = []
    for dnum in range(1, last_day + 1):
        v = max(0, daily[dnum])
        bh = 3 if v == 0 else max(6, round((h - 8) * (v / peak) ** 0.5))  # sqrt: one big rent day doesn't flatten the rest
        x = (dnum - 1) * (bw + gap)
        today = is_current and dnum == now.day
        future = is_current and dnum > now.day
        cls = "today" if today else ("future" if future else ("zero" if v == 0 else "on"))
        label = f"{dnum} {start.strftime('%b')}: {inr(v)}"
        bars.append(f'<a href="{esc(link(d=f"{mm}-{dnum:02d}", c=""))}"><rect class="{cls}" x="{x}" y="{h - bh}" '
                    f'width="{bw}" height="{bh}" rx="4"><title>{esc(label)}</title></rect></a>')
    chart_w = last_day * (bw + gap) - gap
    chart = (f'<svg class="daily" viewBox="0 0 {chart_w} {h}" preserveAspectRatio="none" role="img" '
             f'aria-label="Spending per day">{"".join(bars)}</svg>'
             f'<div class="axis"><span>1 {esc(start.strftime("%b"))}</span>'
             f'<span>{last_day // 2} {esc(start.strftime("%b"))}</span><span>{last_day} {esc(start.strftime("%b"))}</span></div>')

    biggest = max((e for e in rows if e.direction == "debit"), key=lambda e: e.amount_paise, default=None)
    cash = sum(e.amount_paise for e in rows if e.source in ("text", "voice") and e.direction == "debit")
    upi = sum(e.amount_paise for e in rows if e.source in ("screenshot", "pdf") and e.direction == "debit")
    title = esc(group_name(deps, group)) if family else "You"
    hero = f"""
<section class="hero">
  <div class="hero-l">
    <div class="eyebrow">{title} spent in {esc(start.strftime('%B'))}</div>
    <div class="big" data-count="{net}">{inr(net)}</div>
    <div class="cmp {cmp_cls}">{esc(cmp_txt)}</div>
    <div class="pills">
      <span class="pill"><b>{entries}</b> entries</span>
      <span class="pill"><b>{inr(avg)}</b> a day</span>
      <span class="pill">UPI &amp; bills <b>{inr(upi)}</b></span>
      <span class="pill">Cash <b>{inr(cash)}</b></span>
      {f'<span class="pill">Refunds <b>−{inr(refunds)}</b></span>' if refunds else ''}
    </div>
  </div>
  <div class="hero-r">
    <div class="hero-r-head"><span>Day by day</span><span class="muted-l">Tap a bar to see that day</span></div>
    {chart}
  </div>
</section>"""

    # ---------- calendar heatmap ----------
    first_wd = start.astimezone(IST).weekday()  # Monday = 0
    cells = ['<span class="dow">' + d + "</span>" for d in ("M", "T", "W", "T", "F", "S", "S")]
    cells += ['<span class="cell blank"></span>'] * first_wd
    for dnum in range(1, last_day + 1):
        v = max(0, daily[dnum])
        lvl = 0 if v == 0 else min(4, 1 + int(3.999 * (v / peak) ** 0.5))
        sel = " sel" if day == f"{mm}-{dnum:02d}" else ""
        tod = " tod" if is_current and dnum == now.day else ""
        fut = " fut" if is_current and dnum > now.day else ""
        cells.append(f'<a class="cell l{lvl}{sel}{tod}{fut}" href="{esc(link(d=f"{mm}-{dnum:02d}", c=""))}" '
                     f'title="{esc(f"{dnum} {start:%b}: {inr(v)}")}"><span>{dnum}</span></a>')
    heat = f"""
<section class="card">
  <div class="card-h"><h2>Spending calendar</h2>
    <span class="legend"><i class="l1"></i><i class="l2"></i><i class="l3"></i><i class="l4"></i></span></div>
  <div class="cal">{''.join(cells)}</div>
</section>"""

    # ---------- category ring ----------
    cats = sorted(((c, v) for c, v in by_cat.items() if v > 0), key=lambda kv: -kv[1])
    total_pos = sum(v for _, v in cats) or 1
    r_, circ = 52, 2 * 3.14159265 * 52
    off, segs = 0.0, []
    for c, v in cats:
        ln = circ * v / total_pos
        col = CAT_STYLE.get(c, CAT_STYLE["Other"])[0]
        segs.append(f'<circle r="{r_}" cx="70" cy="70" fill="none" stroke="{col}" stroke-width="18" '
                    f'stroke-dasharray="{max(0.1, ln - 1.5):.2f} {circ:.2f}" stroke-dashoffset="{-off:.2f}">'
                    f'<title>{esc(c)}: {inr(v)}</title></circle>')
        off += ln
    ring = (f'<svg class="ring" viewBox="0 0 140 140" role="img" aria-label="Spending by category">'
            f'<circle r="{r_}" cx="70" cy="70" fill="none" stroke="#EFECE5" stroke-width="18"/>'
            f'<g transform="rotate(-90 70 70)">{"".join(segs)}</g>'
            f'<text x="70" y="66" text-anchor="middle" class="ring-k">{len(cats)} categor{"y" if len(cats) == 1 else "ies"}</text>'
            f'<text x="70" y="86" text-anchor="middle" class="ring-v">{esc(_short_inr(total_pos if cats else 0))}</text></svg>')
    legend = "".join(
        f'<a class="lg{" on" if cat == c else ""}" href="{esc(link(c="" if cat == c else c, d=""))}">'
        f'<i style="background:{CAT_STYLE.get(c, CAT_STYLE["Other"])[0]}"></i>'
        f'<span class="lg-n">{CAT_STYLE.get(c, CAT_STYLE["Other"])[1]} {esc(c)}</span>'
        f'<span class="lg-v">{inr(v)}</span><span class="lg-p">{round(100 * v / total_pos)}%</span></a>'
        for c, v in cats)
    where = f"""
<section class="card">
  <div class="card-h"><h2>Where it went</h2></div>
  {'<div class="ringwrap">' + ring + '<div class="legendlist">' + legend + '</div></div>' if cats
   else '<p class="empty">No spending yet this month. Send Bhejo a screenshot or type <b>50 chai</b>.</p>'}
</section>"""

    # ---------- side card: members (family) or top payees ----------
    if family:
        per: dict[str, int] = defaultdict(int)
        for e in rows:
            per[e.user_id] += _signed(e)
        mx = max(per.values() or [1]) or 1
        items = "".join(
            f'<div class="tp"><span class="av">{esc(members[u][:1])}</span><span class="tp-n">{esc(members[u])}</span>'
            f'<span class="tp-v">{inr(v)}</span><span class="tp-bar"><i style="width:{max(3, round(100 * v / mx))}%"></i></span></div>'
            for u, v in sorted(per.items(), key=lambda kv: -kv[1]))
        side = f'<section class="card"><div class="card-h"><h2>By member</h2></div>{items or "<p class=empty>Nothing shared yet.</p>"}</section>'
    else:
        tops: dict[str, list[int]] = {}
        for e in rows:
            if e.direction == "debit":
                t = tops.setdefault(names[e.id], [0, 0])
                t[0] += e.amount_paise
                t[1] += 1
        ranked = sorted(tops.items(), key=lambda kv: -kv[1][0])[:5]
        mx = ranked[0][1][0] if ranked else 1
        items = "".join(
            f'<div class="tp"><span class="av">{esc(n[:1].upper())}</span><span class="tp-n">{esc(n)}'
            f'<small>{c} time{"s" if c != 1 else ""}</small></span><span class="tp-v">{inr(v)}</span>'
            f'<span class="tp-bar"><i style="width:{max(3, round(100 * v / mx))}%"></i></span></div>'
            for n, (v, c) in ranked)
        big = (f'<div class="biggest">Biggest: <b>{inr(biggest.amount_paise)}</b> to {esc(names[biggest.id])} on '
               f'{esc(biggest.occurred_at.astimezone(IST).strftime("%-d %b"))}</div>') if biggest else ""
        side = f'<section class="card"><div class="card-h"><h2>Top payees</h2></div>{items or "<p class=empty>No payees yet.</p>"}{big}</section>'

    # ---------- needs review ----------
    def cat_select(e, auto=True) -> str:
        opts = "".join(f'<option value="{esc(c)}"{" selected" if c == e.category else ""}>'
                       f'{CAT_STYLE[c][1]} {esc(c)}</option>' for c in CATEGORIES)
        if not e.category:
            opts = '<option value="" selected disabled>Pick a category</option>' + opts
        return (f'<form method="post" action="/app/expense/{esc(e.id)}/category" class="catform">'
                f'<input type="hidden" name="back" value="{esc(back)}">'
                f'<select name="category" aria-label="Category"{" data-auto" if auto else ""}>{opts}</select>'
                f'<button type="submit" class="savebtn">Save</button></form>')

    review_html = ""
    if review:
        cards = "".join(
            f'<div class="rv"><div><b>{inr(e.amount_paise)}</b> to {esc(names[e.id])}'
            f'<div class="muted small">{esc(e.occurred_at.astimezone(IST).strftime("%-d %b, %-I:%M %p"))} · What was this?</div></div>'
            f'{cat_select(e)}</div>' for e in review)
        review_html = (f'<section class="card warn"><div class="card-h"><h2>Needs your answer · {len(review)}</h2>'
                       f'<span class="muted small">Also asked in WhatsApp</span></div>{cards}</section>')

    # ---------- feed ----------
    shown = [e for e in rows if (not cat or (e.category or "Uncategorised") == cat)
             and (not day or e.occurred_at.astimezone(IST).strftime("%Y-%m-%d") == day)]
    today_d = now.date()

    def day_title(dt) -> str:
        if dt == today_d:
            return "Today"
        if dt == today_d - timedelta(days=1):
            return "Yesterday"
        return dt.strftime("%a, %-d %b")

    def item(e) -> str:
        t = e.occurred_at.astimezone(IST)
        mine = e.user_id == uid
        col, emo = CAT_STYLE.get(e.category or "Uncategorised", CAT_STYLE["Other"])
        amt = inr(e.amount_paise)
        amt_cls = ""
        if e.direction == "credit":
            amt, amt_cls = ("−" if e.is_refund else "+") + amt, " credit"
        s_emo, s_lbl = SOURCE_LABEL.get(e.source, ("•", e.source))
        meta = [esc(t.strftime("%-I:%M %p")), f"{s_emo} {esc(s_lbl)}"]
        if e.app:
            meta.append(esc(e.app))
        if e.is_refund:
            meta.append("Refund")
        elif e.direction == "credit":
            meta.append("Received")
        if family:
            meta.append(esc(members.get(e.user_id, "")))
        elif e.group_id:
            meta.append("👪 Shared")
        if e.status == "needs_review":
            meta.append('<b class="flag">Needs category</b>')
        note = notes.get(e.id)
        search = " ".join(x for x in (names[e.id], note or "", e.category or "", s_lbl) if x).lower()
        actions = ""
        if mine:
            share = ""
            if group:
                share = (f'<form method="post" action="/app/expense/{esc(e.id)}/share">'
                         f'<input type="hidden" name="back" value="{esc(back)}">'
                         f'<button type="submit">{"Stop sharing" if e.group_id else "👪 Share with family"}</button></form>')
            actions = (f'<details class="more"><summary aria-label="More actions">⋯</summary><div class="menu">{share}'
                       f'<form method="post" action="/app/expense/{esc(e.id)}/delete">'
                       f'<input type="hidden" name="back" value="{esc(back)}">'
                       f'<button type="submit" class="danger">Delete expense</button></form></div></details>')
        cat_cell = cat_select(e) if mine else f'<span class="catro">{emo} {esc(e.category or "—")}</span>'
        return (f'<div class="it" data-s="{esc(search)}">'
                f'<span class="ic" style="background:{col}1f;color:{col}">{emo}</span>'
                f'<div class="it-main"><div class="it-n">{esc(names[e.id])}</div>'
                f'{f"<div class=it-note>{esc(note)}</div>" if note else ""}'
                f'<div class="it-m">{" · ".join(meta)}</div></div>'
                f'<div class="it-c">{cat_cell}</div>'
                f'<div class="it-a{amt_cls}">{amt}</div><div class="it-x">{actions}</div></div>')

    groups: dict = {}
    for e in shown:
        groups.setdefault(e.occurred_at.astimezone(IST).date(), []).append(e)
    feed = "".join(
        f'<div class="day"><div class="day-h"><span>{esc(day_title(dt))}</span>'
        f'<span>{inr(sum(_signed(x) for x in es))}</span></div>{"".join(item(x) for x in es)}</div>'
        for dt, es in groups.items())
    if not feed:
        feed = (f'<p class="empty">Nothing here{" for this filter" if (cat or day) else " in " + esc(start.strftime("%B"))}. '
                'Forward a UPI screenshot, a bill PDF or a voice note to Bhejo on WhatsApp.</p>')

    chips = []
    if day:
        try:
            dl = datetime.strptime(day, "%Y-%m-%d").strftime("%-d %b")
        except ValueError:
            dl = day
        chips.append(f'<a class="chip on" href="{esc(link(d=""))}">📅 {esc(dl)} ✕</a>')
    if cat:
        chips.append(f'<a class="chip on" href="{esc(link(c=""))}">{CAT_STYLE.get(cat, CAT_STYLE["Other"])[1]} {esc(cat)} ✕</a>')
    filt_total = sum(_signed(e) for e in shown)
    feed_head = f"""
<div class="feed-h">
  <h2>{'Shared expenses' if family else 'Expenses'}</h2>
  {''.join(chips)}
  <span class="feed-t">{len(shown)} · {inr(filt_total)}</span>
  <label class="search"><span aria-hidden="true">🔍</span><input id="q" type="search" placeholder="Search payee, note, category" aria-label="Search expenses"></label>
</div>"""

    # ---------- top bar ----------
    scope_nav = ""
    if group:
        gname = esc(group_name(deps, group))
        scope_nav = (f'<div class="seg"><a class="{"on" if not family else ""}" href="/app?m={mm}">Me</a>'
                     f'<a class="{"on" if family else ""}" href="/app?m={mm}&amp;scope=family">👪 {gname}</a></div>')
    nav_next = (f'<a class="nb" href="{esc(next_link)}" aria-label="Next month">›</a>'
                if next_link else '<span class="nb off" aria-hidden="true">›</span>')

    return f"""
<header class="bar">
  <div class="brand"><span class="logo">B</span><span class="bn">Bhejo</span></div>
  <div class="month"><a class="nb" href="{esc(prev_link)}" aria-label="Previous month">‹</a>
    <h1>{esc(start.strftime('%B %Y'))}</h1>{nav_next}</div>
  {scope_nav}
  <div class="tools">
    <span class="upd" id="upd" aria-live="polite">Updated just now</span>
    <a class="btn" id="refresh" href="{esc(back)}" title="Refresh (R)"><span class="spin">↻</span> Refresh</a>
    <a class="btn ghost" href="/app/family">👪 Family</a>
    <a class="btn ghost" href="/app/export.csv">⬇ Export CSV</a>
    <form method="post" action="/logout"><button class="btn ghost" type="submit">Sign out</button></form>
  </div>
</header>
<main data-v="{_fingerprint(rows)}" data-poll="{esc(version_url)}">
  {hero}
  {review_html}
  <div class="grid3">{heat}{where}{side}</div>
  <section class="card feed">{feed_head}<div id="feed">{feed}</div>
    <p class="empty hide" id="nores">No expenses match your search.</p></section>
  <footer class="foot">🔒 Encrypted with your own key · Type <b>delete my data</b> in WhatsApp any time · Updates on its own when you send Bhejo something new</footer>
</main>
<div class="toast" id="toast" role="status"></div>"""


def _message(title: str, body_html: str) -> str:
    return (f'<div class="center"><div class="card narrow"><div class="logo big">B</div>'
            f"<h1>{html.escape(title)}</h1><p class='muted'>{body_html}</p></div></div>")


def _shell(title: str, body: str, script: str = "", nonce: str = "") -> str:
    js = f'<script nonce="{nonce}">{script}</script>' if script else ""
    return f"""<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1"><meta name="robots" content="noindex">
<meta name="theme-color" content="#0B3B2E">
<link rel="preconnect" href="https://fonts.googleapis.com"><link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
<link rel="stylesheet" href="https://fonts.googleapis.com/css2?family=Bricolage+Grotesque:opsz,wght@12..96,500;12..96,700;12..96,800&family=Inter:wght@400;500;600;700&display=swap">
<title>{html.escape(title)}</title><style>{_CSS}</style></head><body>{body}{js}</body></html>"""


_JS = r"""
(function(){
  document.documentElement.classList.add('js');
  var main=document.querySelector('main[data-v]'); if(!main) return;
  var v=main.getAttribute('data-v'), poll=main.getAttribute('data-poll');
  var toast=document.getElementById('toast'), upd=document.getElementById('upd');
  var loaded=Date.now(), btn=document.getElementById('refresh');
  function say(t){toast.textContent=t;toast.classList.add('show');}
  function reload(){btn.classList.add('busy');location.reload();}
  btn.addEventListener('click',function(ev){ev.preventDefault();reload();});
  document.addEventListener('keydown',function(ev){
    if((ev.key==='r'||ev.key==='R')&&!ev.metaKey&&!ev.ctrlKey&&!/INPUT|SELECT|TEXTAREA/.test(document.activeElement.tagName)){ev.preventDefault();reload();}
  });
  // Category change saves at once.
  document.querySelectorAll('select[data-auto]').forEach(function(s){
    s.addEventListener('change',function(){s.closest('form').submit();});
  });
  // Count-up for the big number.
  var big=document.querySelector('.big[data-count]');
  if(big&&!matchMedia('(prefers-reduced-motion: reduce)').matches){
    var end=+big.getAttribute('data-count')/100, t0=null, fmt=new Intl.NumberFormat('en-IN',{maximumFractionDigits:2});
    var final=big.textContent;
    function step(ts){if(!t0)t0=ts;var p=Math.min(1,(ts-t0)/700),e=1-Math.pow(1-p,3);
      big.textContent='₹'+fmt.format(Math.round(end*e)); if(p<1)requestAnimationFrame(step); else big.textContent=final;}
    requestAnimationFrame(step);
  }
  // Search filters the list as you type.
  var q=document.getElementById('q'), nores=document.getElementById('nores');
  if(q){q.addEventListener('input',function(){
    var s=q.value.trim().toLowerCase(), any=false;
    document.querySelectorAll('#feed .day').forEach(function(d){
      var vis=0; d.querySelectorAll('.it').forEach(function(it){
        var ok=!s||it.getAttribute('data-s').indexOf(s)>-1; it.style.display=ok?'':'none'; if(ok)vis++;});
      d.style.display=vis?'':'none'; if(vis)any=true;});
    nores.classList.toggle('hide',any||!s);
  });}
  // "Updated x min ago".
  function tick(){var m=Math.floor((Date.now()-loaded)/60000);
    upd.textContent=m<1?'Updated just now':'Updated '+m+' min ago';}
  setInterval(tick,20000);
  // Live updates: check for new data every 15s while the tab is open.
  var busy=false;
  function check(){
    if(busy||document.hidden) return; busy=true;
    fetch(poll,{credentials:'same-origin',cache:'no-store'}).then(function(r){
      if(r.status===401){say('Signed out. Send "dashboard" to Bhejo for a new link.');return null;}
      return r.ok?r.json():null;}).then(function(j){
      if(!j||j.v===v) return;
      var editing=document.querySelector('details[open]')||/SELECT|INPUT/.test(document.activeElement.tagName)&&document.activeElement.value;
      if(editing){say('New expense added — press R to refresh');v=j.v;}
      else{say('New expense added ✓');setTimeout(reload,700);}
    }).catch(function(){}).finally(function(){busy=false;});
  }
  setInterval(check,15000);
  document.addEventListener('visibilitychange',function(){if(!document.hidden)check();});
  // Close an open ⋯ menu when clicking elsewhere.
  document.addEventListener('click',function(ev){
    document.querySelectorAll('details.more[open]').forEach(function(d){if(!d.contains(ev.target))d.removeAttribute('open');});
  });
})();
"""


_CSS = """
:root{--ink:#14171A;--mut:#5E656B;--line:#E8E4DA;--bg:#F5F2EA;--card:#FFFDF8;--g:#0B3B2E;--g2:#0F6E55;--sa:#F2A65A;
--disp:'Bricolage Grotesque',Inter,system-ui,sans-serif}
*{box-sizing:border-box}html{-webkit-text-size-adjust:100%}
body{margin:0;font-family:Inter,system-ui,-apple-system,'Segoe UI',Roboto,sans-serif;color:var(--ink);background:var(--bg);
font-size:15px;line-height:1.45;background-image:radial-gradient(circle at 1px 1px,#e6e1d4 1px,transparent 0);background-size:22px 22px}
a{color:var(--g2)}h1,h2{font-family:var(--disp);letter-spacing:-.01em}h2{font-size:18px;margin:0}
.muted{color:var(--mut)}.small{font-size:13px}.hide{display:none!important}
/* top bar */
.bar{position:sticky;top:0;z-index:20;display:flex;flex-wrap:wrap;align-items:center;gap:14px 20px;padding:12px 28px;
background:rgba(245,242,234,.86);backdrop-filter:saturate(1.4) blur(10px);border-bottom:1px solid var(--line)}
.brand{display:flex;align-items:center;gap:10px}.bn{font-family:var(--disp);font-weight:800;font-size:22px;color:var(--g)}
.logo{width:36px;height:36px;border-radius:11px;background:var(--sa);color:var(--g);display:inline-flex;align-items:center;
justify-content:center;font-family:var(--disp);font-weight:800;font-size:19px;box-shadow:inset 0 -3px 0 rgba(0,0,0,.12)}
.logo.big{width:58px;height:58px;font-size:30px;margin:0 auto 14px}
.month{display:flex;align-items:center;gap:8px}.month h1{font-size:24px;margin:0 6px;white-space:nowrap}
.nb{width:34px;height:34px;border-radius:50%;border:1px solid var(--line);background:var(--card);display:inline-flex;
align-items:center;justify-content:center;text-decoration:none;color:var(--ink);font-size:20px;transition:.15s}
.nb:hover{background:var(--g);color:#fff;border-color:var(--g)}.nb.off{opacity:.3}
.seg{display:flex;background:#EAE5D8;border-radius:999px;padding:3px}.seg a{padding:6px 14px;border-radius:999px;
text-decoration:none;color:var(--mut);font-size:13px;font-weight:600;white-space:nowrap}.seg a.on{background:var(--g);color:#fff}
.tools{margin-left:auto;display:flex;align-items:center;gap:8px;flex-wrap:wrap}.tools form{margin:0}
.upd{font-size:12px;color:var(--mut);margin-right:4px}
.btn{display:inline-flex;align-items:center;gap:6px;height:38px;padding:0 14px;border-radius:999px;border:1px solid var(--g);
background:var(--g);color:#fff;font:600 14px Inter,system-ui,sans-serif;text-decoration:none;cursor:pointer;transition:.15s}
.btn:hover{filter:brightness(1.15)}.btn.ghost{background:transparent;color:var(--g);border-color:#CFC8B8}.btn.ghost:hover{background:#fff}
.spin{display:inline-block;font-size:17px;line-height:1}.btn.busy .spin{animation:sp .7s linear infinite}
@keyframes sp{to{transform:rotate(360deg)}}
main{max-width:1240px;margin:0 auto;padding:24px 28px 40px;display:flex;flex-direction:column;gap:18px}
/* hero */
.hero{display:grid;grid-template-columns:minmax(280px,1fr) minmax(320px,1.35fr);gap:28px;padding:28px 30px;border-radius:24px;
color:#fff;background:var(--g);position:relative;overflow:hidden;
background-image:radial-gradient(600px 260px at 105% -20%,rgba(242,166,90,.38),transparent 60%),
radial-gradient(420px 220px at -10% 120%,rgba(28,140,104,.55),transparent 60%)}
.hero:after{content:"";position:absolute;inset:0;background:repeating-linear-gradient(135deg,rgba(255,255,255,.025) 0 2px,transparent 2px 9px);pointer-events:none}
.eyebrow{font-size:13px;letter-spacing:.08em;text-transform:uppercase;color:#BFD8CD;font-weight:600}
.big{font-family:var(--disp);font-weight:800;font-size:clamp(44px,6vw,68px);line-height:1;margin:10px 0 10px;letter-spacing:-.03em}
.cmp{font-size:14px;color:#D5E6DE}.cmp.up{color:#FFC89A}.cmp.down{color:#9EE8C4}
.pills{display:flex;flex-wrap:wrap;gap:8px;margin-top:18px}.pill{font-size:13px;padding:6px 11px;border-radius:999px;
background:rgba(255,255,255,.09);border:1px solid rgba(255,255,255,.14);color:#DCEBE4}.pill b{color:#fff}
.hero-r{display:flex;flex-direction:column;justify-content:flex-end;min-width:0;position:relative;z-index:1}
.hero-r-head{display:flex;justify-content:space-between;font-size:13px;margin-bottom:10px;color:#DCEBE4}.muted-l{color:#9FBDB0}
svg.daily{width:100%;height:120px;display:block}svg.daily rect{transition:.15s}
svg.daily rect.on{fill:#7FD1AE}svg.daily rect.zero{fill:rgba(255,255,255,.16)}svg.daily rect.future{fill:rgba(255,255,255,.07)}
svg.daily rect.today{fill:var(--sa)}svg.daily a:hover rect{fill:#fff}
.axis{display:flex;justify-content:space-between;font-size:11px;color:#9FBDB0;margin-top:6px}
/* cards */
.card{background:var(--card);border:1px solid var(--line);border-radius:20px;padding:20px;box-shadow:0 1px 0 rgba(20,23,26,.03),0 8px 24px -18px rgba(20,23,26,.25)}
.card.warn{background:#FFF6EA;border-color:#EDC9A0}.card-h{display:flex;align-items:center;justify-content:space-between;gap:10px;margin-bottom:14px}
.grid3{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:18px}
.empty{color:var(--mut);margin:8px 0;font-size:14px}
/* calendar */
.cal{display:grid;grid-template-columns:repeat(7,1fr);gap:5px}.dow{font-size:11px;color:var(--mut);text-align:center;font-weight:600}
.cell{aspect-ratio:1;border-radius:9px;display:flex;align-items:flex-start;justify-content:flex-end;padding:4px 6px;
font-size:11px;text-decoration:none;color:#3c4a44;background:#F0ECE2;transition:transform .12s}
.cell:hover{transform:scale(1.08)}.cell.blank{background:none}
.cell.l1{background:#CDEBDD}.cell.l2{background:#8FD0B3}.cell.l3{background:#3FA57D;color:#fff}.cell.l4{background:#0F6E55;color:#fff}
.cell.tod{box-shadow:0 0 0 2px var(--sa)}.cell.sel{box-shadow:0 0 0 2px var(--ink)}.cell.fut{opacity:.45}
.legend{display:flex;gap:3px}.legend i{width:12px;height:12px;border-radius:3px;display:inline-block}
.legend .l1{background:#CDEBDD}.legend .l2{background:#8FD0B3}.legend .l3{background:#3FA57D}.legend .l4{background:#0F6E55}
/* ring */
.ringwrap{display:flex;flex-wrap:wrap;justify-content:center;gap:14px;align-items:center}.ring{width:116px;flex:none}
.ring-k{font-size:10px;fill:#5E656B;font-family:Inter,sans-serif}.ring-v{font-size:19px;font-weight:800;fill:#14171A;font-family:'Bricolage Grotesque',Inter,sans-serif}
.legendlist{flex:1 1 210px;min-width:0;display:flex;flex-direction:column;gap:2px}
.lg{display:grid;grid-template-columns:10px minmax(0,1fr) auto 30px;align-items:center;gap:7px;padding:5px 6px;border-radius:10px;
text-decoration:none;color:var(--ink);font-size:13.5px}.lg:hover,.lg.on{background:#F1EDE3}
.lg i{width:10px;height:10px;border-radius:3px}.lg-n{white-space:nowrap;overflow:hidden;text-overflow:ellipsis}.lg-v{font-weight:700}.lg-p{color:var(--mut);text-align:right;font-size:12px}
/* top payees */
.tp{display:grid;grid-template-columns:32px 1fr auto;grid-template-rows:auto 6px;column-gap:10px;row-gap:6px;align-items:center;margin-bottom:12px}
.av{grid-row:1/3;width:32px;height:32px;border-radius:10px;background:#E9F3EE;color:var(--g2);display:flex;align-items:center;justify-content:center;font-weight:700}
.tp-n{font-weight:600;font-size:14px;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}.tp-n small{color:var(--mut);font-weight:400;margin-left:6px}
.tp-v{font-weight:700;font-size:14px}.tp-bar{grid-column:2/4;height:6px;border-radius:3px;background:#F0ECE2}
.tp-bar i{display:block;height:6px;border-radius:3px;background:linear-gradient(90deg,var(--g2),#3FA57D)}
.biggest{margin-top:6px;padding-top:12px;border-top:1px dashed var(--line);font-size:13px;color:var(--mut)}.biggest b{color:var(--ink)}
/* review */
.rv{display:flex;flex-wrap:wrap;justify-content:space-between;align-items:center;gap:10px;padding:12px 0;border-top:1px solid #F1DFC8}
.rv:first-of-type{border-top:0}
/* feed */
.feed{padding:0;overflow:visible}.feed-h{display:flex;flex-wrap:wrap;align-items:center;gap:10px;padding:18px 20px;border-bottom:1px solid var(--line)}
.feed-t{color:var(--mut);font-size:13px}
.chip{font-size:13px;padding:5px 10px;border-radius:999px;background:#F1EDE3;text-decoration:none;color:var(--ink)}.chip.on{background:var(--g);color:#fff}
.search{margin-left:auto;display:flex;align-items:center;gap:6px;height:38px;padding:0 12px;border:1px solid var(--line);
border-radius:999px;background:#fff;min-width:240px}.search input{border:0;outline:0;font:inherit;width:100%;background:none}
.search:focus-within{border-color:var(--g2);box-shadow:0 0 0 3px rgba(15,110,85,.12)}
.day-h{display:flex;justify-content:space-between;padding:10px 20px;background:#F7F4EC;font-size:12px;font-weight:700;
color:var(--mut);text-transform:uppercase;letter-spacing:.06em;position:sticky;top:62px;z-index:2}
.it{display:grid;grid-template-columns:42px minmax(0,1fr) 190px 110px 40px;align-items:center;gap:14px;padding:12px 20px;border-top:1px solid #F1EEE6;transition:background .12s}
.it:hover{background:#FBF9F3}
.ic{width:42px;height:42px;border-radius:13px;display:flex;align-items:center;justify-content:center;font-size:20px}
.it-n{font-weight:600;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.it-note{font-size:13px;color:#3F4A45;background:#F3F0E7;border-radius:8px;padding:2px 8px;display:inline-block;margin:3px 0;max-width:100%}
.it-m{font-size:12.5px;color:var(--mut)}.flag{color:#B5651D}
.it-a{font-family:var(--disp);font-weight:700;font-size:18px;text-align:right;white-space:nowrap}.it-a.credit{color:var(--g2)}
.catform{display:flex;gap:6px;margin:0}.catro{font-size:13px;color:var(--mut)}
select{height:34px;width:100%;border:1px solid var(--line);border-radius:10px;padding:0 8px;font:inherit;font-size:13.5px;background:#fff;cursor:pointer}
select:hover{border-color:#CFC8B8}
.savebtn{height:34px;border-radius:10px;border:1px solid #CFE3DA;background:#F3FAF6;color:#0F4F3E;font:inherit;font-size:13px;cursor:pointer;padding:0 10px}
.js .savebtn{display:none}
details.more{position:relative}details.more summary{list-style:none;width:34px;height:34px;border-radius:10px;display:flex;
align-items:center;justify-content:center;cursor:pointer;color:var(--mut);font-size:18px}details.more summary::-webkit-details-marker{display:none}
details.more summary:hover,details.more[open] summary{background:#F1EDE3;color:var(--ink)}
.menu{position:absolute;right:0;top:38px;z-index:5;background:#fff;border:1px solid var(--line);border-radius:12px;padding:6px;min-width:190px;box-shadow:0 12px 30px -10px rgba(0,0,0,.25)}
.menu form{margin:0}.menu button{width:100%;text-align:left;border:0;background:none;padding:9px 10px;border-radius:8px;font:inherit;font-size:14px;cursor:pointer}
.menu button:hover{background:#F5F2EA}.menu .danger{color:#B33A2B}
.feed .empty{padding:20px}
.foot{text-align:center;font-size:12.5px;color:var(--mut);padding:6px 0}
.toast{position:fixed;left:50%;bottom:24px;transform:translate(-50%,30px);opacity:0;background:var(--ink);color:#fff;padding:11px 16px;
border-radius:12px;font-size:14px;transition:.25s;pointer-events:none;z-index:50}.toast.show{opacity:1;transform:translate(-50%,0)}
/* message pages */
.center{min-height:100vh;display:flex;align-items:center;justify-content:center;padding:20px}
.narrow{max-width:420px;text-align:center;padding:34px}.narrow h1{font-size:24px;margin:0 0 6px}
button.primary{display:inline-flex;align-items:center;justify-content:center;height:46px;padding:0 18px;border-radius:999px;border:0;
background:var(--g);color:#fff;font:600 15px Inter,system-ui,sans-serif;cursor:pointer}.wide{width:100%;margin-top:10px}
@media (max-width:1060px){.grid3{grid-template-columns:1fr 1fr}.grid3>.card:last-child{grid-column:1/-1}}
@media (max-width:820px){.hero{grid-template-columns:1fr;padding:22px}.grid3{grid-template-columns:1fr}
.it{grid-template-columns:40px minmax(0,1fr) auto 32px;row-gap:8px}.it-c{grid-column:2/4;grid-row:2}.it-x{grid-row:1;grid-column:4}
.it-a{grid-column:3;grid-row:1}.search{min-width:0;width:100%;margin-left:0}.tools{margin-left:0;width:100%}.upd{display:none}
.bar{padding:10px 16px}main{padding:16px}.day-h{top:0;position:static}}
/* family page */
.flash{background:#E9F6EF;border:1px solid #BFE3D0;color:#0F4F3E;border-radius:14px;padding:12px 16px;font-size:14.5px}
.fam-hero{align-items:center}.small-big{font-size:clamp(30px,4vw,44px)}.fam-hero .cmp{max-width:520px;line-height:1.55}
.eyebrow.dark{color:var(--g2)}
.create{display:flex;flex-direction:column;gap:10px;background:rgba(255,255,255,.08);border:1px solid rgba(255,255,255,.16);
border-radius:18px;padding:20px;position:relative;z-index:1}.create label{font-size:13px;color:#DCEBE4;font-weight:600}
.create input{height:46px;border-radius:12px;border:0;padding:0 14px;font:inherit;font-size:16px}
.btn.sa{background:var(--sa);border-color:var(--sa);color:var(--g);height:46px;justify-content:center}
.step{width:30px;height:30px;border-radius:50%;background:var(--g);color:#fff;display:flex;align-items:center;justify-content:center;font-weight:700;margin-bottom:10px}
.how h2{margin-bottom:4px}.how p{margin:0}
.grid2{display:grid;grid-template-columns:1.2fr 1fr;gap:18px}
.mem{display:grid;grid-template-columns:44px 1fr auto;gap:12px;align-items:center;padding:12px 0;border-top:1px solid #F1EEE6}
.mem:first-of-type{border-top:0}.mem-n{font-weight:600;display:flex;flex-wrap:wrap;gap:6px;align-items:center}
.big-av{width:44px;height:44px;border-radius:14px;font-size:14px}.mem.pending .big-av{background:#FFF1DF}
.badge{font-size:11px;font-weight:700;padding:2px 8px;border-radius:999px;background:#EAF3EE;color:var(--g2)}
.badge.you{background:var(--g);color:#fff}.badge.wait{background:#FFF1DF;color:#A15C12}
.btn.sm{height:32px;padding:0 12px;font-size:13px}
.addnum label{font-weight:600;font-size:14px;display:block;margin-bottom:8px}
.phone-in{display:flex;align-items:center;border:1px solid var(--line);border-radius:999px;background:#fff;padding:4px 4px 4px 14px;gap:8px}
.phone-in:focus-within{border-color:var(--g2);box-shadow:0 0 0 3px rgba(15,110,85,.12)}
.phone-in span{font-weight:600;color:var(--mut)}.phone-in input{flex:1;min-width:0;border:0;outline:0;font:inherit;font-size:16px;height:40px;background:none}
.addnum p{margin:10px 2px 0;line-height:1.5}
.toggle-f{display:flex;gap:14px;align-items:center;background:rgba(255,255,255,.08);border:1px solid rgba(255,255,255,.16);
border-radius:18px;padding:16px 18px;position:relative;z-index:1;margin:0}.toggle-f .muted{color:#BFD8CD}.toggle-f b{color:#fff}
.toggle{flex:none;width:52px;height:30px;border-radius:999px;border:0;background:rgba(255,255,255,.25);position:relative;cursor:pointer;padding:0}
.toggle i{position:absolute;top:3px;left:3px;width:24px;height:24px;border-radius:50%;background:#fff;transition:.2s}
.toggle.on{background:var(--sa)}.toggle.on i{left:25px}
.pill.link{text-decoration:none;color:#fff;background:rgba(242,166,90,.25);border-color:rgba(242,166,90,.5)}
.leave{margin-top:22px;padding-top:16px;border-top:1px dashed var(--line)}
details.confirm summary{cursor:pointer;color:#B33A2B;font-size:14px;font-weight:600}
.btn.danger-btn{background:#B33A2B;border-color:#B33A2B}
.invite-card{display:flex;flex-wrap:wrap;align-items:center;justify-content:space-between;gap:14px;background:#FFF6EA;border-color:#EDC9A0}
.invite-card h2{margin:4px 0}.invite-card p{margin:0}
@media (max-width:820px){.grid2{grid-template-columns:1fr}}
@media (prefers-reduced-motion:reduce){*{transition:none!important;animation:none!important}}
"""


# ---------------------------------------------------------------- family page
def _user_phone(deps: Deps, uid: str) -> str:
    enc = deps.repo.get_phone_enc(uid)
    try:
        return (crypto.decrypt_field(dek_for(deps, uid), enc, "users.phone") or "") if enc else ""
    except Exception:  # noqa: BLE001
        return ""


def _fmt_phone(n: str) -> str:
    n = re.sub(r"\D", "", n or "")
    if len(n) == 12 and n.startswith("91"):
        return f"+91 {n[2:7]} {n[7:]}"
    return f"+{n}" if n else "—"


def _wa_html(text: str) -> str:
    """A WhatsApp-style reply (*bold*, new lines) as safe HTML."""
    t = html.escape(text)
    t = re.sub(r"\*([^*\n]+)\*", r"<b>\1</b>", t)
    return t.replace("\n", "<br>")


def _simple_bar(active: str) -> str:
    tabs = "".join(f'<a class="{"on" if k == active else ""}" href="{u}">{lbl}</a>'
                   for k, u, lbl in (("home", "/app", "Overview"), ("family", "/app/family", "👪 Family")))
    return f"""
<header class="bar">
  <a class="brand" href="/app" style="text-decoration:none"><span class="logo">B</span><span class="bn">Bhejo</span></a>
  <div class="seg">{tabs}</div>
  <div class="tools">
    <form method="post" action="/logout"><button class="btn ghost" type="submit">Sign out</button></form>
  </div>
</header>"""


def _render_family(deps: Deps, user: dict, phone: str, flash: str) -> str:
    esc = html.escape
    uid = user["id"]
    repo = deps.repo
    g = repo.active_group(uid)
    note = f'<div class="flash" role="status">{_wa_html(flash)}</div>' if flash else ""

    if not g:
        inv = repo.pending_invite(phone_hash(deps, phone)) if phone else None
        invite_card = ""
        if inv:
            grp = repo.get_group(inv["group_id"])
            gname = esc(group_name(deps, grp)) if grp else "a family group"
            invite_card = f"""
<section class="card invite-card">
  <div><div class="eyebrow dark">You've been invited</div><h2>Join {gname}</h2>
  <p class="muted">Your expenses stay private. You choose what to share.</p></div>
  <form method="post" action="/app/family/join"><button class="btn" type="submit">Join {gname}</button></form>
</section>"""
        return f"""{_simple_bar("family")}
<main class="fam">
  {note}{invite_card}
  <section class="hero fam-hero">
    <div class="hero-l">
      <div class="eyebrow">Family</div>
      <div class="big small-big">Track the ghar's spending together</div>
      <p class="cmp">Make a group, add your family's WhatsApp numbers, and see shared expenses in one place.
      Everyone's expenses stay private until they choose to share.</p>
    </div>
    <form class="create" method="post" action="/app/family/create">
      <label for="gname">Group name</label>
      <input id="gname" name="name" maxlength="40" placeholder="e.g. Sharma Ghar" required>
      <button class="btn sa" type="submit">Create group</button>
    </form>
  </section>
  <section class="grid3 how">
    <div class="card"><div class="step">1</div><h2>Create</h2><p class="muted">Name your group. You'll be its owner.</p></div>
    <div class="card"><div class="step">2</div><h2>Add numbers</h2><p class="muted">Add family members' WhatsApp numbers here. They reply <b>join</b> to Bhejo.</p></div>
    <div class="card"><div class="step">3</div><h2>Share</h2><p class="muted">Reply <b>ghar</b> after an expense, or turn on auto-share. See it all under the family view.</p></div>
  </section>
</main>"""

    owner = g.get("created_by") == uid
    gname = esc(group_name(deps, g))
    members = repo.group_members(g["id"])
    invites = repo.list_invites(g["id"]) if owner else []
    auto_on = user.get("auto_share_group_id") == g["id"]

    def member_row(mrow) -> str:
        mu = mrow["user_id"]
        num = phone if mu == uid else _user_phone(deps, mu)
        is_owner = g.get("created_by") == mu
        joined = mrow.get("joined_at")
        if isinstance(joined, str):
            try:
                joined = datetime.fromisoformat(joined.replace("Z", "+00:00"))
            except ValueError:
                joined = None
        since = f"Joined {joined.astimezone(IST).strftime('%-d %b %Y')}" if joined else ""
        badges = ('<span class="badge you">You</span>' if mu == uid else "") + \
                 ('<span class="badge">Owner</span>' if is_owner else "")
        remove = ""
        if owner and mu != uid:
            remove = (f'<details class="more"><summary aria-label="Member actions">⋯</summary><div class="menu">'
                      f'<form method="post" action="/app/family/remove"><input type="hidden" name="member" value="{esc(mu)}">'
                      f'<button type="submit" class="danger">Remove from group</button></form></div></details>')
        return (f'<div class="mem"><span class="av big-av">{"⭐" if is_owner else "👤"}</span>'
                f'<div><div class="mem-n">{esc(_fmt_phone(num))} {badges}</div><div class="muted small">{esc(since)}</div></div>'
                f'<div class="it-x">{remove}</div></div>')

    def invite_row(inv) -> str:
        num = ""
        if inv.get("phone_enc"):
            try:
                num = crypto.decrypt_field(dek_for(deps, inv["invited_by"]), inv["phone_enc"], "group_invites.phone") or ""
            except Exception:  # noqa: BLE001
                num = ""
        exp = inv.get("expires_at")
        if isinstance(exp, str):
            try:
                exp = datetime.fromisoformat(exp.replace("Z", "+00:00"))
            except ValueError:
                exp = None
        left = ""
        if exp:
            days = max(0, (exp - deps.now()).days)
            left = "Expires today" if days == 0 else f"Expires in {days} day{'s' if days != 1 else ''}"
        return (f'<div class="mem pending"><span class="av big-av">⏳</span>'
                f'<div><div class="mem-n">{esc(_fmt_phone(num) if num else "Invited number")} '
                f'<span class="badge wait">Waiting for “join”</span></div><div class="muted small">{esc(left)}</div></div>'
                f'<form method="post" action="/app/family/cancel-invite"><input type="hidden" name="invite" value="{esc(inv["id"])}">'
                f'<button class="btn ghost sm" type="submit">Cancel</button></form></div>')

    add_form = ""
    if owner:
        add_form = """
<form class="addnum" method="post" action="/app/family/invite">
  <label for="ph">Add a family member's WhatsApp number</label>
  <div class="phone-in"><span>+91</span><input id="ph" name="phone" inputmode="tel" autocomplete="off"
    placeholder="98765 43210" pattern="[0-9+ ]{10,16}" required><button class="btn" type="submit">Add</button></div>
  <p class="muted small">If they've used Bhejo before, they get an invite on WhatsApp right away. If not, ask them to
  message Bhejo and reply <b>join</b>. The invite lasts 7 days.</p>
</form>"""
    else:
        add_form = '<p class="muted small">Only the group owner can add numbers.</p>'

    toggle = (f'<form method="post" action="/app/family/{"auto-off" if auto_on else "auto-on"}" class="toggle-f">'
              f'<button type="submit" class="toggle {"on" if auto_on else ""}" role="switch" aria-checked="{"true" if auto_on else "false"}">'
              f'<i></i></button><div><b>Share my new expenses automatically</b><div class="muted small">'
              f'{"On: everything you add is shared with " + gname + "." if auto_on else "Off: reply <b>ghar</b> on WhatsApp to share one expense."}'
              f'</div></div></form>')

    return f"""{_simple_bar("family")}
<main class="fam">
  {note}
  <section class="hero fam-hero">
    <div class="hero-l">
      <div class="eyebrow">Your family group</div>
      <div class="big small-big">{gname}</div>
      <p class="cmp">{len(members)} member{'s' if len(members) != 1 else ''}{f' · {len(invites)} invite' + ('s' if len(invites) != 1 else '') + ' waiting' if invites else ''}
      · {'You own this group' if owner else 'You are a member'}</p>
      <div class="pills"><a class="pill link" href="/app?scope=family">See family spending →</a></div>
    </div>
    <div class="fam-toggle">{toggle}</div>
  </section>
  <div class="grid2">
    <section class="card">
      <div class="card-h"><h2>Members</h2></div>
      {''.join(member_row(m) for m in members)}
      {''.join(invite_row(i) for i in invites)}
    </section>
    <section class="card">
      <div class="card-h"><h2>{'Add a number' if owner else 'Adding people'}</h2></div>
      {add_form}
      <div class="leave">
        <details class="confirm"><summary>Leave {gname}</summary>
          <p class="muted small">Your shared expenses become private again.{' Another member becomes the owner.' if owner and len(members) > 1 else ''}</p>
          <form method="post" action="/app/family/leave"><button class="btn danger-btn" type="submit">Yes, leave the group</button></form>
        </details>
      </div>
    </section>
  </div>
  <footer class="foot">👪 Members only see expenses that are shared. Numbers are stored encrypted.</footer>
</main>"""
