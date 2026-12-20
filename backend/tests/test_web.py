"""Dashboard: login link, session cookie, ownership checks, CSRF, export."""

import base64
import os
import re
from datetime import datetime

import pytest
from fastapi.testclient import TestClient

from app import main
from app.parsing.common import IST
from app.pipeline import Deps, handle_message
from app.repo import MemoryRepo

NOW = datetime(2026, 12, 20, 14, 30, tzinfo=IST)
HOST = "bhejo.test"
ORIGIN = f"https://{HOST}"


class Msgr:
    def __init__(self):
        self.sent = []

    def send_text(self, to, body):
        self.sent.append((to, body))

    def download_media(self, message, max_bytes):
        raise AssertionError


@pytest.fixture
def env(monkeypatch):
    monkeypatch.setenv("LOGIN_LINK_SECRET", base64.b64encode(os.urandom(32)).decode())
    main.get_settings.cache_clear()
    m = Msgr()
    deps = Deps(repo=MemoryRepo(), messenger=m, master_key=os.urandom(32), hmac_key=os.urandom(32),
                ocr=lambda b: [], now=lambda: NOW, dashboard_url=ORIGIN)
    monkeypatch.setattr(main, "_deps", deps)
    client = TestClient(main.app, base_url=ORIGIN)
    yield deps, m, client
    main.get_settings.cache_clear()


def say(deps, phone, body, mid=[0]):
    mid[0] += 1
    handle_message({"from": phone, "type": "text", "id": f"w{mid[0]}", "text": {"body": body}}, deps)
    return deps.messenger.sent[-1][1]


def login(deps, client, phone="919900000001"):
    say(deps, phone, "hi")
    say(deps, phone, "yes")
    link = re.search(r"https://\S+", say(deps, phone, "dashboard")).group(0)
    token = link.split("t=")[1]
    page = client.get(f"/login?t={token}")
    assert page.status_code == 200 and "Continue" in page.text
    r = client.post("/login", data={"t": token}, headers={"Origin": ORIGIN}, follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"] == "/app"
    return token


def test_login_and_dashboard(env):
    deps, m, client = env
    login(deps, client)
    say(deps, "919900000001", "50 chai, 300 petrol, 500 ramesh")
    page = client.get("/app")
    assert page.status_code == 200
    for text in ("December 2026", "Where it went", "Chai", "Petrol", "₹850", "Export CSV"):
        assert text in page.text
    assert page.headers["Content-Security-Policy"].startswith("default-src 'none'")
    assert page.headers["Cache-Control"] == "no-store"


def test_link_is_single_use_and_needs_post(env):
    deps, m, client = env
    token = login(deps, client)
    client.cookies.clear()
    r = client.post("/login", data={"t": token}, headers={"Origin": ORIGIN}, follow_redirects=False)
    assert r.status_code == 400 and "expired" in r.text
    assert client.get("/app").status_code == 401


def test_login_post_from_other_site_refused(env):
    deps, m, client = env
    say(deps, "919900000001", "hi")
    say(deps, "919900000001", "yes")
    token = re.search(r"t=(\S+)", say(deps, "919900000001", "dashboard")).group(1)
    r = client.post("/login", data={"t": token}, headers={"Origin": "https://evil.example"})
    assert r.status_code == 403


def test_tampered_cookie_rejected(env):
    deps, m, client = env
    login(deps, client)
    good = client.cookies.get("bhejo_session")
    uid, exp, mac = good.split(".")
    client.cookies.set("bhejo_session", f"{uid}.{int(exp) + 999}.{mac}", domain=HOST)
    assert client.get("/app").status_code == 401


def test_category_change_and_ownership(env):
    deps, m, client = env
    login(deps, client)
    say(deps, "919900000001", "500 ramesh")
    e = next(iter(deps.repo.expenses.values()))
    r = client.post(f"/app/expense/{e.id}/category", data={"category": "Household"},
                    headers={"Origin": ORIGIN}, follow_redirects=False)
    assert r.status_code == 303
    assert e.category == "Household" and e.status == "confirmed"
    assert deps.repo.get_payee(e.payee_id).default_category == "Household"  # remembered
    # Without our Origin: refused (CSRF)
    assert client.post(f"/app/expense/{e.id}/category", data={"category": "Food"},
                       headers={"Origin": "https://evil.example"}).status_code == 403
    # Someone else's expense: refused
    say(deps, "919900000009", "hi")
    say(deps, "919900000009", "yes")
    say(deps, "919900000009", "70 chai")
    other = next(x for x in deps.repo.expenses.values() if x.id != e.id)
    assert client.post(f"/app/expense/{other.id}/delete", headers={"Origin": ORIGIN}).status_code == 404
    assert other.id in deps.repo.expenses


def test_export_csv_escapes_formulas(env):
    deps, m, client = env
    login(deps, client)
    say(deps, "919900000001", "120 =HYPERLINK")
    r = client.get("/app/export.csv")
    assert r.status_code == 200 and r.headers["content-type"].startswith("text/csv")
    assert "attachment" in r.headers["content-disposition"]
    body = r.text.splitlines()
    assert body[0].startswith("date,time,payee,category,amount_inr")
    assert "120.00" in body[1]
    assert ",=HYPERLINK" not in r.text


def test_family_view(env):
    deps, m, client = env
    login(deps, client)
    a, b = "919900000001", "919900000002"
    say(deps, a, "family create Ghar")
    say(deps, b, "hi")
    say(deps, b, "yes")
    say(deps, a, f"family invite +{b}")
    say(deps, b, "join")
    say(deps, b, "family auto on")
    say(deps, b, "400 sabzi")
    page = client.get("/app?scope=family")
    assert page.status_code == 200 and "Shared expenses" in page.text and "Sabzi" in page.text
    assert "By member" in page.text and "••0002" in page.text


def test_html_is_escaped(env):
    deps, m, client = env
    login(deps, client)
    say(deps, "919900000001", "60 <script>alert(1)</script>")
    page = client.get("/app").text
    assert "<script>" not in page


def test_selftest_hidden_on_public_address(env, monkeypatch):
    deps, m, client = env
    monkeypatch.setenv("VERCEL_URL", "bhejo-backend-abc123-team.vercel.app")
    monkeypatch.setenv("VERCEL_PROJECT_PRODUCTION_URL", "bhejo-backend.vercel.app")
    c = TestClient(main.app, base_url="https://bhejo-backend.vercel.app")
    assert c.get("/internal/selftest").status_code == 404


# ---------------------------------------------------------------- family page
def _post(client, path, **data):
    return client.post(path, data=data, headers={"Origin": ORIGIN}, follow_redirects=True)


def test_family_portal_flow(env):
    deps, m, client = env
    login(deps, client)                                   # owner: ...0001
    page = client.get("/app/family")
    assert page.status_code == 200 and "Create group" in page.text

    r = _post(client, "/app/family/create", name="Sharma <b>Ghar</b>")
    assert "Created" in r.text and "Sharma" in r.text and "<b>Ghar</b>" not in r.text
    assert "Add a family member" in r.text

    say(deps, "919900000002", "hi"); say(deps, "919900000002", "yes")
    r = _post(client, "/app/family/invite", phone="99000 00002")
    assert "Invite sent" in r.text
    assert "+91 99000 00002" in r.text and "Waiting for" in r.text     # owner sees the invited number
    assert any("join" in body for to, body in m.sent if to == "919900000002")

    bad = _post(client, "/app/family/invite", phone="12")
    assert "full number" in bad.text

    inv = deps.repo.list_invites(deps.repo.active_group(next(iter(deps.repo.users)))["id"])[0]
    r = _post(client, "/app/family/cancel-invite", invite=inv["id"])
    assert "Invite cancelled" in r.text and "Waiting for" not in r.text
    _post(client, "/app/family/invite", phone="9900000002")

    # The invited person joins from their own dashboard.
    c2 = TestClient(main.app, base_url=ORIGIN)
    login(deps, c2, phone="919900000002")
    p2 = c2.get("/app/family")
    assert "You've been invited" in p2.text
    r = _post(c2, "/app/family/join")
    assert "You joined" in r.text and "Only the group owner can add numbers" in r.text
    assert "Remove from group" not in r.text

    # Owner sees both members; auto-share toggles; owner removes the member.
    r = client.get("/app/family")
    assert "+91 99000 00001" in r.text and "+91 99000 00002" in r.text and "Owner" in r.text
    r = _post(client, "/app/family/auto-on")
    assert "Auto-share is <b>on</b>" in r.text and 'aria-checked="true"' in r.text
    member_id = next(u for u, row in deps.repo.users.items() if u != deps.repo.active_group(u)["created_by"])
    # A member can't remove anyone.
    assert "Only the person who created" in _post(c2, "/app/family/remove", member=member_id).text
    r = _post(client, "/app/family/remove", member=member_id)
    assert "Removed from the group" in r.text and "+91 99000 00002" not in r.text
    assert deps.repo.active_group(member_id) is None

    r = _post(client, "/app/family/leave")
    assert "Create group" in r.text


def test_family_actions_need_same_origin(env):
    deps, m, client = env
    login(deps, client)
    r = client.post("/app/family/create", data={"name": "X"}, headers={"Origin": "https://evil.example"})
    assert r.status_code == 403
    assert deps.repo.active_group(next(iter(deps.repo.users))) is None
