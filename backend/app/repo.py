"""Data access. `SupabaseRepo` talks to Postgres through Supabase's REST API with the
secret (service-role) key. `MemoryRepo` has the same methods and is used in tests.
Both must behave the same; tests/test_repo_contract.py checks MemoryRepo, and the
protected /internal/selftest endpoint checks SupabaseRepo against the real database."""

from __future__ import annotations

import logging
import uuid
from dataclasses import dataclass, field
from datetime import date, datetime, timedelta, timezone
from typing import Protocol

import httpx


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _new_id() -> str:
    return str(uuid.uuid4())


@dataclass
class Expense:
    id: str
    user_id: str
    direction: str
    is_refund: bool
    amount_paise: int
    occurred_at: datetime
    category: str | None
    payee_id: str | None
    source: str
    app: str | None
    utr_hmac: str | None
    dedupe_hmac: str
    note_enc: str | None = None
    status: str = "confirmed"
    group_id: str | None = None
    created_at: datetime = field(default_factory=_now)


@dataclass
class Payee:
    id: str
    user_id: str
    match_hmac: str
    display_name_enc: str | None
    raw_name_enc: str | None
    default_category: str | None


@dataclass
class Question:
    id: str
    user_id: str
    kind: str
    ref_id: str | None


class Repo(Protocol):
    # events / users
    def claim_event(self, key: str) -> bool: ...
    def get_user_by_phone_hmac(self, phone_hmac: str) -> dict | None: ...
    def get_user(self, user_id: str) -> dict | None: ...
    def create_user(self, phone_hmac: str, phone_enc_factory, wrapped_dek_factory) -> dict: ...
    def update_user(self, user_id: str, **fields) -> None: ...
    def get_wrapped_dek(self, user_id: str) -> str: ...
    def set_consent(self, user_id: str) -> None: ...
    def bump_usage(self, user_id: str, day: date) -> int: ...
    def delete_user(self, user_id: str) -> None: ...
    def audit(self, user_id: str | None, action: str) -> None: ...
    # expenses
    def get_expense(self, expense_id: str) -> Expense | None: ...
    def find_expense_by_dedupe(self, user_id: str, dedupe_hmac: str) -> Expense | None: ...
    def find_expense_by_utr(self, user_id: str, utr_hmac: str) -> Expense | None: ...
    def insert_expense(self, e: Expense) -> Expense: ...
    def update_expense(self, expense_id: str, **fields) -> None: ...
    def delete_expense(self, expense_id: str) -> None: ...
    def last_expense(self, user_id: str) -> Expense | None: ...
    def month_expenses(self, user_id: str, start: datetime, end: datetime) -> list[Expense]: ...
    def group_expenses(self, group_id: str, start: datetime, end: datetime) -> list[Expense]: ...
    # payees
    def get_payee(self, payee_id: str) -> Payee | None: ...
    def get_payees(self, ids: list[str]) -> dict[str, Payee]: ...
    def find_payee(self, user_id: str, match_hmac: str) -> Payee | None: ...
    def upsert_payee(self, p: Payee) -> Payee: ...
    # questions
    def open_question(self, user_id: str) -> Question | None: ...
    def ask(self, user_id: str, kind: str, ref_id: str | None) -> Question: ...
    def resolve(self, question_id: str) -> None: ...
    # family
    def create_group(self, name_enc: str, created_by: str) -> str: ...
    def add_member(self, group_id: str, user_id: str, role: str) -> None: ...
    def remove_member(self, group_id: str, user_id: str) -> None: ...
    def active_group(self, user_id: str) -> dict | None: ...
    def group_members(self, group_id: str) -> list[dict]: ...
    def get_group(self, group_id: str) -> dict | None: ...
    def update_group(self, group_id: str, **fields) -> None: ...
    def get_phone_enc(self, user_id: str) -> str | None: ...
    def create_invite(self, group_id: str, phone_hmac: str, invited_by: str, phone_enc: str | None = None) -> None: ...
    def list_invites(self, group_id: str) -> list[dict]: ...
    def mark_invite_notified(self, invite_id: str, at: datetime) -> None: ...
    def pending_invite(self, phone_hmac: str) -> dict | None: ...
    def delete_invite(self, invite_id: str) -> None: ...
    # dashboard login
    def create_login_link(self, token_hash: str, user_id: str, expires_at: datetime) -> None: ...
    def consume_login_link(self, token_hash: str) -> str | None: ...


@dataclass
class MemoryRepo:
    events: set = field(default_factory=set)
    users: dict = field(default_factory=dict)
    keys: dict = field(default_factory=dict)
    expenses: dict = field(default_factory=dict)
    payees: dict = field(default_factory=dict)
    questions: dict = field(default_factory=dict)
    usage: dict = field(default_factory=dict)
    audits: list = field(default_factory=list)
    groups: dict = field(default_factory=dict)
    members: dict = field(default_factory=dict)   # (group_id, user_id) -> row
    invites: dict = field(default_factory=dict)
    links: dict = field(default_factory=dict)

    # --- events / users ---
    def claim_event(self, key):
        if key in self.events:
            return False
        self.events.add(key)
        return True

    def get_user_by_phone_hmac(self, phone_hmac):
        return next((u for u in self.users.values() if u["phone_hmac"] == phone_hmac), None)

    def get_user(self, user_id):
        return self.users.get(user_id)

    def create_user(self, phone_hmac, phone_enc_factory, wrapped_dek_factory):
        uid = _new_id()
        u = {"id": uid, "phone_hmac": phone_hmac, "consent_at": None, "auto_share_group_id": None}
        self.users[uid] = u
        wrapped, _ = wrapped_dek_factory(uid)
        self.keys[uid] = wrapped
        u["phone_enc"] = phone_enc_factory(uid)
        return u

    def update_user(self, user_id, **fields):
        self.users[user_id].update(fields)

    def get_wrapped_dek(self, user_id):
        return self.keys[user_id]

    def set_consent(self, user_id):
        self.users[user_id]["consent_at"] = _now()

    def bump_usage(self, user_id, day):
        k = (user_id, day)
        self.usage[k] = self.usage.get(k, 0) + 1
        return self.usage[k]

    def delete_user(self, user_id):
        self.users.pop(user_id, None)
        self.keys.pop(user_id, None)
        for store in (self.expenses, self.payees, self.questions):
            for k in [k for k, v in store.items() if v.user_id == user_id]:
                store.pop(k)
        for k in [k for k in self.members if k[1] == user_id]:
            self.members.pop(k)
        for gid in [g for g, row in self.groups.items() if row["created_by"] == user_id]:
            self._delete_group(gid)

    def _delete_group(self, gid):
        self.groups.pop(gid, None)
        for k in [k for k in self.members if k[0] == gid]:
            self.members.pop(k)
        for k in [k for k, v in self.invites.items() if v["group_id"] == gid]:
            self.invites.pop(k)
        for e in self.expenses.values():
            if e.group_id == gid:
                e.group_id = None
        for u in self.users.values():
            if u.get("auto_share_group_id") == gid:
                u["auto_share_group_id"] = None

    def audit(self, user_id, action):
        self.audits.append((user_id, action))

    # --- expenses ---
    def get_expense(self, expense_id):
        return self.expenses.get(expense_id)

    def find_expense_by_dedupe(self, user_id, dedupe_hmac):
        return next((e for e in self.expenses.values()
                     if e.user_id == user_id and e.dedupe_hmac == dedupe_hmac), None)

    def find_expense_by_utr(self, user_id, utr_hmac):
        return next((e for e in self.expenses.values()
                     if e.user_id == user_id and e.utr_hmac == utr_hmac), None)

    def insert_expense(self, e):
        self.expenses[e.id] = e
        return e

    def update_expense(self, expense_id, **fields):
        for k, v in fields.items():
            setattr(self.expenses[expense_id], k, v)

    def delete_expense(self, expense_id):
        self.expenses.pop(expense_id, None)

    def last_expense(self, user_id):
        mine = [e for e in self.expenses.values() if e.user_id == user_id]
        return max(mine, key=lambda e: e.created_at) if mine else None

    def month_expenses(self, user_id, start, end):
        return sorted((e for e in self.expenses.values()
                       if e.user_id == user_id and start <= e.occurred_at < end),
                      key=lambda e: e.occurred_at, reverse=True)

    def group_expenses(self, group_id, start, end):
        return sorted((e for e in self.expenses.values()
                       if e.group_id == group_id and start <= e.occurred_at < end),
                      key=lambda e: e.occurred_at, reverse=True)

    # --- payees ---
    def get_payee(self, payee_id):
        return self.payees.get(payee_id)

    def get_payees(self, ids):
        return {i: self.payees[i] for i in ids if i in self.payees}

    def find_payee(self, user_id, match_hmac):
        return next((p for p in self.payees.values()
                     if p.user_id == user_id and p.match_hmac == match_hmac), None)

    def upsert_payee(self, p):
        existing = self.find_payee(p.user_id, p.match_hmac)
        if existing:
            p.id = existing.id
        self.payees[p.id] = p
        return p

    # --- questions ---
    def open_question(self, user_id):
        qs = [q for q in self.questions.values() if q.user_id == user_id and not getattr(q, "resolved", False)]
        return qs[-1] if qs else None

    def ask(self, user_id, kind, ref_id):
        for q in self.questions.values():  # a new question replaces any open one
            if q.user_id == user_id:
                q.resolved = True
        q = Question(_new_id(), user_id, kind, ref_id)
        self.questions[q.id] = q
        return q

    def resolve(self, question_id):
        if question_id in self.questions:
            self.questions[question_id].resolved = True

    # --- family ---
    def create_group(self, name_enc, created_by):
        gid = _new_id()
        self.groups[gid] = {"id": gid, "name_enc": name_enc, "created_by": created_by}
        return gid

    def add_member(self, group_id, user_id, role):
        if self.active_group(user_id):
            raise ValueError("already in a group")
        self.members[(group_id, user_id)] = {"group_id": group_id, "user_id": user_id, "role": role,
                                             "status": "active", "joined_at": _now()}

    def remove_member(self, group_id, user_id):
        self.members.pop((group_id, user_id), None)
        for e in self.expenses.values():
            if e.user_id == user_id and e.group_id == group_id:
                e.group_id = None
        u = self.users.get(user_id)
        if u and u.get("auto_share_group_id") == group_id:
            u["auto_share_group_id"] = None
        if not any(k[0] == group_id for k in self.members):
            self._delete_group(group_id)

    def active_group(self, user_id):
        row = next((m for (g, u), m in self.members.items() if u == user_id and m["status"] == "active"), None)
        if not row:
            return None
        return {**self.groups[row["group_id"]], "role": row["role"]}

    def group_members(self, group_id):
        return [m for (g, _), m in self.members.items() if g == group_id and m["status"] == "active"]

    def get_group(self, group_id):
        return self.groups.get(group_id)

    def update_group(self, group_id, **fields):
        self.groups[group_id].update(fields)

    def get_phone_enc(self, user_id):
        u = self.users.get(user_id)
        return u.get("phone_enc") if u else None

    def create_invite(self, group_id, phone_hmac, invited_by, phone_enc=None):
        for k, v in list(self.invites.items()):
            if v["group_id"] == group_id and v["phone_hmac"] == phone_hmac:
                self.invites.pop(k)
        iid = _new_id()
        self.invites[iid] = {"id": iid, "group_id": group_id, "phone_hmac": phone_hmac, "phone_enc": phone_enc,
                             "invited_by": invited_by, "created_at": _now(),
                             "expires_at": _now() + timedelta(days=7)}

    def mark_invite_notified(self, invite_id, at):
        if invite_id in self.invites:
            self.invites[invite_id]["notified_at"] = at

    def list_invites(self, group_id):
        return sorted((v for v in self.invites.values() if v["group_id"] == group_id and v["expires_at"] > _now()),
                      key=lambda v: v["created_at"])

    def pending_invite(self, phone_hmac):
        rows = [v for v in self.invites.values() if v["phone_hmac"] == phone_hmac and v["expires_at"] > _now()]
        return rows[-1] if rows else None

    def delete_invite(self, invite_id):
        self.invites.pop(invite_id, None)

    # --- login links ---
    def create_login_link(self, token_hash, user_id, expires_at):
        self.links[token_hash] = {"user_id": user_id, "expires_at": expires_at, "used_at": None}

    def consume_login_link(self, token_hash):
        row = self.links.get(token_hash)
        if not row or row["used_at"] or row["expires_at"] <= _now():
            return None
        row["used_at"] = _now()
        return row["user_id"]


class SupabaseRepo:
    """PostgREST over httpx. Keeps dependencies small enough for a Vercel function."""

    def __init__(self, url: str, service_key: str, client: httpx.Client | None = None):
        self.base = url.rstrip("/") + "/rest/v1"
        headers = {"apikey": service_key, "Content-Type": "application/json"}
        if not service_key.startswith("sb_"):
            # Legacy JWT service_role key also goes in Authorization. New sb_secret_ keys
            # go only in the apikey header; Supabase's gateway handles the rest.
            headers["Authorization"] = f"Bearer {service_key}"
        self.http = client or httpx.Client(timeout=httpx.Timeout(20, connect=5), headers=headers)

    # --- helpers ---
    def _get(self, table, params):
        r = self.http.get(f"{self.base}/{table}", params=params)
        r.raise_for_status()
        return r.json()

    def _post(self, table, body, prefer="return=representation", params=None):
        r = self.http.post(f"{self.base}/{table}", json=body, params=params, headers={"Prefer": prefer})
        r.raise_for_status()
        return r.json() if r.content else None

    def _patch(self, table, params, body, prefer="return=minimal"):
        r = self.http.patch(f"{self.base}/{table}", params=params, json=body, headers={"Prefer": prefer})
        r.raise_for_status()
        return r.json() if r.content else None

    def _delete(self, table, params):
        r = self.http.delete(f"{self.base}/{table}", params=params)
        r.raise_for_status()

    @staticmethod
    def _expense(row) -> Expense:
        row = dict(row)
        row["occurred_at"] = datetime.fromisoformat(row["occurred_at"])
        if row.get("created_at"):
            row["created_at"] = datetime.fromisoformat(row["created_at"])
        keep = Expense.__dataclass_fields__.keys()
        return Expense(**{k: row[k] for k in keep if k in row})

    @staticmethod
    def _payee(row) -> Payee:
        return Payee(**{k: row.get(k) for k in Payee.__dataclass_fields__})

    @staticmethod
    def _in(ids):
        return "in.(" + ",".join(ids) + ")"

    # --- events / users ---
    def claim_event(self, key):
        # With ignore-duplicates, PostgREST returns only rows it actually inserted:
        # an empty list means we've seen this delivery before.
        r = self.http.post(f"{self.base}/inbound_events", json={"idempotency_key": key},
                           headers={"Prefer": "return=representation,resolution=ignore-duplicates"},
                           params={"on_conflict": "idempotency_key"})
        r.raise_for_status()
        return len(r.json()) == 1

    _USER_COLS = "id,phone_hmac,consent_at,auto_share_group_id"
    _USER_COLS_BASIC = "id,phone_hmac,consent_at"
    _has_autoshare = True

    def _users(self, params):
        """Read users; keeps working if migration 0003 (auto_share_group_id) isn't applied yet."""
        if self._has_autoshare:
            try:
                return self._get("users", {**params, "select": self._USER_COLS})
            except httpx.HTTPStatusError as exc:
                if exc.response.status_code != 400 or "auto_share_group_id" not in exc.response.text:
                    raise
                SupabaseRepo._has_autoshare = False
                logging.getLogger("bhejo").error("migration 0003 missing: users.auto_share_group_id")
        rows = self._get("users", {**params, "select": self._USER_COLS_BASIC})
        return [{**r, "auto_share_group_id": None} for r in rows]

    def get_user_by_phone_hmac(self, phone_hmac):
        rows = self._users({"phone_hmac": f"eq.{phone_hmac}"})
        return rows[0] if rows else None

    def get_user(self, user_id):
        rows = self._users({"id": f"eq.{user_id}"})
        return rows[0] if rows else None

    def create_user(self, phone_hmac, phone_enc_factory, wrapped_dek_factory):
        uid = _new_id()
        row = self._post("users", {"id": uid, "phone_hmac": phone_hmac, "phone_enc": phone_enc_factory(uid)})[0]
        wrapped, version = wrapped_dek_factory(uid)
        self._post("user_keys", {"user_id": uid, "wrapped_dek": wrapped, "key_version": version})
        return {k: row.get(k) for k in self._USER_COLS.split(",")}  # missing column -> None

    def update_user(self, user_id, **fields):
        self._patch("users", {"id": f"eq.{user_id}"}, fields)

    def get_wrapped_dek(self, user_id):
        return self._get("user_keys", {"user_id": f"eq.{user_id}", "select": "wrapped_dek"})[0]["wrapped_dek"]

    def set_consent(self, user_id):
        self._patch("users", {"id": f"eq.{user_id}"}, {"consent_at": _now().isoformat()})

    def bump_usage(self, user_id, day):
        r = self.http.post(f"{self.base}/rpc/bump_usage", json={"p_user": user_id, "p_day": day.isoformat()})
        r.raise_for_status()
        return int(r.json())

    def delete_user(self, user_id):
        # Groups this user created go too (cascades to members, invites; expenses keep only their own rows).
        self._delete("groups", {"created_by": f"eq.{user_id}"})
        self._delete("users", {"id": f"eq.{user_id}"})  # cascades to every table

    def audit(self, user_id, action):
        self._post("audit_log", {"user_id": user_id, "action": action}, prefer="return=minimal")

    # --- expenses ---
    def get_expense(self, expense_id):
        rows = self._get("expenses", {"id": f"eq.{expense_id}"})
        return self._expense(rows[0]) if rows else None

    def find_expense_by_dedupe(self, user_id, dedupe_hmac):
        rows = self._get("expenses", {"user_id": f"eq.{user_id}", "dedupe_hmac": f"eq.{dedupe_hmac}"})
        return self._expense(rows[0]) if rows else None

    def find_expense_by_utr(self, user_id, utr_hmac):
        rows = self._get("expenses", {"user_id": f"eq.{user_id}", "utr_hmac": f"eq.{utr_hmac}"})
        return self._expense(rows[0]) if rows else None

    def insert_expense(self, e):
        body = {k: getattr(e, k) for k in Expense.__dataclass_fields__ if k != "created_at"}
        body["occurred_at"] = e.occurred_at.isoformat()
        return self._expense(self._post("expenses", body)[0])

    def update_expense(self, expense_id, **fields):
        self._patch("expenses", {"id": f"eq.{expense_id}"}, fields)

    def delete_expense(self, expense_id):
        self._delete("expenses", {"id": f"eq.{expense_id}"})

    def last_expense(self, user_id):
        rows = self._get("expenses", {"user_id": f"eq.{user_id}", "order": "created_at.desc", "limit": "1"})
        return self._expense(rows[0]) if rows else None

    def month_expenses(self, user_id, start, end):
        rows = self._get("expenses", [("user_id", f"eq.{user_id}"), ("occurred_at", f"gte.{start.isoformat()}"),
                                      ("occurred_at", f"lt.{end.isoformat()}"), ("order", "occurred_at.desc")])
        return [self._expense(r) for r in rows]

    def group_expenses(self, group_id, start, end):
        rows = self._get("expenses", [("group_id", f"eq.{group_id}"), ("occurred_at", f"gte.{start.isoformat()}"),
                                      ("occurred_at", f"lt.{end.isoformat()}"), ("order", "occurred_at.desc")])
        return [self._expense(r) for r in rows]

    # --- payees ---
    def get_payee(self, payee_id):
        rows = self._get("payees", {"id": f"eq.{payee_id}"})
        return self._payee(rows[0]) if rows else None

    def get_payees(self, ids):
        out: dict[str, Payee] = {}
        ids = list({i for i in ids if i})
        for i in range(0, len(ids), 100):
            for row in self._get("payees", {"id": self._in(ids[i:i + 100])}):
                out[row["id"]] = self._payee(row)
        return out

    def find_payee(self, user_id, match_hmac):
        rows = self._get("payees", {"user_id": f"eq.{user_id}", "match_hmac": f"eq.{match_hmac}"})
        return self._payee(rows[0]) if rows else None

    def upsert_payee(self, p):
        body = {k: getattr(p, k) for k in Payee.__dataclass_fields__}
        existing = self.find_payee(p.user_id, p.match_hmac)
        if existing:
            body["id"] = existing.id
        rows = self._post("payees", body, prefer="return=representation,resolution=merge-duplicates",
                          params={"on_conflict": "user_id,match_hmac"})
        return self._payee(rows[0])

    # --- questions ---
    def open_question(self, user_id):
        rows = self._get("pending_questions", {
            "user_id": f"eq.{user_id}", "resolved_at": "is.null",
            "expires_at": f"gt.{_now().isoformat()}", "order": "created_at.desc", "limit": "1"})
        if not rows:
            return None
        r = rows[0]
        return Question(r["id"], r["user_id"], r["kind"], r["ref_id"])

    def ask(self, user_id, kind, ref_id):
        self._patch("pending_questions", {"user_id": f"eq.{user_id}", "resolved_at": "is.null"},
                    {"resolved_at": _now().isoformat()})
        r = self._post("pending_questions", {"user_id": user_id, "kind": kind, "ref_id": ref_id})[0]
        return Question(r["id"], r["user_id"], r["kind"], r["ref_id"])

    def resolve(self, question_id):
        self._patch("pending_questions", {"id": f"eq.{question_id}"}, {"resolved_at": _now().isoformat()})

    # --- family ---
    def create_group(self, name_enc, created_by):
        return self._post("groups", {"name_enc": name_enc, "created_by": created_by})[0]["id"]

    def add_member(self, group_id, user_id, role):
        self._post("group_members", {"group_id": group_id, "user_id": user_id, "role": role,
                                     "status": "active", "joined_at": _now().isoformat()},
                   prefer="return=minimal")

    def remove_member(self, group_id, user_id):
        self._delete("group_members", {"group_id": f"eq.{group_id}", "user_id": f"eq.{user_id}"})
        self._patch("expenses", {"user_id": f"eq.{user_id}", "group_id": f"eq.{group_id}"}, {"group_id": None})
        if self._has_autoshare:
            self._patch("users", {"id": f"eq.{user_id}", "auto_share_group_id": f"eq.{group_id}"},
                        {"auto_share_group_id": None})
        if not self._get("group_members", {"group_id": f"eq.{group_id}", "select": "user_id", "limit": "1"}):
            self._delete("groups", {"id": f"eq.{group_id}"})

    def active_group(self, user_id):
        rows = self._get("group_members", {"user_id": f"eq.{user_id}", "status": "eq.active",
                                           "select": "role,groups(id,name_enc,created_by)"})
        if not rows or not rows[0].get("groups"):
            return None
        return {**rows[0]["groups"], "role": rows[0]["role"]}

    def group_members(self, group_id):
        return self._get("group_members", {"group_id": f"eq.{group_id}", "status": "eq.active",
                                           "order": "joined_at.asc"})

    def get_group(self, group_id):
        rows = self._get("groups", {"id": f"eq.{group_id}"})
        return rows[0] if rows else None

    def update_group(self, group_id, **fields):
        self._patch("groups", {"id": f"eq.{group_id}"}, fields)

    def get_phone_enc(self, user_id):
        rows = self._get("users", {"id": f"eq.{user_id}", "select": "phone_enc"})
        return rows[0]["phone_enc"] if rows else None

    def create_invite(self, group_id, phone_hmac, invited_by, phone_enc=None):
        row = {"group_id": group_id, "phone_hmac": phone_hmac, "invited_by": invited_by,
               "created_at": _now().isoformat(), "expires_at": (_now() + timedelta(days=7)).isoformat()}
        if phone_enc:
            row["phone_enc"] = phone_enc
        self._post("group_invites", row, prefer="return=minimal,resolution=merge-duplicates",
                   params={"on_conflict": "group_id,phone_hmac"})

    def mark_invite_notified(self, invite_id, at):
        try:
            self._patch("group_invites", {"id": f"eq.{invite_id}"}, {"notified_at": at.isoformat()})
        except httpx.HTTPStatusError:
            logging.getLogger("bhejo").error("migration 0005 missing: group_invites.notified_at")

    def list_invites(self, group_id):
        return self._get("group_invites", {"group_id": f"eq.{group_id}", "expires_at": f"gt.{_now().isoformat()}",
                                           "order": "created_at.asc"})

    def pending_invite(self, phone_hmac):
        try:
            rows = self._get("group_invites", {"phone_hmac": f"eq.{phone_hmac}",
                                               "expires_at": f"gt.{_now().isoformat()}",
                                               "order": "created_at.desc", "limit": "1"})
        except httpx.HTTPStatusError as exc:
            if exc.response.status_code in (400, 404) and "group_invites" in exc.response.text:
                logging.getLogger("bhejo").error("migration 0003 missing: group_invites")
                return None  # no invites table yet means no invites
            raise
        return rows[0] if rows else None

    def delete_invite(self, invite_id):
        self._delete("group_invites", {"id": f"eq.{invite_id}"})

    # --- login links ---
    def create_login_link(self, token_hash, user_id, expires_at):
        self._post("login_links", {"token_hash": token_hash, "user_id": user_id,
                                   "expires_at": expires_at.isoformat()}, prefer="return=minimal")

    def consume_login_link(self, token_hash):
        # One atomic update: only an unused, unexpired link matches, and it is marked used.
        rows = self._patch("login_links",
                           [("token_hash", f"eq.{token_hash}"), ("used_at", "is.null"),
                            ("expires_at", f"gt.{_now().isoformat()}")],
                           {"used_at": _now().isoformat()}, prefer="return=representation")
        return rows[0]["user_id"] if rows else None
