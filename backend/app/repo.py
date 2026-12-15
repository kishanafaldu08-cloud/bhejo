"""Data access. `SupabaseRepo` talks to Postgres through Supabase's REST API with the
service-role key. `MemoryRepo` is a stand-in with the same methods, used in tests."""

from __future__ import annotations

import uuid
from dataclasses import dataclass, field
from datetime import date, datetime, timezone
from typing import Protocol

import httpx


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
    def claim_event(self, key: str) -> bool: ...
    def get_user_by_phone_hmac(self, phone_hmac: str) -> dict | None: ...
    def create_user(self, phone_hmac: str, phone_enc_factory, wrapped_dek_factory) -> dict: ...
    def get_wrapped_dek(self, user_id: str) -> str: ...
    def set_consent(self, user_id: str) -> None: ...
    def bump_usage(self, user_id: str, day: date) -> int: ...
    def get_expense(self, expense_id: str) -> Expense | None: ...
    def get_payee(self, payee_id: str) -> Payee | None: ...
    def find_expense_by_dedupe(self, user_id: str, dedupe_hmac: str) -> Expense | None: ...
    def find_expense_by_utr(self, user_id: str, utr_hmac: str) -> Expense | None: ...
    def insert_expense(self, e: Expense) -> Expense: ...
    def update_expense(self, expense_id: str, **fields) -> None: ...
    def delete_expense(self, expense_id: str) -> None: ...
    def last_expense(self, user_id: str) -> Expense | None: ...
    def month_expenses(self, user_id: str, start: datetime, end: datetime) -> list[Expense]: ...
    def find_payee(self, user_id: str, match_hmac: str) -> Payee | None: ...
    def upsert_payee(self, p: Payee) -> Payee: ...
    def open_question(self, user_id: str) -> Question | None: ...
    def ask(self, user_id: str, kind: str, ref_id: str | None) -> Question: ...
    def resolve(self, question_id: str) -> None: ...
    def delete_user(self, user_id: str) -> None: ...
    def audit(self, user_id: str | None, action: str) -> None: ...


def _new_id() -> str:
    return str(uuid.uuid4())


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

    def claim_event(self, key):
        if key in self.events:
            return False
        self.events.add(key)
        return True

    def get_user_by_phone_hmac(self, phone_hmac):
        return next((u for u in self.users.values() if u["phone_hmac"] == phone_hmac), None)

    def create_user(self, phone_hmac, phone_enc_factory, wrapped_dek_factory):
        uid = _new_id()
        u = {"id": uid, "phone_hmac": phone_hmac, "consent_at": None}
        self.users[uid] = u
        dek_wrapped, _ = wrapped_dek_factory(uid)
        self.keys[uid] = dek_wrapped
        u["phone_enc"] = phone_enc_factory(uid)
        return u

    def get_wrapped_dek(self, user_id):
        return self.keys[user_id]

    def set_consent(self, user_id):
        self.users[user_id]["consent_at"] = datetime.now(timezone.utc)

    def bump_usage(self, user_id, day):
        k = (user_id, day)
        self.usage[k] = self.usage.get(k, 0) + 1
        return self.usage[k]

    def get_expense(self, expense_id):
        return self.expenses.get(expense_id)

    def get_payee(self, payee_id):
        return self.payees.get(payee_id)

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
        return mine[-1] if mine else None

    def month_expenses(self, user_id, start, end):
        return [e for e in self.expenses.values()
                if e.user_id == user_id and start <= e.occurred_at < end]

    def find_payee(self, user_id, match_hmac):
        return next((p for p in self.payees.values()
                     if p.user_id == user_id and p.match_hmac == match_hmac), None)

    def upsert_payee(self, p):
        existing = self.find_payee(p.user_id, p.match_hmac)
        if existing:
            p.id = existing.id
        self.payees[p.id] = p
        return p

    def open_question(self, user_id):
        qs = [q for q in self.questions.values() if q.user_id == user_id and not getattr(q, "resolved", False)]
        return qs[-1] if qs else None

    def ask(self, user_id, kind, ref_id):
        q = Question(_new_id(), user_id, kind, ref_id)
        self.questions[q.id] = q
        return q

    def resolve(self, question_id):
        self.questions[question_id].resolved = True

    def delete_user(self, user_id):
        self.users.pop(user_id, None)
        self.keys.pop(user_id, None)
        for store in (self.expenses, self.payees, self.questions):
            for k in [k for k, v in store.items() if v.user_id == user_id]:
                store.pop(k)

    def audit(self, user_id, action):
        self.audits.append((user_id, action))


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

    def _patch(self, table, params, body):
        r = self.http.patch(f"{self.base}/{table}", params=params, json=body)
        r.raise_for_status()

    def _delete(self, table, params):
        r = self.http.delete(f"{self.base}/{table}", params=params)
        r.raise_for_status()

    @staticmethod
    def _expense(row) -> Expense:
        row = dict(row)
        row["occurred_at"] = datetime.fromisoformat(row["occurred_at"])
        keep = Expense.__dataclass_fields__.keys()
        return Expense(**{k: row.get(k) for k in keep})

    @staticmethod
    def _payee(row) -> Payee:
        return Payee(**{k: row.get(k) for k in Payee.__dataclass_fields__})

    # --- events / users ---
    def claim_event(self, key):
        # With ignore-duplicates, PostgREST returns only rows it actually inserted:
        # an empty list means we've seen this delivery before.
        r = self.http.post(f"{self.base}/inbound_events", json={"idempotency_key": key},
                           headers={"Prefer": "return=representation,resolution=ignore-duplicates"},
                           params={"on_conflict": "idempotency_key"})
        r.raise_for_status()
        return len(r.json()) == 1

    def get_user_by_phone_hmac(self, phone_hmac):
        rows = self._get("users", {"phone_hmac": f"eq.{phone_hmac}", "select": "id,phone_hmac,consent_at"})
        return rows[0] if rows else None

    def create_user(self, phone_hmac, phone_enc_factory, wrapped_dek_factory):
        uid = _new_id()
        row = self._post("users", {"id": uid, "phone_hmac": phone_hmac, "phone_enc": phone_enc_factory(uid)})[0]
        wrapped, version = wrapped_dek_factory(uid)
        self._post("user_keys", {"user_id": uid, "wrapped_dek": wrapped, "key_version": version})
        return row

    def get_wrapped_dek(self, user_id):
        return self._get("user_keys", {"user_id": f"eq.{user_id}", "select": "wrapped_dek"})[0]["wrapped_dek"]

    def set_consent(self, user_id):
        self._patch("users", {"id": f"eq.{user_id}"}, {"consent_at": datetime.now(timezone.utc).isoformat()})

    def bump_usage(self, user_id, day):
        r = self.http.post(f"{self.base}/rpc/bump_usage", json={"p_user": user_id, "p_day": day.isoformat()})
        r.raise_for_status()
        return int(r.json())

    # --- expenses ---
    def get_expense(self, expense_id):
        rows = self._get("expenses", {"id": f"eq.{expense_id}"})
        return self._expense(rows[0]) if rows else None

    def get_payee(self, payee_id):
        rows = self._get("payees", {"id": f"eq.{payee_id}"})
        return self._payee(rows[0]) if rows else None

    def find_expense_by_dedupe(self, user_id, dedupe_hmac):
        rows = self._get("expenses", {"user_id": f"eq.{user_id}", "dedupe_hmac": f"eq.{dedupe_hmac}"})
        return self._expense(rows[0]) if rows else None

    def find_expense_by_utr(self, user_id, utr_hmac):
        rows = self._get("expenses", {"user_id": f"eq.{user_id}", "utr_hmac": f"eq.{utr_hmac}"})
        return self._expense(rows[0]) if rows else None

    def insert_expense(self, e):
        body = {k: getattr(e, k) for k in Expense.__dataclass_fields__}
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
                                      ("occurred_at", f"lt.{end.isoformat()}")])
        return [self._expense(r) for r in rows]

    # --- payees ---
    def find_payee(self, user_id, match_hmac):
        rows = self._get("payees", {"user_id": f"eq.{user_id}", "match_hmac": f"eq.{match_hmac}"})
        return self._payee(rows[0]) if rows else None

    def upsert_payee(self, p):
        body = {k: getattr(p, k) for k in Payee.__dataclass_fields__}
        rows = self._post("payees", body, prefer="return=representation,resolution=merge-duplicates",
                          params={"on_conflict": "user_id,match_hmac"})
        return self._payee(rows[0])

    # --- questions ---
    def open_question(self, user_id):
        rows = self._get("pending_questions", {
            "user_id": f"eq.{user_id}", "resolved_at": "is.null",
            "expires_at": f"gt.{datetime.now(timezone.utc).isoformat()}",
            "order": "created_at.desc", "limit": "1"})
        if not rows:
            return None
        r = rows[0]
        return Question(r["id"], r["user_id"], r["kind"], r["ref_id"])

    def ask(self, user_id, kind, ref_id):
        r = self._post("pending_questions", {"user_id": user_id, "kind": kind, "ref_id": ref_id})[0]
        return Question(r["id"], r["user_id"], r["kind"], r["ref_id"])

    def resolve(self, question_id):
        self._patch("pending_questions", {"id": f"eq.{question_id}"},
                    {"resolved_at": datetime.now(timezone.utc).isoformat()})

    def delete_user(self, user_id):
        self._delete("users", {"id": f"eq.{user_id}"})  # cascades to every table

    def audit(self, user_id, action):
        self._post("audit_log", {"user_id": user_id, "action": action}, prefer="return=minimal")
