"""SupabaseRepo against a fake PostgREST: request shapes and the missing-migration fallback."""

import json

import httpx

from app.repo import SupabaseRepo


def make(handler):
    return SupabaseRepo("https://x.supabase.co", "sb_secret_test",
                        client=httpx.Client(transport=httpx.MockTransport(handler),
                                            headers={"apikey": "sb_secret_test"}))


def test_user_read_falls_back_when_column_missing():
    SupabaseRepo._has_autoshare = True
    calls = []

    def handler(req):
        calls.append(str(req.url))
        if "auto_share_group_id" in str(req.url):
            return httpx.Response(400, text='{"message":"column users.auto_share_group_id does not exist"}')
        return httpx.Response(200, json=[{"id": "u1", "phone_hmac": "h", "consent_at": None}])

    repo = make(handler)
    u = repo.get_user_by_phone_hmac("h")
    assert u == {"id": "u1", "phone_hmac": "h", "consent_at": None, "auto_share_group_id": None}
    repo.get_user("u1")
    assert sum("auto_share_group_id" in c for c in calls) == 1  # remembered, not retried each time
    SupabaseRepo._has_autoshare = True


def test_consume_login_link_is_one_atomic_update():
    seen = {}

    def handler(req):
        seen["method"], seen["url"] = req.method, str(req.url)
        seen["prefer"] = req.headers.get("prefer")
        return httpx.Response(200, json=[{"user_id": "u9"}])

    assert make(handler).consume_login_link("abc") == "u9"
    assert seen["method"] == "PATCH" and "used_at=is.null" in seen["url"] and "expires_at=gt." in seen["url"]
    assert seen["prefer"] == "return=representation"


def test_claim_event_duplicate():
    def handler(req):
        return httpx.Response(201, json=[])  # ignore-duplicates returned nothing: seen before
    assert make(handler).claim_event("k") is False
