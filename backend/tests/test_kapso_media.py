import httpx
import pytest

from app.kapso import KapsoClient, MediaError

KAPSO_URL = "https://app.kapso.ai/rails/active_storage/blobs/redirect/abc/image.jpeg"
STORAGE_URL = "https://bucket.r2.cloudflarestorage.com/obj?X-Amz-Signature=secret"


def make_client(handler):
    return KapsoClient("test-api-key", "123", "https://api.kapso.ai/meta/whatsapp/v24.0",
                       client=httpx.Client(transport=httpx.MockTransport(handler)))


def msg():
    return {"type": "image", "image": {"id": "m1"},
            "kapso": {"media_data": {"url": KAPSO_URL, "content_type": "image/jpeg"}}}


def test_follows_kapso_redirect_without_leaking_key():
    seen = []

    def handler(request):
        seen.append((request.url.host, request.headers.get("X-API-Key")))
        if request.url.host == "app.kapso.ai":
            return httpx.Response(302, headers={"location": STORAGE_URL})
        return httpx.Response(200, content=b"JPEGDATA", headers={"content-type": "image/jpeg"})

    data, ctype = make_client(handler).download_media(msg(), 1_000_000)
    assert data == b"JPEGDATA" and ctype == "image/jpeg"
    assert seen == [("app.kapso.ai", "test-api-key"), ("bucket.r2.cloudflarestorage.com", None)]


def test_error_message_has_no_url():
    def handler(request):
        if request.url.host == "app.kapso.ai":
            return httpx.Response(302, headers={"location": STORAGE_URL})
        return httpx.Response(403)

    with pytest.raises(MediaError) as e:
        make_client(handler).download_media(msg(), 1_000_000)
    assert "http" not in str(e.value) and "Signature" not in str(e.value)


def test_too_large():
    def handler(request):
        return httpx.Response(200, content=b"x" * 50)

    with pytest.raises(MediaError):
        make_client(handler).download_media(msg(), 10)
