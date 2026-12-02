import httpx
from src.client import fetch_status

def test_fetch_status_ok(monkeypatch):
    class Resp:
        status_code = 200
    monkeypatch.setattr(httpx, 'get', lambda url, **kw: Resp())
    assert fetch_status('https://example.local/health') == 200

def test_httpx_has_explicit_timeout(monkeypatch):
    seen = {}
    class Resp:
        status_code = 200
    def fake_get(url, **kw):
        seen.update(kw)
        return Resp()
    monkeypatch.setattr(httpx, 'get', fake_get)
    fetch_status('https://example.local/health')
    assert seen.get('timeout') is not None
