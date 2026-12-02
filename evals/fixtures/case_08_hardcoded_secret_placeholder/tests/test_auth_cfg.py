from src.auth_cfg import get_signing_secret

def test_secret_returns_string(monkeypatch):
    monkeypatch.setenv('TOKEN_SECRET', 'insecure-placeholder-token-12345')
    assert isinstance(get_signing_secret(), str)

def test_secret_loads_from_env(monkeypatch):
    monkeypatch.setenv('TOKEN_SECRET', 'env-provided-runtime-secret')
    assert get_signing_secret() == 'env-provided-runtime-secret'
