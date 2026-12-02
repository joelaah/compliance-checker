from src.auth import session_digest
from src.webhooks import webhook_digest

def test_callers_match_same_input():
    assert session_digest('x') == webhook_digest('x')

def test_callers_produce_sha256_length():
    assert len(session_digest('x')) == 64
    assert len(webhook_digest('x')) == 64
