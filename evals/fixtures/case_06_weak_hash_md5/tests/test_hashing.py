from src.hashing import digest_password

def test_digest_deterministic():
    assert digest_password('abc') == digest_password('abc')

def test_digest_uses_sha256_strength():
    assert len(digest_password('abc')) == 64
