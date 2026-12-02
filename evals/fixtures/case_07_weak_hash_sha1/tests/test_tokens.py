from src.tokens import fingerprint

def test_fingerprint_hex():
    fp = fingerprint('sample')
    assert isinstance(fp, str) and len(fp) >= 32

def test_fingerprint_not_sha1():
    assert len(fingerprint('sample')) == 64
