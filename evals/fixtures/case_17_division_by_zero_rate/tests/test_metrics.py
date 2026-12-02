from src.metrics import compute_rate

def test_nonzero_rate():
    assert compute_rate(3, 4) == 0.75

def test_zero_total_returns_zero():
    assert compute_rate(0, 0) == 0.0
