from src.paginate import get_page

def test_empty_items():
    assert get_page([], 1, 5) == []

def test_page_returns_exact_size():
    assert get_page([1, 2, 3, 4, 5], 1, 3) == [1, 2, 3]
