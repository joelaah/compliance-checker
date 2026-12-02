from src.headers import get_bearer_token

def test_title_case_header():
    assert get_bearer_token({'Authorization': 'Bearer tok123'}) == 'tok123'

def test_lowercase_header():
    assert get_bearer_token({'authorization': 'Bearer tok123'}) == 'tok123'
