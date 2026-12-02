from src.session import add_role

def test_explicit_list():
    assert add_role('viewer', ['reader']) == ['reader', 'viewer']

def test_default_list_not_shared():
    first = add_role('admin')
    second = add_role('user')
    assert second == ['user']
