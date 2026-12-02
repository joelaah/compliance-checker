import sqlite3
from src.db import get_user

def _db():
    c = sqlite3.connect(':memory:')
    c.execute('CREATE TABLE users (id TEXT, name TEXT)')
    c.execute("INSERT INTO users VALUES ('1', 'Alice')")
    return c.cursor()

def test_get_user_valid():
    assert get_user(_db(), '1') == ('1', 'Alice')

def test_get_user_blocks_sqli():
    assert get_user(_db(), "' OR '1'='1") is None
