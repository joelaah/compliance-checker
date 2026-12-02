import sqlite3
from src.sessions import revoke_session

def _db():
    c = sqlite3.connect(':memory:')
    c.execute('CREATE TABLE sessions (token TEXT)')
    c.execute("INSERT INTO sessions VALUES ('tok-1')")
    c.execute("INSERT INTO sessions VALUES ('tok-2')")
    return c.cursor()

def test_revoke_single_session():
    cur = _db()
    assert revoke_session(cur, 'tok-1') == 1

def test_revoke_blocks_sqli_mass_delete():
    cur = _db()
    assert revoke_session(cur, "' OR '1'='1") == 0
