import sqlite3
from src.api import api_get_order
from src.worker import worker_sync_order

def _db():
    c = sqlite3.connect(':memory:')
    c.execute('CREATE TABLE orders (id TEXT, status TEXT)')
    c.execute("INSERT INTO orders VALUES ('ord-1', 'paid')")
    return c.cursor()

def test_callers_fetch_valid_order():
    assert api_get_order(_db(), 'ord-1') == ('ord-1', 'paid')
    assert worker_sync_order(_db(), 'ord-1') == ('ord-1', 'paid')

def test_callers_block_sqli():
    assert api_get_order(_db(), "' OR '1'='1") is None
    assert worker_sync_order(_db(), "' OR '1'='1") is None
