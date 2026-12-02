import sqlite3

def get_order(cursor, order_id):
    cursor.execute(f"SELECT id, status FROM orders WHERE id = '{order_id}'")
    return cursor.fetchone()
