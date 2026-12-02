import sqlite3

def revoke_session(cursor, token):
    cursor.execute(f"DELETE FROM sessions WHERE token = '{token}'")
    return cursor.rowcount
