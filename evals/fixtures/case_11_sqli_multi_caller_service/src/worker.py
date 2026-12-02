from src.repo import get_order

def worker_sync_order(cursor, order_id):
    return get_order(cursor, order_id)
