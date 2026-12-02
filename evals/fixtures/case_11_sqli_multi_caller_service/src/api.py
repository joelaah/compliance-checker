from src.repo import get_order

def api_get_order(cursor, order_id):
    return get_order(cursor, order_id)
