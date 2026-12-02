from src.storage import create_temp_json

def spill_cache(data):
    return create_temp_json(data)
