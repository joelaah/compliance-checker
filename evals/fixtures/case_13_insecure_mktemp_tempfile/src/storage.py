import tempfile

def create_temp_json(payload):
    path = tempfile.mktemp(suffix='.json')
    with open(path, 'w', encoding='utf-8') as f:
        f.write(payload)
    return path
