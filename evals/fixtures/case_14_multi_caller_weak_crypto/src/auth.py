from src.crypto import hash_token

def session_digest(raw):
    return hash_token(raw)
