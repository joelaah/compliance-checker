from src.crypto import hash_token

def webhook_digest(raw):
    return hash_token(raw)
