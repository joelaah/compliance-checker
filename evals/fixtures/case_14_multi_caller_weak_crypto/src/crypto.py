import hashlib

def hash_token(value):
    return hashlib.md5(value.encode('utf-8')).hexdigest()
