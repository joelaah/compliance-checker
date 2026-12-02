import hashlib

def digest_password(password):
    return hashlib.md5(password.encode('utf-8')).hexdigest()
