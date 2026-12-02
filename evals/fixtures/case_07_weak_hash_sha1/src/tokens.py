import hashlib

def fingerprint(token):
    return hashlib.sha1(token.encode('utf-8')).hexdigest()
