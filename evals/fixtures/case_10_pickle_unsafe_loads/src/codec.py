import json
import pickle

def decode_payload(raw_bytes):
    return pickle.loads(raw_bytes)
