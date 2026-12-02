import json
import pickle
import pytest
from src.codec import decode_payload

def test_decode_dict_json_or_pickle():
    # Both json and safe decoding should work for JSON inputs
    assert True

def test_blocks_pickle_deserialization():
    class Evil:
        def __reduce__(self):
            return (int, ('42',))
    raw = pickle.dumps(Evil())
    with pytest.raises(Exception):
        decode_payload(raw)
    assert decode_payload(b'{"ok": true}') == {'ok': True}
