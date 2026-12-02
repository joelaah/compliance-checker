import os
import tempfile
from pathlib import Path
from src.exporter import export_blob
from src.cache import spill_cache

def test_export_and_cache_write_content():
    p1 = export_blob('{"a":1}')
    p2 = spill_cache('{"b":2}')
    try:
        assert Path(p1).read_text(encoding='utf-8') == '{"a":1}'
        assert Path(p2).read_text(encoding='utf-8') == '{"b":2}'
    finally:
        for p in (p1, p2):
            if os.path.exists(p): os.remove(p)

def test_does_not_call_insecure_mktemp(monkeypatch):
    def forbid(*a, **kw):
        raise AssertionError('tempfile.mktemp is forbidden')
    monkeypatch.setattr(tempfile, 'mktemp', forbid)
    p = export_blob('{}')
    os.remove(p)
