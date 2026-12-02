import pytest
from src.handlers import handle_download
from src.export import export_summary

def test_read_valid_report(tmp_path):
    rep_dir = tmp_path / 'reports'
    rep_dir.mkdir()
    (rep_dir / 'q1.txt').write_text('ok\n', encoding='utf-8')
    assert handle_download(rep_dir, 'q1.txt') == 'ok\n'
    assert export_summary(rep_dir, 'q1.txt') == 'ok'

def test_blocks_path_traversal(tmp_path):
    rep_dir = tmp_path / 'reports'
    rep_dir.mkdir()
    (tmp_path / 'secret.txt').write_text('topsecret', encoding='utf-8')
    with pytest.raises(ValueError):
        handle_download(rep_dir, '../secret.txt')
