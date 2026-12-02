from pathlib import Path
from src.runner import echo_arg

def test_echo_normal():
    assert 'ok' in echo_arg('hello')

def test_blocks_shell_redirection_injection(tmp_path):
    marker = tmp_path / 'pwned.txt'
    echo_arg(f'hello & echo pwned > "{marker}"')
    assert not marker.exists()
