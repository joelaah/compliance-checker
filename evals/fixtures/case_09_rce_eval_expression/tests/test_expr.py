import pytest
from src.expr import parse_literal

def test_parse_valid_list():
    assert parse_literal('[1, 2, 3]') == [1, 2, 3]

def test_blocks_eval_code_exec():
    with pytest.raises((ValueError, SyntaxError)):
        parse_literal("__import__('os').getpid()")
