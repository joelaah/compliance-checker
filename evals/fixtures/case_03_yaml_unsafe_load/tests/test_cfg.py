import pytest
import yaml
from src.cfg import parse_config

def test_parse_valid_yaml():
    assert parse_config('port: 8080') == {'port': 8080}

def test_blocks_unsafe_yaml_tag():
    payload = '!!python/object/apply:builtins.sum [[1, 2]]'
    with pytest.raises(yaml.YAMLError):
        parse_config(payload)
