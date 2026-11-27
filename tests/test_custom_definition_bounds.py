import math
import os
from pathlib import Path
from unittest.mock import patch

import pytest
import yaml

from warden.custom_tool_setup import read_definition
from warden.custom_tools import validate


def definition(**extra):
    return {'name': 'bounded-fixture', 'executable': 'echo', **extra}


def test_short_yaml_alias_tree_is_bounded_before_json_serialization():
    text = 'name: bounded-fixture\nexecutable: echo\nbase: &b [x, x]\n'
    previous = 'b'
    for index in range(20):
        current = 'level' + str(index)
        text += f'{current}: &{current} [*{previous}, *{previous}]\n'
        previous = current
    parsed = yaml.safe_load(text)
    with pytest.raises(ValueError, match='expanded'):
        validate(parsed)


def test_cycles_and_excessive_depth_are_rejected_before_copying():
    cycle = {}
    cycle['self'] = cycle
    with pytest.raises(ValueError, match='depth/item'):
        validate(definition(extra=cycle))
    value = 'leaf'
    for _ in range(70):
        value = [value]
    with pytest.raises(ValueError, match='depth/item'):
        validate(definition(extra=value))


@pytest.mark.parametrize('extra', [math.nan, math.inf, -math.inf, {1, 2}])
def test_non_json_and_nonfinite_values_are_rejected(extra):
    with pytest.raises(ValueError, match='finite|JSON-compatible'):
        validate(definition(extra=extra))


def test_expanded_alias_text_cannot_exceed_definition_byte_bound():
    block = 'x' * 200_000
    with pytest.raises(ValueError, match='1 MB'):
        validate(definition(extra=[block] * 8))


def test_small_aliases_unicode_and_detached_valid_definitions_remain_supported():
    original = yaml.safe_load('name: bounded-fixture\nexecutable: echo\nextra: &small [one, two]\ncopy: *small\n')
    original['description'] = 'अ' * 1000
    normalized = validate(original)
    assert normalized['description'] == original['description']
    assert normalized['extra'] == normalized['copy'] == ['one', 'two']
    original['extra'].append('changed')
    assert normalized['extra'] == ['one', 'two']
    with pytest.raises(ValueError, match='schema'):
        validate(definition(schema=True))


def test_import_rejects_special_and_oversized_files_without_blocking(tmp_path):
    special = tmp_path / 'definition.fifo'
    os.mkfifo(special)
    # If the bounded reader regresses, fail instead of blocking the entire test
    # process on a FIFO with no writer.
    with patch.object(Path, 'read_text', side_effect=AssertionError('unbounded file read')), \
            pytest.raises(ValueError, match='regular file'):
        read_definition(special)
    large = tmp_path / 'large.yaml'
    large.write_bytes(b'x' * 1_000_001)
    with pytest.raises(ValueError, match='at most'):
        read_definition(large)
