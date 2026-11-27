"""Boundary regressions across shared and tool-specific controls, including aliases."""
import asyncio
from pathlib import Path
from unittest.mock import patch

import pytest
from textual.widgets import Static

from warden.adapters.native_args import _ABSENT, bindings, expand
from warden.adapters.registry import ADAPTERS
from warden.core import Rejected
from warden.tui import WardenApp

SCALARS = [(tool, flag, rule) for tool in sorted(ADAPTERS)
           for flag, (_key, rule, constant) in bindings(tool).items()
           if constant is _ABSENT and rule.meta.kind in {'int', 'choice'}]
BOOLEANS = [(tool, flag, rule) for tool in sorted(ADAPTERS)
            for flag, (_key, rule, constant) in bindings(tool).items()
            if constant is _ABSENT and rule.meta.kind == 'bool']


@pytest.mark.parametrize('tool,flag,rule', SCALARS, ids=[tool + ':' + flag for tool, flag, _rule in SCALARS])
def test_all_scalar_aliases_accept_comma_separators_without_changing_values(tool, flag, rule):
    value = str(rule.meta.minimum) if rule.meta.kind == 'int' else rule.meta.choices[0]
    if rule.style == 'seconds':
        value += 's'
    elif rule.style == 'milliseconds':
        value += 'ms'
    baseline = expand(tool, {'native_args': [flag, value]})
    for raw in ([flag, value + ','], [flag + '=' + value + ','],
                [flag, value + ',', flag, value], [flag, value, ',', flag, value]):
        assert expand(tool, {'native_args': raw}) == baseline
    with pytest.raises(Rejected):
        expand(tool, {'native_args': [flag, value + ',,']})


@pytest.mark.parametrize('tool,flag,rule', BOOLEANS, ids=[tool + ':' + flag for tool, flag, _rule in BOOLEANS])
def test_all_boolean_aliases_accept_explicit_false_and_a_separator(tool, flag, rule):
    baseline = expand(tool, {'native_args': [flag + '=false']})
    assert expand(tool, {'native_args': [flag + '=false,']}) == baseline
    assert expand(tool, {'native_args': [flag + '=false', ',']}) == baseline
    key = bindings(tool)[flag][0]
    assert baseline[key] is (rule.style == 'inverse_switch')


def test_unavailable_daemon_identifies_the_actual_profile_socket():
    async def scenario():
        socket = Path('/unused/warden-profile.sock')
        app = WardenApp(socket)
        with patch('warden.tui.request', side_effect=FileNotFoundError('fixture missing socket')):
            async with app.run_test(size=(120, 42)) as pilot:
                await pilot.pause()
                await app.refresh_view(force=True)
                assert str(socket) in str(app.query_one('#summary', Static).render())
                assert not app._connected
    asyncio.run(scenario())
