"""Every interpreter a release builds must be declared in the metadata.

``release.yml`` compiles one wheel per CPython minor version, so its matrix is
the list of interpreters Warden actually ships for. The metadata advertised 3.11
and 3.12 while the release built 3.13 and 3.14, and nothing compared the two: a
wheel could be tagged for an interpreter its own METADATA did not claim, which is
what an index reads when it decides what a version supports.
"""
import tomllib
from pathlib import Path

import yaml

PROJECT = Path(__file__).resolve().parents[1]
PREFIX = 'Programming Language :: Python :: '


def declared_minors():
    """Version classifiers such as ``3.13``, without the major-only ``3``."""
    project = tomllib.loads((PROJECT / 'pyproject.toml').read_text(encoding='utf-8'))['project']
    classifiers = project['classifiers']
    return {text[len(PREFIX):] for text in classifiers
            if text.startswith(PREFIX) and text[len(PREFIX):].count('.') == 1}


def built_minors():
    workflow = yaml.safe_load((PROJECT / '.github/workflows/release.yml').read_text(encoding='utf-8'))
    return set(workflow['jobs']['build']['strategy']['matrix']['python-version'])


def test_every_interpreter_the_release_builds_is_declared():
    built = built_minors()

    assert built, 'release.yml no longer declares a build matrix to compare against'
    assert built <= declared_minors(), (
        f'release builds {sorted(built)} but pyproject declares {sorted(declared_minors())}')
