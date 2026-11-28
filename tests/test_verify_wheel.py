"""The publish gate must reject a wheel that is not the artifact it claims.

``release.yml`` publishes only after ``scripts/build_protected.py --verify-wheel``
accepts the wheel it downloaded, so that mode is the last thing between a broken
build and a GitHub release. A gate nobody exercises fails open: it can start
accepting source, or stop being called at all, and the first sign is a download.

The wheels here are synthetic. Building a real protected wheel needs Cython, a
compiler and fifteen minutes, which the host suite cannot spend; what is checked
instead is the gate's decision on archives it can judge without installing them.
The clean-wheel case calls the content checks directly because the install probe
asserts that ``warden/cli`` is a compiled module, and no test can produce one
without a compiler. ``scripts/build_protected.py`` verifies that half for real.
"""
import subprocess
import sys
import sysconfig
import zipfile
from pathlib import Path

import yaml

PROJECT = Path(__file__).resolve().parents[1]
SCRIPT = PROJECT / 'scripts' / 'build_protected.py'
WORKFLOW = PROJECT / '.github' / 'workflows' / 'release.yml'
INTERPRETER = f'cp{sys.version_info.major}{sys.version_info.minor}'
PLATFORM = sysconfig.get_platform().replace('-', '_').replace('.', '_')


def build_wheel(directory, files, tag=None):
    """Write a wheel-shaped archive with the given members."""
    python_tag = tag or f'{INTERPRETER}-{INTERPRETER}-{PLATFORM}'
    path = directory / f'warden_recon-0.1.0-{python_tag}.whl'
    with zipfile.ZipFile(path, 'w') as archive:
        for name, payload in files.items():
            archive.writestr(name, payload)
    return path


def protected_contents():
    """A wheel shaped like the real artifact: shims plus compiled modules."""
    files = {'warden/__init__.py': '', 'warden/__main__.py': ''}
    files.update({f'warden/module{index}.so': b'' for index in range(100)})
    return files


def verify(*wheels):
    return subprocess.run([sys.executable, str(SCRIPT), '--verify-wheel', *(str(wheel) for wheel in wheels)],
                          text=True, capture_output=True, timeout=120)


def script_module():
    scripts = str(PROJECT / 'scripts')
    sys.path.append(scripts)
    try:
        import build_protected
    finally:
        sys.path.remove(scripts)
    return build_protected


def test_the_gate_refuses_a_wheel_that_still_carries_module_source(tmp_path):
    wheel = build_wheel(tmp_path, {'warden/__init__.py': '', 'warden/cli.py': 'x = 1'})

    completed = verify(wheel)

    assert completed.returncode == 1
    assert 'not source-free' in completed.stderr
    assert 'warden/cli.py' in completed.stderr
    # The artifact is named once, so a release log with two wheels is readable.
    assert completed.stderr.count(wheel.name) == 1


def test_the_gate_refuses_a_wheel_with_no_compiled_module(tmp_path):
    wheel = build_wheel(tmp_path, {'warden/__init__.py': '', 'warden/__main__.py': ''})

    completed = verify(wheel)

    assert completed.returncode == 1
    assert 'compiled modules' in completed.stderr


def test_the_gate_refuses_a_wheel_built_for_another_interpreter(tmp_path):
    wheel = build_wheel(tmp_path, protected_contents(), tag='cp27-cp27m-win32')

    completed = verify(wheel)

    assert completed.returncode == 1
    assert 'tagged cp27' in completed.stderr
    assert f'runs on {INTERPRETER}' in completed.stderr


def test_the_gate_refuses_an_archive_that_is_not_a_wheel(tmp_path):
    sdist = tmp_path / 'warden_recon-0.1.0.tar.gz'
    sdist.write_bytes(b'\x1f\x8b\x08\x00not-really-a-tarball')

    completed = verify(sdist)

    assert completed.returncode == 1
    assert 'is not a wheel' in completed.stderr
    # It must not reach zipfile, which would answer with a traceback.
    assert 'Traceback' not in completed.stderr


def test_the_gate_refuses_a_path_that_does_not_exist(tmp_path):
    completed = verify(tmp_path / 'absent-0.1.0-cp313-cp313-linux_x86_64.whl')

    assert completed.returncode == 1
    assert 'no such wheel' in completed.stderr


def test_a_source_free_wheel_passes_the_checks_that_need_no_install(tmp_path):
    build_protected = script_module()
    wheel = build_wheel(tmp_path, protected_contents())

    build_protected._check_tag(wheel)
    build_protected._inspect(wheel)


def test_the_release_verifies_every_wheel_it_publishes():
    workflow = yaml.safe_load(WORKFLOW.read_text(encoding='utf-8'))
    jobs = workflow['jobs']
    assert 'verify-wheels' in jobs, 'release.yml no longer verifies downloaded wheels'

    needs = jobs['publish']['needs']
    needs = [needs] if isinstance(needs, str) else needs
    assert 'verify-wheels' in needs, 'publish can run before verification'

    built = set(jobs['build']['strategy']['matrix']['python-version'])
    verified = set(jobs['verify-wheels']['strategy']['matrix']['python-version'])
    assert verified == built, f'built {sorted(built)} but verified {sorted(verified)}'

    steps = '\n'.join(step.get('run', '') for step in jobs['verify-wheels']['steps'])
    assert 'scripts/build_protected.py --verify-wheel' in steps, 'the gate is no longer invoked'
