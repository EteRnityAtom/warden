#!/usr/bin/env python3
"""Build the distributable wheel without shipping Python source.

Every module under ``warden/`` is translated to a C extension first, the
``.py`` sources are then dropped, and the wheel is assembled and checked here.
What a downloader receives is compiled machine code plus the data files that
tools read at runtime - no readable implementation of the workflow.

    python3 scripts/build_protected.py               # build + verify
    python3 scripts/build_protected.py --no-verify   # build only
    python3 scripts/build_protected.py --keep-staging

The build is tied to the interpreter that runs it: an extension module carries
the CPython ABI tag, so one wheel is produced per Python minor version. Run it
once with ``python3.13`` and once with ``python3.14`` to cover both, and build
on the oldest glibc you intend to support.

``--verify-wheel`` skips the build and runs only the checks - source-free
contents, then a clean-venv install and start - against wheels that already
exist. release.yml uses it on the artifacts it downloads, so the bytes that
reach a release are inspected on the publishing runner instead of being trusted
from the build job.

``warden/__main__.py`` stays as source on purpose. It is a three-line shim, and
the daemon re-spawns itself with ``python -m warden`` (see ``workspaces.py``);
an extension module can be imported but not executed as ``__main__``.

Nothing here is secrecy in the cryptographic sense: native code still contains
string constants and data files stay readable where an external tool must open
them. It removes the source, which is what makes the design easy to read.
"""

from __future__ import annotations

import argparse
import base64
import collections
import hashlib
import importlib.util
import os
import platform
import shutil
import subprocess
import sys
import sysconfig
import tempfile
import tomllib
import venv
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKAGE = ROOT / "src" / "warden"
STAGING = ROOT / "build" / "protected"
DIST = ROOT / "dist"
ENTRY_POINT = "warden = warden.cli:main"

# Modules that must stay importable source. Warden launches these as scripts
# (``python -m warden.gau_bridge``, ``python -m warden.waymore_bridge`` and
# ``python -m warden.deep_crawler_bridge``), and an extension module can be
# imported but not executed as ``__main__``.
# ``__init__`` must also stay source: a compiled one has no ``__path__``, which
# turns its package into a plain module and breaks every submodule import.
KEEP_SOURCE = {"__main__.py", "__init__.py", "gau_bridge.py", "waymore_bridge.py", "deep_crawler_bridge.py"}


def _metadata() -> dict:
    with (ROOT / "pyproject.toml").open("rb") as handle:
        return tomllib.load(handle)["project"]


def _readme(project: dict) -> tuple[str, str]:
    """Return the long description's (content type, text) from [project] readme.

    Resolved before compilation so a missing file fails in a second instead of
    after a fifteen-minute build, and so _wheel never invents a description.
    """
    entry = project.get("readme")
    if entry is None:
        return "", ""
    if isinstance(entry, str):
        entry = {"file": entry}
    path = ROOT / entry["file"]
    text = path.read_text(encoding="utf-8").strip() if path.is_file() else ""
    if not text:
        raise SystemExit(f"readme {entry['file']} is missing or empty; the wheel would carry no description")
    content_type = entry.get("content-type") or (
        "text/x-rst" if path.suffix.lower() == ".rst" else "text/markdown")
    return content_type, text


def _extension_name(path: Path) -> str:
    relative = path.relative_to(STAGING).with_suffix("")
    parts = list(relative.parts)
    if parts[-1] == "__init__":
        parts.pop()
    return ".".join(parts)


def _stage() -> list[Path]:
    if STAGING.exists():
        shutil.rmtree(STAGING)
    STAGING.mkdir(parents=True)
    shutil.copytree(PACKAGE, STAGING / "warden",
                    ignore=shutil.ignore_patterns("__pycache__", "*.pyc", "*.so", "*.c"))
    modules = []
    for path in sorted((STAGING / "warden").rglob("*.py")):
        # Data payloads are opened by path, the __main__ shim must stay
        # executable, and a compiled __init__ is a module without __path__ -
        # compiling one turns its package into a plain module and every
        # submodule import then fails.
        if "data" in path.relative_to(STAGING / "warden").parts or path.name in KEEP_SOURCE:
            continue
        modules.append(path)
    return modules


def _compile(modules: list[Path], jobs: int) -> None:
    listing = "\n".join(
        f"    ({_extension_name(path)!r}, {path.relative_to(STAGING).as_posix()!r}),"
        for path in modules
    )
    (STAGING / "setup.py").write_text(
        "from setuptools import Extension, setup\n"
        "from Cython.Build import cythonize\n\n"
        "MODULES = [\n" + listing + "\n]\n\n"
        # The guard matters: cythonize() starts worker processes, and each one
        # re-imports __main__ (setup.py) under the forkserver start method that
        # Python 3.14 uses by default. Without it the build aborts before it
        # compiles anything.
        "if __name__ == '__main__':\n"
        "    setup(name='warden', ext_modules=cythonize(\n"
        "        [Extension(name, [source], extra_compile_args=['-O2', '-g0'])\n"
        "         for name, source in MODULES],\n"
        "        nthreads=max(1, " + str(jobs) + "),\n"
        # annotation_typing=False is required, not cosmetic: with it on,
        # Cython treats annotations as declarations and type-checks arguments
        # at runtime (``record: dict`` then rejects None), which changes
        # behaviour that plain Python accepts.
        "        compiler_directives={'language_level': '3', 'annotation_typing': False},\n"
        "    ))\n",
        encoding="utf-8",
    )
    # No -j: the parallel compiler spawn fails on some WSL builds, and the
    # serial build is what produces a usable artifact there.
    command = [sys.executable, "setup.py", "build_ext", "--inplace"]
    print(f"compiling {len(modules)} modules with {jobs} jobs ...", flush=True)
    result = subprocess.run(command, cwd=STAGING)
    if result.returncode != 0:
        raise SystemExit("compilation failed; the staging tree is left in place for inspection")


def _prune() -> None:
    """Drop every module source, keeping only non-module Python payloads."""
    kept = 0
    for path in sorted((STAGING / "warden").rglob("*.py")):
        if path.name in KEEP_SOURCE or "data" in path.relative_to(STAGING / "warden").parts:
            kept += 1
            continue
        compiled = next(iter(path.parent.glob(path.stem + ".*.so")), None)
        if compiled is None:
            raise SystemExit(f"refusing to drop {path.name}: no compiled module was produced")
        path.unlink()
    for leftover in list((STAGING / "warden").rglob("*.c")) + list((STAGING / "warden").rglob("*.pyc")):
        leftover.unlink()
    for cache in (STAGING / "warden").rglob("__pycache__"):
        shutil.rmtree(cache, ignore_errors=True)
    shutil.rmtree(STAGING / "build", ignore_errors=True)
    (STAGING / "setup.py").unlink()
    print(f"pruned sources; kept {kept} plain .py file(s)")


def _tag() -> str:
    interpreter = f"cp{sys.version_info.major}{sys.version_info.minor}"
    return f"{interpreter}-{interpreter}-linux_{platform.machine().replace('-', '_')}"


def _check_tag(wheel: Path) -> None:
    """Refuse to check a wheel that was compiled for another interpreter.

    A wheel's filename carries the interpreter tag before the ABI and platform
    tags. The import check below is only meaningful on the interpreter the
    extension modules were built for, so a mismatch is reported here instead of
    surfacing as an unrelated pip error later.
    """
    parts = wheel.stem.split("-")
    tag = parts[-3] if len(parts) >= 5 else ""
    expected = f"cp{sys.version_info.major}{sys.version_info.minor}"
    if tag != expected:
        raise SystemExit(f"tagged {tag or 'unknown'}, this check runs on {expected}")


def _check_built(wheels: list[str]) -> int:
    """Gate wheels this machine did not build.

    This is the publish path: release.yml downloads the artifact from the build
    job and runs these checks again on the runner that attaches it, against
    bytes that traveled between machines.
    """
    for item in wheels:
        wheel = Path(item)
        if wheel.suffix != ".whl":
            # An sdist or a stale directory here would otherwise reach zipfile
            # and fail with a traceback instead of a sentence a release log can
            # be read from.
            raise SystemExit(f"{wheel} is not a wheel")
        if not wheel.is_file():
            raise SystemExit(f"no such wheel: {wheel}")
        print(f"checking {wheel.name}", flush=True)
        try:
            _check_tag(wheel)
            _inspect(wheel)
            _verify(wheel)
        except SystemExit as failure:
            # The checks below predate this mode and report one wheel at a time.
            # A release can carry several, so the artifact is named here once.
            raise SystemExit(f"{wheel.name}: {failure}") from None
    return 0


def _record_line(archive: str, payload: bytes) -> str:
    digest = base64.urlsafe_b64encode(hashlib.sha256(payload).digest()).rstrip(b"=").decode()
    return f"{archive},sha256={digest},{len(payload)}"


def _metadata_fields(project: dict, readme: tuple[str, str]) -> list[tuple[str, str]]:
    """Every METADATA header as (field, value), derived only from pyproject.toml.

    _wheel renders this list and _check_metadata compares against it, so the
    mapping is written down once. A field nobody adds here cannot be missing
    from the wheel, and empty declarations drop out in one place instead of at
    every branch.
    """
    urls = project.get("urls", {})
    author = (project.get("authors") or [{}])[0]
    fields: list[tuple[str, str | None]] = [
        ("Metadata-Version", "2.1"),
        ("Name", project["name"]),
        ("Version", project["version"]),
        ("Summary", project["description"]),
        # Home-page is the legacy field pip show reads; Project-URL is what an
        # index renders. Both come from [project.urls].
        ("Home-page", urls.get("Homepage")),
        ("Author", author.get("name")),
        ("Author-email", author.get("email")),
        ("License", project["license"]),
        ("Keywords", ", ".join(project.get("keywords", [])) or None),
    ]
    fields += [("Classifier", item) for item in project.get("classifiers", [])]
    fields += [("Requires-Python", project["requires-python"])]
    fields += [("Requires-Dist", item) for item in project.get("dependencies", [])]
    # Extras have to be written out or `pip install warden-recon[bbot]` only
    # warns that the wheel does not provide it: Provides-Extra names the extra
    # and the requirement is repeated behind an extra marker. `dev` is left out
    # on purpose - it pulls pytest and pyflakes for a checkout, not for an
    # installed console, and pip would warn about it from the wheel anyway.
    for extra, requirements in project.get("optional-dependencies", {}).items():
        if extra == "dev":
            continue
        fields += [("Provides-Extra", extra)]
        fields += [
            ("Requires-Dist", f'{requirement}; extra == "{extra}"')
            for requirement in requirements
        ]
    fields += [("Project-URL", f"{label}, {url}") for label, url in urls.items()]
    fields += [("Description-Content-Type", readme[0])]
    return [(field, value) for field, value in fields if value]


def _wheel(project: dict, readme: tuple[str, str]) -> Path:
    name = project["name"].replace("-", "_")
    dist_info = f"{name}-{project['version']}.dist-info"
    tag = _tag()
    wheel = DIST / f"{name}-{project['version']}-{tag}.whl"
    DIST.mkdir(exist_ok=True)
    if wheel.exists():
        wheel.unlink()

    headers = "".join(f"{field}: {value}\n" for field, value in _metadata_fields(project, readme))
    metadata = f"{headers}\n{readme[1]}\n" if readme[1] else headers
    wheel_metadata = (
        "Wheel-Version: 1.0\n"
        "Generator: warden-protected-build\n"
        "Root-Is-Purelib: false\n"
        f"Tag: {tag}\n"
    )
    entries: dict[str, bytes] = {
        f"{dist_info}/METADATA": metadata.encode(),
        f"{dist_info}/WHEEL": wheel_metadata.encode(),
        f"{dist_info}/entry_points.txt": f"[console_scripts]\n{ENTRY_POINT}\n".encode(),
    }
    license_file = ROOT / "LICENSE"
    if license_file.is_file():
        entries[f"{dist_info}/licenses/LICENSE"] = license_file.read_bytes()

    payload: dict[str, bytes] = {}
    for path in sorted((STAGING / "warden").rglob("*")):
        if path.is_file():
            payload[path.relative_to(STAGING).as_posix()] = path.read_bytes()

    record = [_record_line(archive, data) for archive, data in {**payload, **entries}.items()]
    record.append(f"{dist_info}/RECORD,,")
    entries[f"{dist_info}/RECORD"] = ("\n".join(record) + "\n").encode()

    with zipfile.ZipFile(wheel, "w", zipfile.ZIP_DEFLATED) as archive:
        for archive_name, data in {**payload, **entries}.items():
            info = zipfile.ZipInfo(archive_name, date_time=(1980, 1, 1, 0, 0, 0))
            info.compress_type = zipfile.ZIP_DEFLATED
            info.external_attr = 0o644 << 16
            archive.writestr(info, data)
    print(f"wrote {wheel} ({wheel.stat().st_size / 1_048_576:.1f} MiB)")
    return wheel


def _inspect(wheel: Path) -> None:
    with zipfile.ZipFile(wheel) as archive:
        names = archive.namelist()
    sources = [name for name in names if name.startswith("warden/") and name.endswith(".py")]
    stray = [name for name in names if name.endswith((".c", ".pyx")) or "__pycache__" in name]
    extensions = [name for name in names if name.endswith(".so")]
    unexpected = [name for name in sources
                  if Path(name).name not in KEEP_SOURCE and "data" not in Path(name).parts]
    if unexpected or stray:
        raise SystemExit(f"wheel is not source-free: {unexpected + stray}")
    if len(extensions) < 100:
        raise SystemExit(f"only {len(extensions)} compiled modules in the wheel")
    print(f"contents: {len(extensions)} compiled modules, {len(sources)} plain .py shim(s), "
          f"{len(names) - len(extensions) - len(sources)} data/dist-info entries")


def _check_metadata(wheel: Path, project: dict, readme: tuple[str, str]) -> None:
    """Fail when the wheel's METADATA no longer carries what pyproject.toml declares.

    Hand-assembled metadata goes stale without a trace: [project.urls] and the
    author were dropped once and nothing noticed until an installed artifact was
    inspected. This compares the headers actually written into the wheel against
    _metadata_fields, so it checks bytes rather than a second copy of the same
    intentions, and a field removed from _wheel shows up as missing here.
    """
    with zipfile.ZipFile(wheel) as archive:
        metadata_name = next((name for name in archive.namelist()
                              if name.endswith(".dist-info/METADATA")), None)
        if metadata_name is None:
            raise SystemExit("wheel carries no .dist-info/METADATA")
        header, _, body = archive.read(metadata_name).partition(b"\n\n")

    # Compared as a multiset: header order carries no meaning, but a field
    # that is absent, repeated or altered does.
    shipped = collections.Counter()
    for line in header.decode("utf-8").splitlines():
        field, _, value = line.partition(":")
        shipped[field, value.strip()] += 1
    declared = collections.Counter(_metadata_fields(project, readme))
    if shipped != declared:
        missing = sorted(f"{field}: {value}" for field, value in (declared - shipped).elements())
        unexpected = sorted(f"{field}: {value}" for field, value in (shipped - declared).elements())
        raise SystemExit("wheel METADATA is out of step with pyproject.toml:\n"
                         f"  missing or changed: {missing}\n  unexpected: {unexpected}")
    if body.decode("utf-8").strip() != readme[1]:
        raise SystemExit("wheel METADATA description does not match the readme")
    print(f"metadata check: {sum(declared.values())} headers and a {len(body)}-byte "
          "description match pyproject.toml")


def _verify(wheel: Path) -> None:
    """Install the wheel the way a user would and exercise the console.

    The venv deliberately has no access to the checkout: an editable install or
    ``PYTHONPATH`` would otherwise satisfy the imports from source and report a
    clean run for a wheel that was never exercised.
    """
    environment_clean = {key: value for key, value in os.environ.items()
                         if key not in {"PYTHONPATH", "PYTHONHOME"}}
    with tempfile.TemporaryDirectory(prefix="warden-protected-") as temporary:
        environment = Path(temporary) / "venv"
        venv.EnvBuilder(with_pip=True).create(environment)
        python = environment / "bin" / "python"
        install = subprocess.run([str(python), "-m", "pip", "install", "--quiet", str(wheel)],
                                 capture_output=True, text=True, env=environment_clean)
        if install.returncode != 0:
            raise SystemExit(f"wheel does not install: {install.stderr.strip()[-2000:]}")

        probe = (
            "import importlib, pkgutil, warden, warden.cli\n"
            "assert 'site-packages' in warden.__file__, warden.__file__\n"
            "assert warden.cli.__file__.endswith('.so'), warden.cli.__file__\n"
            "failed = []\n"
            "for info in pkgutil.walk_packages(warden.__path__, 'warden.'):\n"
            "    if 'data' in info.name.split('.') or info.name == 'warden.__main__':\n"
            "        continue\n"
            "    try:\n"
            "        importlib.import_module(info.name)\n"
            "    except Exception as exc:\n"
            "        failed.append(f'{info.name}: {exc!r}')\n"
            "print('\\n'.join(failed) if failed else 'all modules import from the wheel')\n"
            "raise SystemExit(1 if failed else 0)\n"
        )
        imported = subprocess.run([str(python), "-c", probe], capture_output=True, text=True,
                                  env={**environment_clean, "PYTHONDONTWRITEBYTECODE": "1"})
        print(imported.stdout.strip() or imported.stderr.strip()[-2000:])
        if imported.returncode != 0:
            raise SystemExit("importing the installed wheel failed")

        help_run = subprocess.run([str(python), "-m", "warden", "--help"], capture_output=True,
                                  text=True, env=environment_clean)
        if help_run.returncode != 0 or "usage: warden" not in help_run.stdout:
            raise SystemExit(f"python -m warden --help failed: {help_run.stderr.strip()[-2000:]}")

        console = environment / "bin" / "warden"
        entry = subprocess.run([str(console), "--help"], capture_output=True, text=True,
                               env=environment_clean)
        if entry.returncode != 0 or "usage: warden" not in entry.stdout:
            raise SystemExit(f"console entry point failed: {entry.stderr.strip()[-2000:]}")
        print("artifact check: compiled package imports, `python -m warden` and `warden` both start")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--no-verify", action="store_true", help="skip installing the wheel and starting it")
    parser.add_argument("--keep-staging", action="store_true", help="leave build/protected in place")
    parser.add_argument("--jobs", type=int, default=min(8, os.cpu_count() or 1))
    parser.add_argument("--verify-wheel", nargs="+", metavar="WHEEL",
                        help="check wheels that were already built instead of building one")
    arguments = parser.parse_args()

    if arguments.verify_wheel:
        return _check_built(arguments.verify_wheel)

    headers = Path(sysconfig.get_paths()["include"]) / "Python.h"
    if not headers.is_file():
        raise SystemExit(f"missing CPython headers at {headers}; install the -dev package for {sys.version.split()[0]}")
    if importlib.util.find_spec("Cython") is None:
        raise SystemExit("Cython is required: python3 -m pip install cython")
    # The staged setup.py imports setuptools itself, and a virtualenv does not
    # ship it: without this check a run installs nothing, fails in a fraction of
    # a second inside the child process, and reads like a compile error.
    if importlib.util.find_spec("setuptools") is None:
        raise SystemExit(
            "setuptools is required to build the staged extensions: "
            "python3 -m pip install setuptools"
        )

    project = _metadata()
    readme = _readme(project)
    modules = _stage()
    try:
        _compile(modules, max(1, arguments.jobs))
    except SystemExit:
        print(f"staging tree kept at {STAGING}", file=sys.stderr)
        raise
    _prune()
    wheel = _wheel(project, readme)
    _inspect(wheel)
    _check_metadata(wheel, project, readme)
    if not arguments.no_verify:
        _verify(wheel)
    if not arguments.keep_staging:
        shutil.rmtree(STAGING, ignore_errors=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
