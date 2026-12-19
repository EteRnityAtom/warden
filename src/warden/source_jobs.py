"""Bounded, read-only source snapshots and secret-scanner normalization."""

from __future__ import annotations

import asyncio
import hashlib
import json
import os
import stat
import sys
import tempfile
import time
from dataclasses import dataclass
from pathlib import Path

MAX_FILES, MAX_FILE_BYTES, MAX_TOTAL_BYTES = 1000, 8_000_000, 64_000_000
TOOLS = frozenset({"gitleaks", "trufflehog", "semgrep", "opengrep",
                   "npm-audit", "yarn-audit"})
SOURCE_TOKEN_ENV = frozenset({
    "NPM_TOKEN", "NODE_AUTH_TOKEN", "YARN_NPM_AUTH_TOKEN", "YARN_NPM_AUTH_IDENT",
    "YARN_NPM_REGISTRY_SERVER_TOKEN", "NPM_CONFIG__AUTH", "NPM_CONFIG_EMAIL",
    "GITHUB_TOKEN", "GH_TOKEN", "GITLAB_TOKEN",
})


def _source_env(snapshot: Snapshot) -> dict[str, str]:
    """Build a child environment without ambient registry tokens."""
    env = {key: value for key, value in os.environ.items()
           if not key.upper().startswith(("GITLEAKS_", "SEMGREP_", "OPENGREP_"))
           and key not in SOURCE_TOKEN_ENV
           and not key.upper().startswith(("NPM_CONFIG_//", "NPM_CONFIG_@"))}
    parent = str(snapshot.root.parent)
    env.update(HOME=parent, XDG_CACHE_HOME=parent, XDG_CONFIG_HOME=parent,
               XDG_DATA_HOME=parent, TMPDIR=parent,
               SEMGREP_SEND_METRICS="off", SEMGREP_ENABLE_VERSION_CHECK="0",
               SEMGREP_SETTINGS_FILE=str(snapshot.root.parent / "semgrep-settings.yml"),
               SEMGREP_LOG_FILE=str(snapshot.root.parent / "semgrep.log"))
    return env


@dataclass
class Snapshot:
    temporary: object
    root: Path
    source_id: str
    source_path: str
    manifest_sha256: str
    files: int
    bytes: int

    def cleanup(self):
        self.temporary.cleanup()


def snapshot_source(path: str, scope_root: str) -> Snapshot:
    from .core import Rejected

    root, source = Path(scope_root).expanduser().resolve(strict=True), Path(path).expanduser().resolve(strict=True)
    if not root.is_dir() or not source.is_relative_to(root):
        raise Rejected("source must be inside its explicitly authorized source root")
    relative = source.relative_to(root)
    temporary = tempfile.TemporaryDirectory(prefix="warden-source-", dir="/dev/shm")
    destination = Path(temporary.name) / "input"
    destination.mkdir(mode=0o700)
    count, size, manifest = 0, 0, []
    directories = 0

    def copy_file(parent_fd, name, target, display):
        nonlocal count, size
        if any(ord(char) < 32 or ord(char) == 127 for char in str(display)):
            raise Rejected("source filenames must not contain control characters")
        descriptor = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=parent_fd)
        try:
            info = os.fstat(descriptor)
            if not stat.S_ISREG(info.st_mode):
                raise Rejected("source snapshots accept regular files only")
            count += 1
            if count > MAX_FILES or info.st_size > MAX_FILE_BYTES:
                raise Rejected("source exceeds its 1000-file or 8-MB-per-file limit")
            with os.fdopen(os.dup(descriptor), "rb") as stream:
                data = stream.read(MAX_FILE_BYTES + 1)
            size += len(data)
            if len(data) > MAX_FILE_BYTES or size > MAX_TOTAL_BYTES:
                raise Rejected("source exceeds its file or 64-MB-total limit")
            target.write_bytes(data)
            target.chmod(0o600)
            manifest.append((str(display), hashlib.sha256(data).hexdigest()))
        finally:
            os.close(descriptor)

    def walk(descriptor, target, display):
        nonlocal directories
        directories += 1
        if directories > 1000 or len(display.parts) > 64:
            raise Rejected("source exceeds its directory or nesting limit")
        with os.scandir(descriptor) as entries:
            for entry in entries:
                if entry.is_symlink():
                    raise Rejected("source snapshots reject symlinks")
                child = display / entry.name
                if entry.is_dir(follow_symlinks=False):
                    child_fd = os.open(entry.name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=descriptor)
                    try:
                        child_target = target / entry.name
                        child_target.mkdir(mode=0o700)
                        walk(child_fd, child_target, child)
                    finally:
                        os.close(child_fd)
                else:
                    copy_file(descriptor, entry.name, target / entry.name, child)

    descriptor = None
    try:
        descriptor = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        for component in relative.parts[:-1]:
            child = os.open(component, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=descriptor)
            os.close(descriptor)
            descriptor = child
        if source.is_dir():
            if relative.parts:
                child = os.open(relative.parts[-1], os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=descriptor)
                os.close(descriptor)
                descriptor = child
            walk(descriptor, destination, Path())
        else:
            copy_file(descriptor, relative.parts[-1], destination / source.name, Path(source.name))
        digest = hashlib.sha256(json.dumps(sorted(manifest)).encode()).hexdigest()
        identity = hashlib.sha256((str(root) + "\0" + str(source)).encode()).hexdigest()[:24]
        return Snapshot(temporary, destination, identity, str(source), digest, count, size)
    except BaseException:
        temporary.cleanup()
        raise
    finally:
        if descriptor is not None:
            os.close(descriptor)


def command(tool: str, snapshot: Snapshot, report: Path, timeout: int) -> list[str]:
    if tool == "gitleaks":
        config = snapshot.root.parent / "rules.toml"
        config.write_text("[extend]\nuseDefault = true\n")
        ignore = snapshot.root.parent / "empty.ignore"
        ignore.write_text("")
        # Current gitleaks rejects --timeout ("unknown flag: --timeout") and the
        # controller already enforces this job's wall clock, so no per-scan
        # timeout is passed. ``timeout`` stays in the signature for the caller.
        return [tool, "dir", str(snapshot.root), "--config", str(config), "--gitleaks-ignore-path", str(ignore),
                "--ignore-gitleaks-allow", "--redact=100", "--no-banner", "--no-color",
                "--report-format", "json", "--report-path", str(report), "--exit-code", "0"]
    if tool == "trufflehog":
        return [tool, "filesystem", str(snapshot.root), "--json", "--no-update", "--no-verification",
                "--concurrency=1", "--force-skip-archives", "--max-symlink-depth=0"]
    if tool in {"semgrep", "opengrep"}:
        from .core import Rejected

        config = os.environ.get("WARDEN_SEMGREP_CONFIG", "").strip()
        if not config:
            raise Rejected(f"{tool} requires WARDEN_SEMGREP_CONFIG pointing to a local "
                           "rules file or directory")
        candidate = Path(config).expanduser()
        if candidate.exists():
            config = str(candidate.resolve())
        elif os.environ.get("WARDEN_SOURCE_ALLOW_NETWORK") != "1":
            raise Rejected("remote Semgrep/OpenGrep configs require "
                           "WARDEN_SOURCE_ALLOW_NETWORK=1; set WARDEN_SEMGREP_CONFIG to a "
                           "local file or directory")
        flags = ["--metrics=off"] if tool == "semgrep" else []
        return [tool, "scan", "--json", "--quiet", *flags, "--config", config,
                "--output", str(report), str(snapshot.root)]
    if tool in {"npm-audit", "yarn-audit"}:
        from .core import Rejected

        if os.environ.get("WARDEN_SOURCE_ALLOW_NETWORK") != "1":
            raise Rejected(f"{tool} contacts the package registry; set "
                           "WARDEN_SOURCE_ALLOW_NETWORK=1 to opt in")
        return [sys.executable, "-u", "-m", "warden.audit_bridge",
                "--tool", tool, "--root", str(snapshot.root)]
    raise ValueError("unsupported source scanner")


def normalize(tool: str, record: dict, snapshot: Snapshot) -> dict:
    from .core import Rejected

    if tool == "gitleaks":
        path, line, rule = record.get("File"), record.get("StartLine"), record.get("RuleID")
        secret = record.get("Fingerprint", "")
    elif tool == "trufflehog":
        metadata = record.get("SourceMetadata", {}).get("Data", {}).get("Filesystem", {})
        path, line, rule = metadata.get("file"), metadata.get("line"), record.get("DetectorName")
        secret = record.get("Raw") or record.get("RawV2") or ""
    elif tool in {"semgrep", "opengrep"}:
        start = record.get("start") if isinstance(record.get("start"), dict) else {}
        path, line, rule = record.get("path"), start.get("line"), record.get("check_id")
        secret = ""
    elif tool in {"npm-audit", "yarn-audit"}:
        path, line, rule = record.get("File"), record.get("StartLine"), record.get("RuleID")
        secret = ""
    else:
        raise Rejected("unsupported source scanner")
    if not isinstance(path, str) or not isinstance(rule, str) or not rule:
        raise Rejected("source scanner output lacks file or rule attribution")
    rule = " ".join("".join(ch if 32 <= ord(ch) < 127 else " " for ch in rule).split())[:256]
    if not rule:
        raise Rejected("source scanner output lacks a readable rule identifier")
    supplied = Path(path)
    resolved = (supplied if supplied.is_absolute() else snapshot.root / supplied).resolve()
    if not resolved.is_relative_to(snapshot.root) or not resolved.is_file():
        raise Rejected("source finding references a file outside the authorized snapshot")
    if type(line) is not int or not 1 <= line <= 100_000_000:
        raise Rejected("source finding has an invalid line number")
    relative = str(resolved.relative_to(snapshot.root))
    signature = hashlib.sha256(str(secret).encode()).hexdigest()
    evidence = {"source_id": snapshot.source_id, "source_path": snapshot.source_path, "file": relative,
                "line": line, "rule": rule[:256], "snapshot_sha256": snapshot.manifest_sha256,
                "scanner_verification_disabled": True}
    if tool in {"semgrep", "opengrep", "npm-audit", "yarn-audit"}:
        package = record.get("Package") if tool in {"npm-audit", "yarn-audit"} else ""
        signature = hashlib.sha256(
            f"{rule}\0{relative}\0{line}\0{package or ''}".encode()).hexdigest()
        if package:
            evidence["package"] = str(package)[:256]
        if tool in {"npm-audit", "yarn-audit"}:
            evidence["advisory_sha256"] = signature
    elif tool == "gitleaks":
        # Redacted Gitleaks reports expose a file/rule/line fingerprint, not
        # the credential. Different matches on one line need column attribution.
        evidence["scanner_fingerprint_sha256"] = signature
        columns = record.get("StartColumn"), record.get("EndColumn")
        if all(type(column) is int and 0 <= column <= MAX_FILE_BYTES for column in columns):
            evidence["columns"] = {"start": columns[0], "end": columns[1]}
            signature = hashlib.sha256((signature + repr(columns)).encode()).hexdigest()
    else:
        evidence["secret_sha256"] = signature
    evidence["match_sha256"] = signature
    return {"value": f"source:{snapshot.source_id}/{relative}#L{line}", "evidence": evidence}


def ingest_record(controller, job, record, snapshot):
    from .core import Rejected

    try:
        normalized = normalize(job.tool, record, snapshot)
    except (Rejected, ValueError, TypeError, AttributeError):
        controller._drop(job, "invalid or unattributed source finding", "")
        return None
    value, evidence = normalized["value"], normalized["evidence"]
    finding = f"{value} rule={evidence['rule']}"
    key = (job.tool, "unauth", value, evidence["rule"] + evidence["match_sha256"], "")
    existing = controller.candidate_index.get(key)
    if existing is not None:
        # Source repeats go through the same observation path as live results, so
        # the reporting job keeps a candidate and its filtered view sees it.
        controller._record_observation(existing, job)
        return finding
    candidate = {"job": job.id, "tool": job.tool, "profile": "unauth",
                 "kind": "finding_candidate", "value": value,
                 "raw": json.dumps(evidence), "anomalies": [],
                 "verified": False, "proof": None, "evidence": evidence}
    controller._prepare_finding(candidate)
    anchor = controller._finding_anchor(candidate)
    if anchor is not None:
        controller._record_observation(anchor, job, signature=candidate.get("signature"),
                                       severity=candidate.get("severity"),
                                       finding_id=candidate.get("finding_id"))
        controller.candidate_index[key] = anchor
        controller.seen_candidates.add(key)
        return finding
    if controller._candidate_capacity_reached():
        controller._drop(job, "candidate buffer full", value)
        return finding
    controller.seen_candidates.add(key)
    controller.candidates.append(candidate, key=key)
    controller.candidate_index[key] = candidate
    controller._register_finding(candidate)
    controller.candidates.persist(candidate)
    job.candidates += 1
    controller.event("candidate", job=job.id, tool=job.tool, category="finding_candidate", value=value)
    controller.coverage.observe(job.tool, value, job.id, finding=True, authorized_resource=True)
    return finding


async def run_source(controller, job, snapshot, timeout):
    from .core import Rejected
    from .health.taxonomy import REMEDIATIONS

    findings: list[str] = []

    def record_finding(line: str | None) -> None:
        if line:
            findings.append(line)

    try:
        report = snapshot.root.parent / "report.json"
        job.command = command(job.tool, snapshot, report, timeout)
        env = _source_env(snapshot)
        async with controller.slot(0, "source:" + snapshot.source_id):
            job.state, job.started, job.attempts = "running", time.time(), 1
            spawn = asyncio.create_task(asyncio.create_subprocess_exec(
                *job.command, stdin=asyncio.subprocess.DEVNULL, stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE, env=env, cwd=snapshot.root.parent,
                start_new_session=True, limit=100_002))
            try:
                job.process = await asyncio.shield(spawn)
            except asyncio.CancelledError:
                job.process = await spawn
                await controller._terminate(job)
                raise

            controller._process_started(job)

            async def consume(stream, stdout):
                from .health.streams import records

                async for line in records(stream):
                    if not await controller._admit_output_line(job):
                        break
                    if line is None:
                        controller._drop(job, "source record exceeds 100 KB", "")
                        continue
                    if stdout and job.tool in {"trufflehog", "npm-audit", "yarn-audit"}:
                        try:
                            record = json.loads(line)
                        except (ValueError, UnicodeError):
                            controller._drop(job, "invalid source JSON output", "")
                            continue
                        if isinstance(record, dict):
                            record_finding(ingest_record(controller, job, record, snapshot))
                    # Never retain raw scanner logs: they can contain credentials.
            readers = [asyncio.create_task(consume(job.process.stdout, True)),
                       asyncio.create_task(consume(job.process.stderr, False))]
            try:
                pending = asyncio.gather(job.process.wait(), *readers)
                if timeout and timeout > 0:
                    await asyncio.wait_for(pending, timeout)
                else:
                    await pending
                job.returncode = job.process.returncode
            except BaseException:
                await controller._terminate(job)
                raise
            finally:
                for reader in readers:
                    reader.cancel()
                await asyncio.gather(*readers, return_exceptions=True)
            if job.returncode != 0 and not job.output_capped:
                raise Rejected(f"source scanner exited with code {job.returncode}")
            if job.tool in {"gitleaks", "semgrep", "opengrep"}:
                def read_report():
                    with report.open("rb") as stream:
                        raw = stream.read(8_000_001)
                    if len(raw) > 8_000_000:
                        raise Rejected("source report exceeds 8 MB")
                    data = json.loads(raw)
                    if job.tool == "gitleaks":
                        records = data
                    elif isinstance(data, dict):
                        records = data.get("results", [])
                    else:
                        records = None
                    if not isinstance(records, list) or len(records) > 5000:
                        raise Rejected("source report requires at most 5000 finding records")
                    return records
                for record in await asyncio.to_thread(read_report):
                    if isinstance(record, dict):
                        record_finding(ingest_record(controller, job, record, snapshot))
            header = f"{job.tool}: {len(findings)} finding(s)\n"
            summary = (header + "\n".join(findings) + ("\n" if findings else "")).encode()
            job.report = controller.tool_reports.put(job.id, summary, len(summary), "summary")
        job.state = "succeeded"
    except asyncio.CancelledError:
        job.state, job.reason = "killed", "cancelled by user"
        await controller._terminate(job)
    except Exception as exc:  # noqa: BLE001 - source scanners are isolated
        job.state, job.reason = "failed", f"source job failed: {type(exc).__name__}"
        job.cause = ("missing" if isinstance(exc, FileNotFoundError) else
                     "timeout" if isinstance(exc, TimeoutError) else
                     "bad_input" if isinstance(exc, Rejected) else "runner")
        job.remediation = REMEDIATIONS[job.cause]
    finally:
        cleanup = asyncio.create_task(asyncio.to_thread(snapshot.cleanup))
        try:
            await asyncio.shield(cleanup)
        except asyncio.CancelledError:
            await cleanup
        except OSError as exc:
            job.state, job.reason = "failed", "source snapshot cleanup failed: " + type(exc).__name__
        job.ended = time.time()
        # A source scan is a real run of the tool, so the coverage view must
        # list it against the operator's source root, not the snapshot that is
        # about to be deleted.
        controller.record_tool_coverage(job, job.options.get("source_root"))
        controller.event(job.state, job=job.id, reason=job.reason)
