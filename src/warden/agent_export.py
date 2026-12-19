"""Exportable AI-agent skill and checklist for Warden archives."""

from __future__ import annotations

import os
import tempfile
import time
from pathlib import Path

from .framework_playbooks import PLAYBOOKS
from . import results_view


def render_agent_skill(archive=None, data_root=None) -> str:
    lines = [
        "# Warden Agent Skill and Checklist",
        "",
        "Generated: " + time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "",
        "## Operating rules",
        "",
        "- Work only inside the written authorization and scope. Confirm the exact scope rules before any active request.",
        "- Treat every archive row as a candidate until a human verifies it with proof; never promote tool output automatically.",
        "- Use GET/read-only discovery first. Do not send state-changing methods or exploit payloads without explicit approval.",
        "- Keep secrets out of notes and chat. Report only digests/locations, and never paste captured credentials or tokens.",
        "- Use the shared HTTP meter/proxy for any Warden tool run; browser capture and framework checks must stay scope-filtered and metered.",
        "- Record evidence: URL, method, status, timestamp, tool, profile/identity and a redacted response digest.",
        "",
        "## Agent workflow checklist",
        "",
        "1. Read the scope and archive summary; list in-scope targets and counts.",
        "2. Triage candidates by kind, tool and status; open JS reports and source-map sources for hidden routes and secrets.",
        "3. Confirm framework technologies, then run the matching framework playbook below.",
        "4. Review parameters and endpoints; validate suspected issues manually with two identities where relevant.",
        "5. Save evidence and a redacted report; keep unverified items labelled as candidates.",
    ]
    if archive is not None:
        summary = results_view.archive_summary(archive, data_root)
        counts = summary.get("counts", {})
        lines.extend([
            "",
            "## Archive summary",
            "",
            f"- Archive: `{summary.get('archive', {}).get('file', '')}` (read-only)",
            "- Scope: " + (", ".join(summary.get("targets") or []) or "unrestricted / no targets recorded"),
            "- Counts: " + ", ".join(f"{key}={value}" for key, value in counts.items()
                                     if value is not None),
            "- JS reports: " + str(len(summary.get("js_reports") or [])),
        ])
        try:
            findings = results_view.query_table(archive, "findings", limit=25)
            rows = findings.get("rows") or []
            if rows:
                lines.extend(["", "### Verified finding candidates", ""])
                for row in rows:
                    value = str(row.get("value", "")).replace("`", "'")
                    lines.append(f"- {row.get('tool', '')} / {row.get('profile', '')}: `{value}`")
            endpoints = results_view.query_table(archive, "endpoints", limit=15)
            endpoint_rows = endpoints.get("rows") or []
            if endpoint_rows:
                lines.extend(["", "### Sample endpoints", ""])
                for row in endpoint_rows:
                    value = str(row.get("value", "")).replace("`", "'")
                    lines.append(f"- `{value}`")
        except (ValueError, OSError):
            pass
    lines.extend(["", "## Framework playbooks", ""])
    for key, book in PLAYBOOKS.items():
        lines.append(f"### {book['name']} (`{key}`)")
        lines.append("")
        for check in book.get("checks", ()):
            text = f"- **{check.get('kind', 'check')} / {check.get('id', '')}**: {check.get('description', '')}"
            if check.get("payloads"):
                text += " Reference payloads: " + ", ".join(f"`{item}`" for item in check["payloads"]) + "."
            lines.append(text)
        paths = book.get("paths", ())
        if paths:
            lines.append("- Low-impact GET discovery paths: " +
                         ", ".join(f"`{entry['path']}`" for entry in paths) + ".")
        lines.append("")
    lines.extend([
        "## Reporting template",
        "",
        "```markdown",
        "## Finding: <title>",
        "- Target: <in-scope URL>",
        "- Severity: <info|low|medium|high|critical>",
        "- Status: candidate | verified | false-positive",
        "- Evidence: <redacted request/response digest, tool, timestamp>",
        "- Impact: <what an authorized attacker could do>",
        "- Remediation: <specific fix>",
        "```",
        "",
    ])
    return "\n".join(lines)


def write_agent_skill(output, archive=None, data_root=None, force: bool = False) -> dict:
    destination = Path(output).expanduser()
    if destination.is_symlink():
        raise ValueError("skill output must not be a symlink")
    destination = destination.resolve()
    if destination.exists() and not force:
        raise ValueError("skill output already exists; use --force to replace it")
    text = render_agent_skill(archive=archive, data_root=data_root)
    destination.parent.mkdir(parents=True, exist_ok=True)
    descriptor, temporary = tempfile.mkstemp(prefix=".warden-skill-", suffix=".md",
                                             dir=destination.parent)
    temp_path = Path(temporary)
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8", newline="") as handle:
            handle.write(text)
        try:
            temp_path.chmod(0o600)
        except OSError:
            pass
        os.replace(temp_path, destination)
    except BaseException:
        temp_path.unlink(missing_ok=True)
        raise
    return {"path": str(destination), "bytes": len(text.encode("utf-8")),
            "archive": str(archive) if archive else None}


__all__ = ["render_agent_skill", "write_agent_skill"]
