"""Safe v32 checklist index and in-memory coverage records.

Only the title/severity index is read. The full payload checklist is never copied.
"""
from __future__ import annotations

import re
import time
from dataclasses import dataclass
from pathlib import Path

from .core import Rejected, Scope, host_of

INDEX_LINE = re.compile(r"^([A-Z]-\d+)\s*\|\s*([A-Z-]+)\s*\|\s*lines\s+(\d+)-(\d+|EOF)\s*\|\s*(.+)$")
STATUSES = {"attempted", "candidate", "tested-clean", "not-applicable", "blocked", "verified"}
DEFAULT_RECORD_LIMIT = 0


@dataclass(frozen=True)
class Category:
    number: int
    label: str
    severity: str
    first_line: int
    last_line: int | None
    title: str

    def view(self) -> dict:
        return {"number": self.number, "label": self.label, "severity": self.severity,
                "first_line": self.first_line, "last_line": self.last_line, "title": self.title}


class Coverage:
    def __init__(self, scope: Scope, index_path: Path,
                 limit: int = DEFAULT_RECORD_LIMIT):
        self.scope = scope
        self.limit = max(0, int(limit))
        self.categories: list[Category] = []
        self.records: dict[tuple[str, int], dict] = {}
        self.automatic: set[tuple[str, int]] = set()
        self.resource_targets: set[str] = set()
        self.index_path = index_path
        if index_path.is_file():
            if index_path.stat().st_size > 1_000_000:
                raise Rejected("v32 index exceeds the 1 MB read limit")
            with index_path.open("r", encoding="utf-8") as stream:
                content = stream.read(1_000_001)
            if len(content) > 1_000_000:
                raise Rejected("v32 index grew beyond 1 MB while reading")
            for line in content.splitlines():
                match = INDEX_LINE.fullmatch(line.strip())
                if not match:
                    raise Rejected(f"malformed v32 index line: {line[:100]}")
                label, severity, first, last, title = match.groups()
                self.categories.append(Category(len(self.categories) + 1, label, severity,
                                                int(first), None if last == "EOF" else int(last), title))

    def mark(self, target: str, number: int, status: str, note: str = "") -> dict:
        resource = target in self.resource_targets
        if not resource and not self.scope.allows(target):
            raise Rejected("coverage target is out of scope")
        target = target if resource else host_of(target)
        if type(number) is not int or not 1 <= number <= len(self.categories):
            raise Rejected("unknown category number")
        if not isinstance(status, str) or status not in STATUSES:
            raise Rejected("invalid coverage status")
        if not isinstance(note, str):
            raise Rejected("coverage note must be text")
        if status == "verified" and not note.strip():
            raise Rejected("verified coverage requires a manual proof reference")
        if len(note) > 2000:
            raise Rejected("coverage note is too long")
        record = {"target": target, "number": number, "status": status,
                  "note": note, "updated": time.time()}
        self._remember((target, number), record)
        self.automatic.discard((target, number))
        return record

    def _remember(self, key: tuple[str, int], record: dict) -> None:
        if self.limit and key not in self.records and len(self.records) >= self.limit:
            oldest = next(iter(self.records))
            self.records.pop(oldest, None)
            self.automatic.discard(oldest)
        self.records[key] = record

    def _remember_target(self, target: str) -> None:
        if (self.limit and target not in self.resource_targets
                and len(self.resource_targets) >= self.limit):
            self.resource_targets.pop()
        self.resource_targets.add(target)

    def observe(self, tool: str, target: str, job: str, *, finding: bool = False,
                failed: bool = False, record: dict | None = None,
                authorized_resource: bool = False) -> list[dict]:
        from .config.coverage import titles_for

        if authorized_resource:
            if isinstance(target, str) and target.startswith(("http://", "https://")):
                # Coverage is host/category state. Keeping one record per
                # authorized finding URL turns an imported report into an
                # unbounded second result set for no additional information.
                try:
                    target = host_of(target)
                except Rejected:
                    pass
                if not self.scope.allows(target):
                    self._remember_target(target)
            else:
                self._remember_target(target)
        elif not self.scope.allows(target):
            raise Rejected("coverage evidence target is out of scope")
        else:
            target = host_of(target)
        titles = titles_for(tool, record)
        updates = []
        seen_titles = set()
        for category in self.categories:
            if category.title not in titles or category.title in seen_titles:
                continue
            seen_titles.add(category.title)
            key = (target, category.number)
            previous = self.records.get(key)
            if previous and (key not in self.automatic or previous["status"] == "candidate"):
                continue
            status = "candidate" if finding else "blocked" if failed else "attempted"
            update = {"target": target, "number": category.number, "status": status,
                      "note": f"auto: tool={tool} job={job}; partial category evidence only",
                      "updated": time.time()}
            self._remember(key, update)
            self.automatic.add(key)
            updates.append(update)
        return updates

    def view(self, target: str | None = None) -> dict:
        resource = target in self.resource_targets if target is not None else False
        if target is not None and not resource and not self.scope.allows(target):
            raise Rejected("coverage target is out of scope")
        if target is not None:
            target = target if resource else host_of(target)
        targets = sorted({key[0] for key in self.records})
        rows = []
        for category in self.categories:
            row = category.view()
            if target:
                row.update(self.records.get((target, category.number), {"status": "not-run"}))
            else:
                states = {self.records.get((name, category.number), {}).get("status", "not-run")
                          for name in targets}
                row["status"] = next(iter(states)) if len(states) == 1 else "mixed" if states else "not-run"
            rows.append(row)
        return {"version": "v32", "count": len(rows), "target": target, "targets": targets,
                "categories": rows, "automatic_is_partial": True}
