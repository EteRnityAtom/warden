"""Persisted, read-only parameter and file-extension vocabulary for triage.

The catalog is data, not a scanner.  It supplies high-signal parameter-name
hints used by :mod:`warden.triage` to route discovered URLs into local attack
buckets.  A match only means "give this URL to the matching playbook first";
it never proves a vulnerability and never causes a request by itself.

The shipped file is deliberately a curated subset of the referenced public
lists.  Keeping it in Warden's package data means the same vocabulary is used
by the CLI, TUI, daemon, web API and packaged install.
"""

from __future__ import annotations

import json
import re
from functools import lru_cache
from pathlib import Path

CATALOG_PATH = Path(__file__).with_name("data") / "param-catalog.json"
# Parameter names can legally start with an underscore (ASP.NET __VIEWSTATE,
# Flask _csrf, prototype-pollution keys such as __proto__). The triage-side
# validator already accepts them, so the catalog must not reject them first.
_PARAMETER = re.compile(r"[a-z0-9_][a-z0-9_..$\[\]-]{0,63}\Z")
_EXTENSION = re.compile(r"[a-z0-9][a-z0-9+_-]{0,15}(?:\.[a-z0-9][a-z0-9+_-]{0,15})?\Z")


class CatalogError(ValueError):
    """The packaged catalog is malformed; fail closed rather than guess."""


def _text(value, field: str, *, limit: int = 80) -> str:
    if not isinstance(value, str) or not value.strip() or len(value) > limit:
        raise CatalogError(f"{field} must be short non-empty text")
    return value.strip()


def _parameter_list(value, field: str) -> tuple[str, ...]:
    if not isinstance(value, list) or len(value) > 5000:
        raise CatalogError(f"{field} must be a bounded list")
    result = []
    seen = set()
    for item in value:
        if not isinstance(item, str):
            raise CatalogError(f"{field} entries must be text")
        name = item.strip().casefold()
        if not _PARAMETER.fullmatch(name):
            raise CatalogError(f"{field} contains an invalid parameter name: {item!r}")
        if name not in seen:
            seen.add(name)
            result.append(name)
    return tuple(result)


def _extension_list(value, field: str) -> tuple[str, ...]:
    if not isinstance(value, list) or not value or len(value) > 200:
        raise CatalogError(f"{field} must be a non-empty bounded list")
    result = []
    seen = set()
    for item in value:
        if not isinstance(item, str):
            raise CatalogError(f"{field} entries must be text")
        suffix = item.strip().casefold().lstrip(".")
        if not _EXTENSION.fullmatch(suffix):
            raise CatalogError(f"{field} contains an invalid extension: {item!r}")
        if suffix not in seen:
            seen.add(suffix)
            result.append(suffix)
    return tuple(result)


@lru_cache(maxsize=1)
def _catalog():
    try:
        raw = CATALOG_PATH.read_text(encoding="utf-8")
        data = json.loads(raw)
    except (OSError, ValueError) as exc:
        raise CatalogError(f"cannot read parameter catalog: {exc}") from exc
    if not isinstance(data, dict) or data.get("schema") != 1:
        raise CatalogError("parameter catalog schema must be 1")
    categories = data.get("categories")
    extensions = data.get("extensions")
    labels = data.get("labels")
    if not isinstance(categories, dict) or not categories:
        raise CatalogError("parameter catalog needs a categories object")
    if not isinstance(labels, dict):
        raise CatalogError("parameter catalog needs a labels object")
    if not isinstance(extensions, dict) or not extensions:
        raise CatalogError("parameter catalog needs an extensions object")
    clean_categories = {}
    for name, values in categories.items():
        clean_name = _text(name, "category name", limit=32).casefold()
        clean_categories[clean_name] = _parameter_list(values, f"categories.{name}")
    clean_labels = {_text(key, "label key", limit=32).casefold(): _text(value, f"labels.{key}", limit=120)
                    for key, value in labels.items()}
    clean_extensions = {}
    families = {}
    for family, values in extensions.items():
        clean_family = _text(family, "extension family", limit=32).casefold()
        suffixes = _extension_list(values, f"extensions.{family}")
        for suffix in suffixes:
            previous = families.get(suffix)
            if previous is not None and previous != clean_family:
                raise CatalogError(f"extension {suffix!r} is assigned to two families")
            families[suffix] = clean_family
        clean_extensions[clean_family] = suffixes
    sources = []
    for source in data.get("sources", []):
        if not isinstance(source, dict):
            raise CatalogError("catalog sources must be objects")
        entry = {"name": _text(source.get("name"), "source name", limit=120),
                 "url": _text(source.get("url"), "source url", limit=500)}
        for key in ("note", "license"):
            if source.get(key) is not None:
                entry[key] = _text(source[key], f"source {key}", limit=300)
        topics = source.get("topics")
        if topics is not None:
            if not isinstance(topics, list) or any(not isinstance(item, str) or len(item) > 500 for item in topics):
                raise CatalogError("source topics must be bounded URLs")
            entry["topics"] = list(topics)
        sources.append(entry)
    return {
        "schema": 1,
        "description": data.get("description", "") if isinstance(data.get("description"), str) else "",
        "sources": sources,
        "labels": clean_labels,
        "categories": clean_categories,
        "extensions": clean_extensions,
        "extension_families": families,
    }


def bucket_parameters() -> dict[str, frozenset[str]]:
    """Return case-folded parameter names grouped by attack bucket."""
    return {name: frozenset(values) for name, values in _catalog()["categories"].items()}


def extension_suffixes() -> dict[str, frozenset[str]]:
    """Return file-extension families, for example ``archive -> {zip, rar}``."""
    return {name: frozenset(values) for name, values in _catalog()["extensions"].items()}


def extension_family(suffix: str) -> str:
    """Map a lower-case suffix to its catalog family, or return an empty string."""
    if not isinstance(suffix, str):
        return ""
    return _catalog()["extension_families"].get(suffix.casefold().lstrip("."), "")


def bucket_label(name: str) -> str:
    """Human-readable routing label for a bucket."""
    return _catalog()["labels"].get(name.casefold(), name)


def catalog_view() -> dict:
    """JSON-safe view used by the read-only backend API."""
    catalog = _catalog()
    categories = {}
    for name, values in catalog["categories"].items():
        categories[name] = {
            "label": bucket_label(name),
            "count": len(values),
            "parameters": sorted(values),
        }
    extensions = {}
    for name, values in catalog["extensions"].items():
        extensions[name] = {
            "label": name.replace("_", " ").title(),
            "count": len(values),
            "suffixes": sorted(values),
        }
    return {
        "schema": 1,
        "description": catalog["description"],
        "sources": catalog["sources"],
        "categories": categories,
        "extensions": extensions,
        "parameter_count": sum(len(values) for values in catalog["categories"].values()),
        "extension_count": sum(len(values) for values in catalog["extensions"].values()),
    }


__all__ = [
    "CATALOG_PATH", "CatalogError", "bucket_label", "bucket_parameters",
    "catalog_view", "extension_family", "extension_suffixes",
]
