"""Screenshot grouping and dependency-free PNG visual diffing.

PNG files written by HTTPX screenshot capture are 8-bit, non-interlaced images.
This module decodes those without Pillow, compares pixels, and can write a
highlighted PNG diff.  JPEG or unsupported PNG variants fall back to a digest
comparison so the command still reports whether the files differ.
"""

from __future__ import annotations

import hashlib
import struct
import zlib
from pathlib import Path
from urllib.parse import urlsplit, urlunsplit

PNG_SIGNATURE = b"\x89PNG\r\n\x1a\n"
MAX_IMAGE_BYTES = 8_000_000
MAX_PIXELS = 25_000_000
IMAGE_SUFFIXES = {".png", ".jpg", ".jpeg"}


class ImageError(ValueError):
    """The image cannot be decoded by the built-in PNG reader."""


def _unfilter(raw: bytes, width: int, height: int, bpp: int) -> bytes:
    stride = width * bpp
    expected = height * (stride + 1)
    if len(raw) != expected:
        raise ImageError("PNG pixel data length does not match its dimensions")
    output = bytearray(height * stride)
    previous = bytearray(stride)
    for row in range(height):
        offset = row * (stride + 1)
        kind = raw[offset]
        line = bytearray(raw[offset + 1:offset + 1 + stride])
        if kind == 1:
            for index in range(bpp, stride):
                line[index] = (line[index] + line[index - bpp]) & 0xFF
        elif kind == 2:
            for index in range(stride):
                line[index] = (line[index] + previous[index]) & 0xFF
        elif kind == 3:
            for index in range(stride):
                left = line[index - bpp] if index >= bpp else 0
                line[index] = (line[index] + ((left + previous[index]) >> 1)) & 0xFF
        elif kind == 4:
            for index in range(stride):
                left = line[index - bpp] if index >= bpp else 0
                up = previous[index]
                up_left = previous[index - bpp] if index >= bpp else 0
                estimate = left + up - up_left
                pa, pb, pc = abs(estimate - left), abs(estimate - up), abs(estimate - up_left)
                predictor = left if pa <= pb and pa <= pc else (up if pb <= pc else up_left)
                line[index] = (line[index] + predictor) & 0xFF
        elif kind != 0:
            raise ImageError("unsupported PNG row filter")
        output[row * stride:(row + 1) * stride] = line
        previous = line
    return bytes(output)


def decode_png(data: bytes) -> dict:
    if len(data) > MAX_IMAGE_BYTES:
        raise ImageError("PNG exceeds 8 MB")
    if not data.startswith(PNG_SIGNATURE):
        raise ImageError("not a PNG image")
    offset = len(PNG_SIGNATURE)
    width = height = bit_depth = color_type = interlace = None
    compressed = bytearray()
    seen_end = False
    while offset + 12 <= len(data):
        length = struct.unpack(">I", data[offset:offset + 4])[0]
        kind = data[offset + 4:offset + 8]
        start = offset + 8
        end = start + length
        if end + 4 > len(data):
            raise ImageError("truncated PNG chunk")
        payload = data[start:end]
        if kind == b"IHDR":
            if length != 13:
                raise ImageError("invalid PNG header")
            width, height, bit_depth, color_type, compression, filtering, interlace = struct.unpack(
                ">IIBBBBB", payload)
        elif kind == b"IDAT":
            compressed.extend(payload)
        elif kind == b"IEND":
            seen_end = True
            break
        offset = end + 4
    if width is None or not seen_end:
        raise ImageError("incomplete PNG")
    if width <= 0 or height <= 0 or width * height > MAX_PIXELS:
        raise ImageError("PNG dimensions are outside the supported range")
    if bit_depth != 8 or interlace != 0 or color_type not in {0, 2, 4, 6}:
        raise ImageError("only 8-bit non-interlaced PNG images are supported")
    channels = {0: 1, 2: 3, 4: 2, 6: 4}[color_type]
    expected = height * (width * channels + 1)
    try:
        decompressor = zlib.decompressobj()
        raw = decompressor.decompress(bytes(compressed), expected + 1)
        if len(raw) > expected or decompressor.unconsumed_tail:
            raise ImageError("PNG pixel data exceeds its dimensions")
        raw += decompressor.flush()
        if not decompressor.eof:
            raise ImageError("PNG compression stream is incomplete")
    except zlib.error as exc:
        raise ImageError("PNG compression stream is invalid") from exc
    pixels = _unfilter(raw, width, height, channels)
    if color_type == 2:
        rgb = pixels
    elif color_type == 6:
        rgb = bytearray(width * height * 3)
        for index in range(width * height):
            rgb[index * 3:index * 3 + 3] = pixels[index * 4:index * 4 + 3]
        rgb = bytes(rgb)
    elif color_type == 0:
        rgb = bytearray(width * height * 3)
        for index in range(width * height):
            value = pixels[index]
            rgb[index * 3:index * 3 + 3] = bytes((value, value, value))
        rgb = bytes(rgb)
    else:
        rgb = bytearray(width * height * 3)
        for index in range(width * height):
            value = pixels[index * 2]
            rgb[index * 3:index * 3 + 3] = bytes((value, value, value))
        rgb = bytes(rgb)
    return {"width": width, "height": height, "rgb": rgb}


def _chunk(kind: bytes, payload: bytes) -> bytes:
    return (struct.pack(">I", len(payload)) + kind + payload
            + struct.pack(">I", zlib.crc32(kind + payload) & 0xFFFFFFFF))


def encode_png_rgb(width: int, height: int, rgb: bytes) -> bytes:
    stride = width * 3
    raw = bytearray()
    for row in range(height):
        raw.append(0)
        raw.extend(rgb[row * stride:(row + 1) * stride])
    header = struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0)
    return (PNG_SIGNATURE + _chunk(b"IHDR", header)
            + _chunk(b"IDAT", zlib.compress(bytes(raw), 6)) + _chunk(b"IEND", b""))


def _read_image(path: Path) -> bytes:
    if not path.is_file() or path.is_symlink():
        raise ImageError("screenshot file is missing or is a symlink")
    if path.stat().st_size > MAX_IMAGE_BYTES:
        raise ImageError("screenshot exceeds 8 MB")
    return path.read_bytes()


def compare_images(first, second, *, threshold: int = 12) -> dict:
    """Compare two image files; return metadata and an optional PNG diff."""
    first_path, second_path = Path(first), Path(second)
    raw_first, raw_second = _read_image(first_path), _read_image(second_path)
    digest_first = hashlib.sha256(raw_first).hexdigest()
    digest_second = hashlib.sha256(raw_second).hexdigest()
    result = {
        "first": str(first_path), "second": str(second_path),
        "first_sha256": digest_first, "second_sha256": digest_second,
        "identical": digest_first == digest_second,
        "comparable": False, "changed_ratio": 0.0 if digest_first == digest_second else None,
        "changed_pixels": 0, "total_pixels": 0, "width": None, "height": None,
        "bbox": None, "method": "sha256", "diff_png": None,
    }
    if digest_first == digest_second:
        return result
    try:
        left, right = decode_png(raw_first), decode_png(raw_second)
    except ImageError as exc:
        result["note"] = str(exc)
        return result
    if (left["width"], left["height"]) != (right["width"], right["height"]):
        result.update(comparable=False, method="png-size", changed_ratio=1.0,
                      width=left["width"], height=left["height"],
                      second_width=right["width"], second_height=right["height"],
                      note="image dimensions differ")
        return result
    width, height = left["width"], left["height"]
    a, b = left["rgb"], right["rgb"]
    diff = bytearray(width * height * 3)
    changed = 0
    min_x, min_y, max_x, max_y = width, height, -1, -1
    threshold = max(0, int(threshold))
    for index in range(width * height):
        offset = index * 3
        delta = (abs(a[offset] - b[offset]) + abs(a[offset + 1] - b[offset + 1])
                 + abs(a[offset + 2] - b[offset + 2]))
        if delta > threshold:
            changed += 1
            diff[offset:offset + 3] = b"\xff\x28\x28"
            x, y = index % width, index // width
            min_x, max_x = min(min_x, x), max(max_x, x)
            min_y, max_y = min(min_y, y), max(max_y, y)
        else:
            grey = (a[offset] + a[offset + 1] + a[offset + 2]) // 6
            diff[offset:offset + 3] = bytes((grey, grey, grey))
    total = width * height
    result.update(
        comparable=True, method="png-pixel", width=width, height=height,
        total_pixels=total, changed_pixels=changed,
        changed_ratio=round(changed / total, 6) if total else 0.0,
        bbox=[min_x, min_y, max_x, max_y] if changed else None,
        diff_png=encode_png_rgb(width, height, bytes(diff)),
    )
    return result


def public_comparison(result: dict) -> dict:
    return {key: value for key, value in result.items() if key != "diff_png"}


def _normalize_page(url: str) -> str:
    try:
        parts = urlsplit(str(url or "").strip())
    except ValueError:
        return "unassigned"
    if parts.scheme.lower() not in {"http", "https"} or not parts.hostname:
        return "unassigned"
    host = parts.hostname.lower()
    netloc = host if not parts.port else f"{host}:{parts.port}"
    return urlunsplit((parts.scheme.lower(), netloc, parts.path or "/", "", ""))


def _safe_file(root: Path, relative: str) -> Path | None:
    try:
        relative_path = Path(relative)
        if relative_path.is_absolute() or ".." in relative_path.parts:
            return None
        resolved_root = root.resolve()
        raw = root / relative_path
        if raw.is_symlink():
            return None
        target = raw.resolve()
        if resolved_root not in target.parents:
            return None
        if not target.is_file() or target.is_symlink():
            return None
        if target.stat().st_size > MAX_IMAGE_BYTES:
            return None
        return target
    except (OSError, ValueError):
        return None


def _file_sha256(path: Path) -> str:
    try:
        with path.open("rb") as stream:
            return hashlib.sha256(stream.read(MAX_IMAGE_BYTES + 1)).hexdigest()
    except OSError:
        return ""


def screenshot_digest(relative: str, root: Path | None = None) -> str:
    if root is None:
        from .environment import data_root

        root = data_root() / "screenshots"
    path = _safe_file(Path(root), str(relative or ""))
    return _file_sha256(path) if path is not None else ""


def group_screenshot_rows(rows: list[dict], root) -> dict:
    """Group live candidate screenshots by page URL and mark changes."""
    root = Path(root)
    groups: dict[str, dict] = {}
    seen: set[tuple] = set()
    for row in rows or []:
        if not isinstance(row, dict):
            continue
        relative = row.get("screenshot")
        if not isinstance(relative, str) or not relative:
            continue
        url = str(row.get("value") or "")
        key = (relative, str(row.get("job") or ""), url)
        if key in seen:
            continue
        seen.add(key)
        path = _safe_file(root, relative)
        digest = _file_sha256(path) if path is not None else str(row.get("screenshot_sha256") or "")
        page = _normalize_page(url)
        group = groups.setdefault(page, {
            "page": page, "urls": [], "captures": [], "unique_images": 0,
            "latest_changed": False, "latest": None,
        })
        if url and url not in group["urls"]:
            group["urls"].append(url)
        capture = {
            "screenshot": relative, "url": url, "job": str(row.get("job") or ""),
            "tool": str(row.get("tool") or ""), "image_sha256": digest,
            "size": path.stat().st_size if path is not None else 0,
            "available": path is not None,
            "verified": bool(row.get("verified")),
        }
        group["captures"].append(capture)
    ordered = []
    for group in sorted(groups.values(), key=lambda item: item["page"]):
        captures = group["captures"]
        hashes = {item["image_sha256"] for item in captures if item["image_sha256"]}
        group["unique_images"] = len(hashes)
        latest = captures[-1]
        group["latest"] = latest
        previous = next((item for item in reversed(captures[:-1])
                         if item["image_sha256"] != latest["image_sha256"]), None)
        if previous and previous["available"] and latest["available"] and root.is_dir():
            try:
                compared = compare_images(root / previous["screenshot"],
                                          root / latest["screenshot"])
                group["latest_changed"] = not compared["identical"]
                group["diff"] = public_comparison(compared)
            except (ImageError, OSError):
                group["latest_changed"] = previous["image_sha256"] != latest["image_sha256"]
        elif previous:
            group["latest_changed"] = previous["image_sha256"] != latest["image_sha256"]
        ordered.append(group)
    return {
        "root": str(root), "groups": ordered, "group_count": len(ordered),
        "capture_count": sum(len(group["captures"]) for group in ordered),
        "changed_groups": sum(1 for group in ordered if group["latest_changed"]),
    }


def group_screenshot_files(root) -> dict:
    """Group screenshot files under a data root by visual digest."""
    root = Path(root)
    if not root.is_dir():
        return {"root": str(root), "groups": [], "group_count": 0, "capture_count": 0,
                "duplicate_groups": 0}
    captures = []
    by_hash: dict[str, dict] = {}
    for job_dir in sorted(root.iterdir()):
        if not job_dir.is_dir() or job_dir.is_symlink():
            continue
        for file in sorted(job_dir.iterdir()):
            if file.suffix.lower() not in IMAGE_SUFFIXES or file.is_symlink() or not file.is_file():
                continue
            relative = f"{job_dir.name}/{file.name}"
            path = _safe_file(root, relative)
            if path is None:
                continue
            digest = _file_sha256(path)
            if not digest:
                continue
            capture = {"screenshot": relative, "job": job_dir.name, "image_sha256": digest,
                       "size": path.stat().st_size}
            captures.append(capture)
            group = by_hash.setdefault(digest, {
                "image_sha256": digest, "count": 0, "jobs": [], "files": [],
            })
            group["count"] += 1
            if job_dir.name not in group["jobs"]:
                group["jobs"].append(job_dir.name)
            group["files"].append(relative)
    groups = sorted(by_hash.values(), key=lambda item: (-item["count"], item["image_sha256"]))
    return {
        "root": str(root), "captures": captures, "groups": groups,
        "group_count": len(groups), "capture_count": len(captures),
        "duplicate_groups": sum(1 for group in groups if group["count"] > 1),
    }


__all__ = ["ImageError", "compare_images", "decode_png", "encode_png_rgb",
           "group_screenshot_files", "group_screenshot_rows", "public_comparison",
           "screenshot_digest"]
