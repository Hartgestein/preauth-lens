"""Offline hashing, file collection, config loading, and JS literal helpers."""

from __future__ import annotations

import fnmatch
import hashlib
import json
import math
import re
from pathlib import Path
from typing import Any

from .patterns import (
    PUBLIC_PREAUTH_ENDPOINT_REGEXES,
    RE_FEATURE_FLAG_KEY,
    RE_SIMPLE_QUOTED,
    RE_VITE_ASSET_HASH8,
    RE_VITE_ASSET_HASH_FALLBACK,
    RE_WEBPACK_ASSET_HASH,
    RUNTIME_CONFIG_JSON_NAMES,
    SCANNABLE_EXTENSIONS,
)

def shannon_entropy(value: str) -> float:
    """Compute Shannon entropy in bits per character."""
    if not value:
        return 0.0
    length = len(value)
    counts: dict[str, int] = {}
    for ch in value:
        counts[ch] = counts.get(ch, 0) + 1
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def mask_secret(value: str) -> str:
    """Redact secret strings so reports never expose full credentials."""
    if len(value) <= 10:
        return value[:2] + "..." + value[-2:]
    return f"{value[:6]}...{value[-4:]}"


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path, chunk_size: int = 65_536) -> tuple[str, int]:
    """Stream-hash a file without loading large .map bundles fully into RAM."""
    h = hashlib.sha256()
    total = 0
    with path.open("rb") as fh:
        while True:
            chunk = fh.read(chunk_size)
            if not chunk:
                break
            h.update(chunk)
            total += len(chunk)
    return h.hexdigest(), total


def load_config(config_path: Path | None) -> dict[str, Any]:
    """Load optional JSON ruleset config (--config) for custom roles, flags, CLI tokens, and allowlists."""
    if config_path is None:
        return {}
    if not config_path.exists():
        raise FileNotFoundError(f"Config file not found: {config_path}")
    raw = json.loads(config_path.read_text(encoding="utf-8"))
    if not isinstance(raw, dict):
        raise ValueError("Config file must be a JSON object.")
    return raw


def _is_public_preauth_endpoint(ep: str, extra_public: list[str] | None = None) -> bool:
    if any(pat.match(ep) for pat in PUBLIC_PREAUTH_ENDPOINT_REGEXES):
        return True
    for pat in extra_public or []:
        if pat and (ep == pat or fnmatch.fnmatch(ep, pat)):
            return True
    return False


def is_valid_ipv4(ip_with_opt_port: str) -> bool:
    ip_part = ip_with_opt_port.split(":")[0]
    parts = ip_part.split(".")
    if len(parts) != 4:
        return False
    return all(p.isdigit() and 0 <= int(p) <= 255 for p in parts)


def _iter_simple_quoted(body: str) -> list[str]:
    """Extract single, double, or backtick quoted strings from a bounded snippet."""
    return [m.group(1) or m.group(2) or m.group(3) for m in RE_SIMPLE_QUOTED.finditer(body)]


def parse_vite_asset_name(filename: str) -> dict[str, str] | None:
    """
    Parse Vite/Rollup (hyphenated) and Webpack/CRA/Next.js (dotted, including .chunk.js)
    hashed asset filenames without misclassifying PascalCase words like Admin-Dashboard.js.
    """
    for pattern in (RE_VITE_ASSET_HASH8, RE_VITE_ASSET_HASH_FALLBACK, RE_WEBPACK_ASSET_HASH):
        match = pattern.match(filename)
        if not match:
            continue
        build_hash = match.group("hash")
        # Avoid misclassifying plain kebab-case words (api-client.js), ".chunk.js",
        # or Title/PascalCase English words (Admin-Dashboard.js, User-Settings.js)
        if pattern is RE_WEBPACK_ASSET_HASH:
            if not any(ch.isdigit() for ch in build_hash):
                continue
        else:
            if not any(ch.isdigit() or ch.isupper() for ch in build_hash):
                continue
            if re.match(r"^[A-Z][a-z]+$", build_hash):
                continue
        return {
            "base": match.group("base"),
            "build_hash": build_hash,
            "ext": match.group("ext"),
        }
    return None


def _matches_exclude(path: Path, base_dir: Path, exclude_patterns: list[str]) -> bool:
    if not exclude_patterns:
        return False
    try:
        rel = path.relative_to(base_dir).as_posix()
    except ValueError:
        rel = path.name
    name = path.name
    for pat in exclude_patterns:
        if fnmatch.fnmatch(rel, pat) or fnmatch.fnmatch(name, pat):
            return True
    return False


def _is_scannable_file(path: Path) -> bool:
    ext = path.suffix.lower()
    if ext in SCANNABLE_EXTENSIONS:
        return True
    if ext == ".json" and path.name.lower() in RUNTIME_CONFIG_JSON_NAMES:
        return True
    return False


def collect_target_files(
    target: Path,
    exclude_patterns: list[str] | None = None,
    *,
    return_excluded_count: bool = False,
) -> Any:
    """
    Collect scannable source/build files and any .map files under target in a single pass,
    applying optional glob --exclude patterns and skipping symlinks that escape target root.
    """
    if not target.exists():
        raise FileNotFoundError(f"Target not found: {target}")

    patterns = [p for p in (exclude_patterns or []) if p]
    resolved_target = target.resolve()
    base_dir = resolved_target if resolved_target.is_dir() else resolved_target.parent

    if resolved_target.is_file():
        if _matches_exclude(resolved_target, base_dir, patterns):
            return ([], [], 1) if return_excluded_count else ([], [])
        ext = resolved_target.suffix.lower()
        if ext == ".map":
            return ([], [resolved_target], 0) if return_excluded_count else ([], [resolved_target])
        if _is_scannable_file(resolved_target):
            return ([resolved_target], [], 0) if return_excluded_count else ([resolved_target], [])
        return ([], [], 0) if return_excluded_count else ([], [])

    scannable: list[Path] = []
    map_files: list[Path] = []
    excluded_count = 0
    for path in sorted(resolved_target.rglob("*")):
        if path.is_symlink():
            try:
                resolved_child = path.resolve(strict=True)
            except OSError:
                continue
            if not resolved_child.is_relative_to(resolved_target):
                continue
        if not path.is_file():
            continue
        ext = path.suffix.lower()
        is_map = ext == ".map"
        is_scan = not is_map and _is_scannable_file(path)
        if not is_map and not is_scan:
            continue
        if _matches_exclude(path, base_dir, patterns):
            excluded_count += 1
            continue
        if is_map:
            map_files.append(path)
        else:
            scannable.append(path)
    if return_excluded_count:
        return scannable, map_files, excluded_count
    return scannable, map_files


def _extract_balanced_bracket_body(
    text: str, open_idx: int, open_ch: str, close_ch: str, max_len: int = 4000
) -> str | None:
    """Extract content inside balanced {...} or [...] ignoring string literals."""
    n = len(text)
    if open_idx >= n or text[open_idx] != open_ch:
        return None
    depth = 0
    in_quote = ""
    i = open_idx
    limit = min(n, open_idx + max_len)
    while i < limit:
        ch = text[i]
        if in_quote:
            if ch == "\\" and i + 1 < limit:
                i += 2
                continue
            if ch == in_quote:
                in_quote = ""
        else:
            if ch in ('"', "'", "`"):
                in_quote = ch
            elif ch == open_ch:
                depth += 1
            elif ch == close_ch:
                depth -= 1
                if depth == 0:
                    return text[open_idx + 1 : i]
        i += 1
    return None


def _extract_top_level_object_keys(obj_body: str) -> list[str]:
    """Extract only top-level property keys from a JS object body (ignoring nested child keys)."""
    keys: list[str] = []
    n = len(obj_body)
    depth = 0
    in_quote = ""
    i = 0
    expect_key = True
    while i < n:
        ch = obj_body[i]
        if in_quote:
            if ch == "\\" and i + 1 < n:
                i += 2
                continue
            if ch == in_quote:
                in_quote = ""
            i += 1
            continue
        if ch in "{[(":
            depth += 1
            expect_key = False
            i += 1
            continue
        if ch in "}])":
            depth = max(0, depth - 1)
            i += 1
            continue
        if depth == 0:
            if ch == ",":
                expect_key = True
                i += 1
                continue
            if expect_key and ch not in " \t\r\n":
                km = RE_FEATURE_FLAG_KEY.match(obj_body, i)
                if km:
                    key = (km.group(1) or km.group(2) or "").strip()
                    if key:
                        keys.append(key)
                    expect_key = False
                    i = km.end()
                    continue
                if ch in ('"', "'", "`"):
                    in_quote = ch
                expect_key = False
        elif ch in ('"', "'", "`"):
            in_quote = ch
        i += 1
    return keys


def _find_enclosing_brackets(text: str, start: int, end: int, radius: int = 240) -> tuple[int, int] | None:
    """Locate immediate enclosing [...] around [start, end) without crossing block delimiters."""
    left_limit = max(0, start - radius)
    l_idx = -1
    for idx in range(start - 1, left_limit - 1, -1):
        ch = text[idx]
        if ch == "[":
            l_idx = idx
            break
        if ch in "]{};":
            return None
    if l_idx == -1:
        return None

    right_limit = min(len(text), end + radius)
    r_idx = -1
    for idx in range(end, right_limit):
        ch = text[idx]
        if ch == "]":
            r_idx = idx
            break
        if ch in "[{};":
            return None
    if r_idx == -1:
        return None
    return l_idx, r_idx


_JS_EXPR_KEYWORDS = {
    "return",
    "case",
    "throw",
    "typeof",
    "void",
    "yield",
    "await",
    "else",
    "in",
    "of",
    "new",
    "delete",
    "default",
}


def _find_matching_template_expr_start(text: str, close_brace_idx: int, limit: int = 80) -> int:
    """If text[close_brace_idx] == '}' closes a JS `${...}` interpolation, return index of '$' else -1."""
    depth = 1
    k = close_brace_idx - 1
    floor = max(0, close_brace_idx - limit)
    while k >= floor:
        ch = text[k]
        if ch == "}":
            depth += 1
        elif ch == "{":
            depth -= 1
            if depth == 0:
                if k > 0 and text[k - 1] == "$":
                    return k - 1
                return -1
        elif ch in ("\n", "\r", ";"):
            return -1
        k -= 1
    return -1


def _is_inside_quoted_literal(text: str, start: int, end: int, radius: int = 120) -> bool:
    """
    Verify [start, end) sits inside an actual opening/closing JS string or template literal
    without relying on fragile quote-parity counting across single-line minified bundles.
    Handles `${...}` template interpolations and rejects closing quotes followed by `+` etc.
    """
    text_len = len(text)
    left_limit = max(0, start - radius)
    open_quote = ""
    must_be_backtick = False

    p = start - 1
    while p >= left_limit:
        ch = text[p]
        if ch == "}":
            tpl_start = _find_matching_template_expr_start(text, p)
            if tpl_start != -1:
                must_be_backtick = True
                p = tpl_start - 1
                continue
            return False
        if ch in ("\n", "\r", "{"):
            return False
        if ch in ('"', "'", "`"):
            # Skip escaped quotes
            if p > 0 and text[p - 1] == "\\":
                p -= 1
                continue
            if must_be_backtick and ch != "`":
                p -= 1
                continue
            # Skip English apostrophes inside double-quoted/backtick strings (e.g. "it's")
            if ch == "'" and p > 0 and text[p - 1].isalnum():
                p -= 1
                continue
            # Reject quotes that clearly CLOSED a previous string before an operator/delimiter
            between = text[p + 1 : start]
            between_stripped = between.strip()
            if between_stripped and all(
                c in "+;,)]}|&?:=!<> \t" for c in between_stripped
            ):
                return False
            next_ch = text[p + 1] if p + 1 < text_len else ""
            if next_ch in (";", ",", ")", "]", "}"):
                return False
            # Verify what sits immediately before the opening quote (skipping horizontal whitespace)
            k = p - 1
            while k >= 0 and text[k] in (" ", "\t"):
                k -= 1
            if k >= 0:
                prev_nw = text[k]
                if prev_nw in (".", ")", "]", "}"):
                    return False
                if prev_nw.isalnum() or prev_nw == "_":
                    # Only valid if preceded by a JS expression keyword (e.g. `return "host"`)
                    w_start = k
                    while w_start > 0 and (
                        text[w_start - 1].isalnum() or text[w_start - 1] == "_"
                    ):
                        w_start -= 1
                    word = text[w_start : k + 1]
                    if word not in _JS_EXPR_KEYWORDS:
                        return False
            open_quote = ch
            break
        p -= 1

    if not open_quote:
        return False

    right_limit = min(text_len, end + radius)
    q = end
    while q < right_limit:
        ch = text[q]
        if ch in ("\n", "\r") and open_quote != "`":
            return False
        if ch == open_quote and (q == 0 or text[q - 1] != "\\"):
            return True
        q += 1
    return False
