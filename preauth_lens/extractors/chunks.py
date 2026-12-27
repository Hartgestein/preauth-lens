"""Extractor 2: Vite/Webpack chunk dependency and hashed asset reference extraction."""

from __future__ import annotations

from ..patterns import RE_ASSET_EXT_QUOTE, RE_VITE_MAP_DEPS_START
from ..utils import _extract_balanced_bracket_body, _iter_simple_quoted, parse_vite_asset_name

def extract_vite_chunk_refs_raw(text: str) -> dict[str, list[str]]:
    """
    Extract raw (un-rewritten) __vite__mapDeps entries and hashed JS/CSS references,
    preserving leading './', '../', custom assetsDir, and full URLs for accurate urljoin resolution.
    Supports large Vite bundles with 150+ lazy chunks via balanced-bracket extraction.
    """
    map_deps: set[str] = set()
    raw_refs: set[str] = set()

    if "__vite__mapDeps" in text:
        for m in RE_VITE_MAP_DEPS_START.finditer(text):
            body = _extract_balanced_bracket_body(text, m.end() - 1, "[", "]", max_len=65_536)
            if not body:
                continue
            for val in _iter_simple_quoted(body):
                cleaned = val.strip()
                if cleaned:
                    map_deps.add(cleaned)

    for m in RE_ASSET_EXT_QUOTE.finditer(text):
        quote_ch = text[m.end()]
        start_search = max(0, m.start() - 160)
        q_idx = text.rfind(quote_ch, start_search, m.start())
        if q_idx == -1:
            continue
        val = text[q_idx + 1 : m.end()].strip()
        if not val or any(ch in val for ch in (" ", "\n", "\r", "\\", "<", ">")):
            continue
        fname = val.rsplit("/", 1)[-1]
        if not parse_vite_asset_name(fname):
            continue
        raw_refs.add(val)

    return {
        "map_deps": sorted(map_deps),
        "raw_refs": sorted(raw_refs),
    }


def extract_vite_chunks(text: str) -> dict[str, list[str]]:
    """Extractor 2: __vite__mapDeps chunks and referenced hashed asset bundles."""
    raw = extract_vite_chunk_refs_raw(text)
    map_deps = sorted({v.lstrip("./") for v in raw["map_deps"] if v.lstrip("./")})
    asset_refs: set[str] = set()
    for val in raw["raw_refs"]:
        normalized = val.lstrip("/")
        if normalized.startswith("./"):
            normalized = "assets/" + normalized[2:]
        asset_refs.add(normalized)

    return {
        "map_deps": map_deps,
        "asset_refs": sorted(asset_refs),
    }
