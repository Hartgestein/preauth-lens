"""Extractor 5: Feature flag extraction (nested blocks, SDK calls, bool maps, Sets)."""

from __future__ import annotations

import re
from typing import Any

from ..patterns import (
    BOOL_FLAG_DOMAIN_TOKENS,
    FLAG_KEYWORDS,
    HTTP_METHOD_TOKENS,
    KNOWN_ROLES,
    RE_BOOL_FLAG_KEY_LEFT,
    RE_BOOL_VAL_COLON,
    RE_FEATURE_FLAG_BLOCK_START,
    RE_FEATURE_FLAG_CALL,
    RE_FEATURE_FLAG_TOKEN,
    RE_NEW_SET_ARRAY,
)
from ..utils import (
    _extract_balanced_bracket_body,
    _extract_top_level_object_keys,
    _iter_simple_quoted,
)

def _looks_like_feature_flag_set(
    items: list[str], extra_keywords: set[str] | None = None
) -> bool:
    """Distinguish minified feature/module Set(["admin-keys", ...]) from DOM/HTTP sets."""
    if not items or len(items) > 40:
        return False
    if all(it in HTTP_METHOD_TOKENS for it in items):
        return False
    if not all(re.match(r"^[A-Za-z][A-Za-z0-9_.-]{2,48}$", it) for it in items):
        return False

    # Pure RBAC role sets belong to extract_rbac, not feature_flags
    role_hits = sum(1 for it in items if it.lower() in KNOWN_ROLES)
    if (role_hits * 2) >= len(items):
        return False

    eff_keywords = FLAG_KEYWORDS | (extra_keywords or set())
    flag_hits = 0
    for it in items:
        low = it.lower()
        if low.startswith(("ff_", "ff-", "feat_", "feat-", "flag_", "flag-", "vite_ff_")):
            flag_hits += 1
        elif "-" in low or "_" in low:
            parts = [p for p in re.split(r"[-_.]", low) if p]
            if len(parts) >= 2 and any(p in eff_keywords for p in parts):
                flag_hits += 1
        elif _is_flag_bool_key(it):
            flag_hits += 1
    return flag_hits > 0 and (flag_hits * 2) >= len(items)


def _is_flag_bool_key(key: str) -> bool:
    """Filter UI component boolean props (e.g. MUI/TanStack enableSorting, enableDarkMode, disableBackdropClick)."""
    low = key.lower()
    if low.startswith(("ff_", "ff-", "feat_", "feat-", "flag_", "flag-", "beta", "canary")):
        return True
    if low.startswith(("enable", "disable")):
        tokens = [
            tok.lower()
            for tok in re.split(r"[^A-Za-z0-9]+|(?<=[a-z0-9])(?=[A-Z])", key)
            if tok
        ]
        # Require at least one non-UI feature-flag domain keyword (e.g. Audit, Export, Shadow, Legacy)
        return any(tok in BOOL_FLAG_DOMAIN_TOKENS for tok in tokens[1:])
    return False


def extract_feature_flags(
    text: str, *, config: dict[str, Any] | None = None
) -> list[str]:
    """Extractor 5: Feature flags from nested named blocks, SDK calls, minified bool maps, and Set([...])."""
    flags: set[str] = set()
    cfg = config or {}
    extra_keywords = {str(k).lower() for k in cfg.get("extra_flag_keywords", []) if k}

    if any(k in text for k in ("featureFlags", "FEATURE_FLAGS", "feature_flags")):
        for m in RE_FEATURE_FLAG_BLOCK_START.finditer(text):
            body = _extract_balanced_bracket_body(text, m.end() - 1, "{", "}", max_len=4000)
            if body is not None:
                flags.update(_extract_top_level_object_keys(body))

    if any(k in text for k in ("Feature", "Flag", ".variation(", ".isEnabled(")):
        for m in RE_FEATURE_FLAG_CALL.finditer(text):
            flags.add(m.group(1).strip())

    if any(k in text for k in ("ff_", "VITE_FF_", "VITE_FEATURE_", "FEATURE_")):
        for m in RE_FEATURE_FLAG_TOKEN.finditer(text):
            flags.add(m.group(1).strip())

    # Minify-independent boolean feature flag properties anchored on boolean value literal
    if any(k in text for k in ("!0", "!1", "true", "false")):
        for m in RE_BOOL_VAL_COLON.finditer(text):
            left_slice = text[max(0, m.start() - 60) : m.start()]
            km = RE_BOOL_FLAG_KEY_LEFT.search(left_slice)
            if km:
                key = (km.group("qkey") or km.group("ikey") or "").strip()
                if key and _is_flag_bool_key(key):
                    flags.add(key)

    # Minify-independent Set-based module/feature flags: new Set(["admin-keys", "bulk-export"])
    if "Set(" in text:
        for m in RE_NEW_SET_ARRAY.finditer(text):
            items = _iter_simple_quoted(m.group(1))
            if _looks_like_feature_flag_set(items, extra_keywords=extra_keywords):
                flags.update(items)

    return sorted(flags)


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
}
