"""Extractor 1: API endpoint surface extraction and HTTP method inference."""

from __future__ import annotations

import fnmatch
import re
from typing import Any

from ..patterns import (
    FRONTEND_NAV_PREFIXES,
    MIME_TOP_LEVEL_TYPES,
    NON_API_DOMAINS,
    RE_API_CANDIDATE,
    RE_API_CONCAT_AFTER,
    RE_API_PATH,
    RE_CLIENT_REL_ENDPOINT,
    RE_HTTP_CALL_BEFORE,
    RE_HTTP_METHOD_ARG,
    RE_HTTP_METHOD_CLIENT,
    RE_HTTP_METHOD_PROP,
    RE_NON_API_MEDIA_EXT,
    RE_ROUTER_BEFORE,
    RE_STATIC_FILE_EXT,
    RE_TEMPLATE_EXPR,
    STATIC_PATH_PREFIXES,
)

def _extract_url_origin(raw_url: str) -> str | None:
    m = re.match(r"^(https?://[^/?#]+)/", raw_url, re.IGNORECASE)
    return m.group(1).lower() if m else None


def _normalize_api_endpoint(raw_url: str) -> tuple[str, list[str]]:
    """
    Normalize dynamic template interpolations (${...} -> {param}) and split query params.
    Ensures minified variable renames do not alter normalized endpoints.
    """
    # Strip scheme+host if present
    scheme_match = re.match(r"^https?://[^/?#]+(/.*)$", raw_url)
    url = scheme_match.group(1) if scheme_match else raw_url

    if "?" in url:
        path_part, query_part = url.split("?", 1)
    else:
        path_part, query_part = url, ""

    norm_path = RE_TEMPLATE_EXPR.sub("{param}", path_part)
    norm_path = re.sub(r"/{2,}", "/", norm_path)
    if len(norm_path) > 1 and norm_path.endswith("/"):
        norm_path = norm_path[:-1]

    query_params: list[str] = []
    if query_part:
        clean_query = RE_TEMPLATE_EXPR.sub("VAL", query_part)
        for pair in clean_query.split("&"):
            key = pair.split("=", 1)[0].strip()
            if key and re.match(r"^[A-Za-z_][A-Za-z0-9_.-]*$", key):
                query_params.append(key)

    return norm_path, sorted(set(query_params))


def _infer_http_methods(text: str, start: int, end: int) -> set[str]:
    """Infer HTTP methods near an API endpoint string literal (both before and after in the same call)."""
    methods: set[str] = set()

    before = text[max(0, start - 60) : start]
    after = text[end : min(len(text), end + 120)]

    m_client = RE_HTTP_METHOD_CLIENT.search(before)
    if m_client:
        methods.add(m_client.group(1).upper())

    m_arg = RE_HTTP_METHOD_ARG.search(after)
    if m_arg:
        methods.add(m_arg.group(1).upper())

    # Look for method:"POST" before the URL inside the same config object (single or multi-line):
    # axios({ method: "PUT",\n url: "/api/v1/profile" })
    before_wide = text[max(0, start - 160) : start]
    statement_before = before_wide.rsplit(";", 1)[-1]
    if "{" in statement_before and re.search(r"\b(?:url|uri)\s*:\s*$", statement_before, re.IGNORECASE):
        obj_tail = statement_before.rsplit("{", 1)[-1]
        if "}" not in obj_tail:
            for m_prop in RE_HTTP_METHOD_PROP.finditer(obj_tail):
                methods.add(m_prop.group(1).upper())

    # Look for method:"POST" in the SAME call (stop at semicolon, newline, or closing ')' of enclosing call)
    call_end = len(after)
    paren_depth = 0
    for idx, ch in enumerate(after):
        if ch in (";", "\n"):
            call_end = idx
            break
        if ch == "(":
            paren_depth += 1
        elif ch == ")":
            if paren_depth == 0:
                call_end = idx
                break
            paren_depth -= 1
    statement_after = after[:call_end]
    for m_prop in RE_HTTP_METHOD_PROP.finditer(statement_after):
        methods.add(m_prop.group(1).upper())

    return methods


# --- The 7 Core Extractors ---


def _is_valid_relative_endpoint(
    norm_path: str,
    has_base_var: bool,
    has_http_method: bool,
    has_http_call: bool,
    has_query_params: bool,
    before: str,
    after: str,
    nav_prefixes: set[str] | None = None,
) -> bool:
    """Validate relative REST paths strictly requiring HTTP/base-URL context to eliminate SPA route FPs."""
    if not norm_path.startswith("/") or norm_path.startswith("//"):
        return False
    if RE_STATIC_FILE_EXT.search(norm_path):
        return False

    # Never classify bare string literals ("/auth/login", "/en/about-us", "/html/body/div")
    # as API endpoints without an explicit HTTP call, base-URL template, or HTTP method signal.
    if not has_base_var and not has_http_call and not has_http_method:
        return False

    segs = [s for s in norm_path.strip("/").split("/") if s]
    if not segs:
        return False

    first = segs[0]
    first_l = first.lower()
    if first_l in STATIC_PATH_PREFIXES or first_l in MIME_TOP_LEVEL_TYPES:
        return False
    if not re.match(r"^[a-z][a-z0-9_-]{1,31}$", first):
        return False

    if len(segs) < 2:
        # Single-segment REST path qualifies in explicit HTTP call context or base-URL + query
        return has_http_call or (has_base_var and (has_http_method or has_query_params))

    for seg in segs[1:]:
        if seg == "{param}":
            continue
        if seg.startswith(":") and len(seg) >= 2:
            continue
        if not re.match(r"^[A-Za-z0-9_.-]{2,48}$", seg):
            return False

    # Avoid duplicating frontend/custom-router routes or route-to-role map keys unless used in an HTTP call
    if not has_http_call:
        eff_nav = nav_prefixes if nav_prefixes is not None else FRONTEND_NAV_PREFIXES
        if first_l in eff_nav:
            return False
        if RE_ROUTER_BEFORE.search(before):
            return False
        if re.match(r"^\s*:\s*\[", after):
            return False

    return True


def _is_non_api_domain(raw_url: str) -> bool:
    m = re.match(r"^https?://([^/?#:]+)", raw_url, re.IGNORECASE)
    if not m:
        return True
    host = m.group(1).lower()
    return any(host == d or host.endswith("." + d) for d in NON_API_DOMAINS)


def extract_api_surface(
    text: str, *, config: dict[str, Any] | None = None
) -> dict[str, Any]:
    """Extractor 1: API endpoints (explicit, HTTP-context full URLs, relative REST paths & multi-part concat)."""
    endpoints: dict[str, dict[str, set[str]]] = {}
    skip_until = -1
    cfg = config or {}
    nav_prefixes = FRONTEND_NAV_PREFIXES | {
        str(x).lower() for x in cfg.get("extra_nav_prefixes", []) if x
    }
    ignore_patterns = [str(x) for x in cfg.get("ignore_endpoints", []) if x]

    for match in RE_API_CANDIDATE.finditer(text):
        if match.start() < skip_until:
            continue
        raw = (match.group("dq") or match.group("sq") or match.group("bq") or "").strip()
        if not raw or " " in raw:
            continue

        end_pos = match.end()
        # Normalize multi-part string concatenation: fetch("/api/" + "v1/" + "users/export")
        if match.group("bq") is None:
            for _ in range(6):
                if "+" not in text[end_pos : end_pos + 8]:
                    break
                concat_m = RE_API_CONCAT_AFTER.match(text, end_pos)
                if not concat_m:
                    break
                part2 = (concat_m.group("dq") or concat_m.group("sq") or "").strip()
                if not part2 or not (
                    raw.endswith("/")
                    or part2.startswith("/")
                    or bool(RE_API_PATH.match(raw))
                ):
                    break
                raw = raw + part2
                end_pos = concat_m.end()
                skip_until = end_pos

        has_base_var = raw.startswith("${")
        val_path = RE_TEMPLATE_EXPR.sub("", raw, count=1) if has_base_var else raw
        is_explicit = bool(RE_API_PATH.match(val_path))
        origin = _extract_url_origin(val_path) if val_path.startswith(("http://", "https://")) else None

        if not is_explicit:
            methods = _infer_http_methods(text, match.start(), end_pos)
            before = text[max(0, match.start() - 160) : match.start()]
            after = text[end_pos : min(len(text), end_pos + 20)]
            has_http_call = bool(methods) or bool(RE_HTTP_CALL_BEFORE.search(before))

            if val_path.startswith(("http://", "https://")):
                # Full URL without /api/ prefix: accept ONLY in explicit HTTP call context
                if _is_non_api_domain(val_path):
                    continue
                if not has_http_call:
                    continue
                norm_path, q_params = _normalize_api_endpoint(val_path)
                if not _is_valid_relative_endpoint(
                    norm_path=norm_path,
                    has_base_var=True,
                    has_http_method=True,
                    has_http_call=True,
                    has_query_params=bool(q_params),
                    before="",
                    after="",
                    nav_prefixes=nav_prefixes,
                ):
                    continue
            else:
                norm_path, q_params = _normalize_api_endpoint(val_path)
                if not _is_valid_relative_endpoint(
                    norm_path=norm_path,
                    has_base_var=has_base_var,
                    has_http_method=bool(methods),
                    has_http_call=has_http_call,
                    has_query_params=bool(q_params),
                    before=before[-50:],
                    after=after,
                    nav_prefixes=nav_prefixes,
                ):
                    continue
        else:
            norm_path, q_params = _normalize_api_endpoint(val_path)
            if RE_NON_API_MEDIA_EXT.search(norm_path):
                continue
            methods = _infer_http_methods(text, match.start(), end_pos)

        if ignore_patterns and any(fnmatch.fnmatch(norm_path, p) for p in ignore_patterns):
            continue

        entry = endpoints.setdefault(
            norm_path, {"methods": set(), "query_params": set(), "origins": set()}
        )
        entry["methods"].update(methods)
        entry["query_params"].update(q_params)
        if origin:
            entry["origins"].add(origin)

    # Leading-slash-less relative REST paths strictly inside HTTP client calls: client.get("users/list")
    if any(k in text for k in (".get(", ".post(", ".put(", ".patch(", ".delete(")):
        for m in RE_CLIENT_REL_ENDPOINT.finditer(text):
            raw_rel = (m.group("dq") or m.group("sq") or m.group("bq") or "").strip()
            if not raw_rel:
                continue
            method = m.group("method").upper()
            norm_path, q_params = _normalize_api_endpoint("/" + raw_rel)
            if not _is_valid_relative_endpoint(
                norm_path=norm_path,
                has_base_var=False,
                has_http_method=True,
                has_http_call=True,
                has_query_params=bool(q_params),
                before="",
                after="",
                nav_prefixes=nav_prefixes,
            ):
                continue
            if ignore_patterns and any(fnmatch.fnmatch(norm_path, p) for p in ignore_patterns):
                continue
            entry = endpoints.setdefault(
                norm_path, {"methods": set(), "query_params": set(), "origins": set()}
            )
            entry["methods"].add(method)
            entry["query_params"].update(q_params)

    serialized: dict[str, Any] = {}
    for path, info in sorted(endpoints.items()):
        item: dict[str, Any] = {
            "methods": sorted(info["methods"]),
            "query_params": sorted(info["query_params"]),
        }
        if info["origins"]:
            item["origins"] = sorted(info["origins"])
        serialized[path] = item
    return serialized
