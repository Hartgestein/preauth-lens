"""Extractor 3: Frontend SPA route discovery and internal route classification."""

from __future__ import annotations

import re
from typing import Any

from ..patterns import (
    INTERNAL_ROUTE_SEGMENTS,
    RE_API_PATH,
    RE_CUSTOM_NAV_ROUTE,
    RE_HTTP_CALL_BEFORE,
    RE_ROUTE_CALL,
    RE_ROUTE_CHILDREN_START,
    RE_ROUTE_JSX,
    RE_ROUTE_JSX_NAV,
    RE_ROUTE_KV,
    RE_ROUTE_REL_PATH,
    RE_STATIC_FILE_EXT,
    RE_TEMPLATE_EXPR,
)
from ..utils import _extract_balanced_bracket_body

def extract_routes(
    text: str, *, config: dict[str, Any] | None = None
) -> dict[str, list[str]]:
    """Extractor 3: Frontend SPA routes (JS router, JSX Route/Link/Navigate, nested children) & internal tagging."""
    all_routes: set[str] = set()
    cfg = config or {}
    internal_segments = INTERNAL_ROUTE_SEGMENTS | {
        str(s).lower() for s in cfg.get("extra_internal_route_segments", []) if s
    }
    custom_nav_prefixes = {
        str(p).strip("/").lower() for p in cfg.get("extra_nav_prefixes", []) if p
    }
    if "/" not in text and "children" not in text:
        return {"all": [], "internal": []}

    active_patterns: list[re.Pattern[str]] = []
    if any(k in text for k in ("path", "to", "route", "redirectTo")):
        active_patterns.append(RE_ROUTE_KV)
    if any(k in text for k in ("navigate", "push", "replace")):
        active_patterns.append(RE_ROUTE_CALL)
    if "<Route" in text:
        active_patterns.append(RE_ROUTE_JSX)
    if any(k in text for k in ("<Link", "<NavLink", "<Navigate", "<Redirect")):
        active_patterns.append(RE_ROUTE_JSX_NAV)

    def _add_normalized_route(raw_route: str) -> None:
        raw_route = raw_route.strip()
        if not raw_route.startswith("/"):
            raw_route = "/" + raw_route
        route = RE_TEMPLATE_EXPR.sub("{param}", raw_route).split("?", 1)[0]
        route = re.sub(r"/{2,}", "/", route)
        if len(route) > 1 and route.endswith("/"):
            route = route[:-1]
        if RE_API_PATH.match(route):
            return
        if route.startswith("/assets/") or RE_STATIC_FILE_EXT.search(route):
            return
        all_routes.add(route)

    for pattern in active_patterns:
        for m in pattern.finditer(text):
            raw_route = (m.group("dq") or m.group("sq") or m.group("bq") or "").strip()
            if not raw_route.startswith("/"):
                continue
            _add_normalized_route(raw_route)

    # React Router v6 nested relative child routes: children: [{ path: "secret-users" }]
    if "children" in text and "path" in text:
        for cm in RE_ROUTE_CHILDREN_START.finditer(text):
            body = _extract_balanced_bracket_body(text, cm.end() - 1, "[", "]", max_len=2400)
            if not body:
                continue
            for rm in RE_ROUTE_REL_PATH.finditer(body):
                rel_r = (rm.group("dq") or rm.group("sq") or rm.group("bq") or "").strip()
                if not rel_r or rel_r in ("*", ".") or rel_r.startswith(("http:", "https:")):
                    continue
                _add_normalized_route(rel_r)

    # Custom-router SPA navigation paths (/modules/* plus any --config extra_nav_prefixes)
    nav_re = RE_CUSTOM_NAV_ROUTE
    nav_triggers = ["/modules/"]
    if custom_nav_prefixes:
        alt = "|".join(re.escape(p) for p in sorted({"modules"} | custom_nav_prefixes))
        nav_re = re.compile(
            rf"""(?P<q>["'`])(?P<route>/(?:{alt})/[A-Za-z0-9_:/.\-${{}}]{{1,120}})(?P=q)"""
        )
        nav_triggers = [f"/{p}/" for p in ({"modules"} | custom_nav_prefixes)]

    if any(k in text for k in nav_triggers):
        for m in nav_re.finditer(text):
            before = text[max(0, m.start() - 50) : m.start()]
            if RE_HTTP_CALL_BEFORE.search(before):
                continue
            _add_normalized_route(m.group("route"))

    internal_routes: set[str] = set()
    for route in all_routes:
        segments = {seg.lower() for seg in route.strip("/").split("/") if seg}
        if segments & internal_segments:
            internal_routes.add(route)

    return {
        "all": sorted(all_routes),
        "internal": sorted(internal_routes),
    }
