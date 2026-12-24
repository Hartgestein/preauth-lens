#!/usr/bin/env python3
"""
preauth-lens: Offline SPA OPSEC auditor and semantic JS diff CLI.

Strict scope boundary:
- Operates ONLY on local files and build directories (dist/, .js, .css, .html).
- Zero external dependencies (Python 3.13 standard library only).
- Zero network modules or remote requests.
"""

from __future__ import annotations

import argparse
import hashlib
import html as html_lib
import json
import math
import re
import sys
import time
from pathlib import Path
from typing import Any

VERSION = "1.3.1"

SCANNABLE_EXTENSIONS = {
    ".js",
    ".mjs",
    ".cjs",
    ".jsx",
    ".ts",
    ".tsx",
    ".html",
    ".htm",
    ".css",
}

ASSET_EXTENSIONS = {".js", ".mjs", ".css"}

HIGH_SIGNAL_ROLES = {
    "superadmin",
    "super_admin",
    "root",
    "admin",
    "sysadmin",
    "kurum_admin",
    "tenant_admin",
    "yonetici",
    "kurum",
    "tenant",
    "yetkili",
    "moderator",
    "auditor",
    "okuyucu",
}

AMBIGUOUS_ROLES = {
    "owner",
    "staff",
    "editor",
    "viewer",
    "operator",
    "analyst",
    "member",
}

PRIVILEGED_ROLES = {
    "superadmin",
    "super_admin",
    "root",
    "admin",
    "sysadmin",
    "kurum_admin",
    "tenant_admin",
    "yonetici",
    "owner",
    "staff",
}

KNOWN_ROLES = HIGH_SIGNAL_ROLES | AMBIGUOUS_ROLES

INTERNAL_ROUTE_SEGMENTS = {
    "admin",
    "modul",
    "module",
    "modules",
    "internal",
    "debug",
    "staff",
    "system",
    "panel",
    "superadmin",
    "ops",
    "backoffice",
    "secret",
    "staging",
}

# --- Compiled Regex Patterns (Zero-Backtracking Anchors, Backtick-Aware) ---

RE_VITE_ASSET_HASH8 = re.compile(
    r"^(?P<base>.+)-(?P<hash>[A-Za-z0-9_-]{8})\.(?P<ext>js|mjs|css)$"
)

RE_VITE_ASSET_HASH_FALLBACK = re.compile(
    r"^(?P<base>.+)-(?P<hash>[A-Za-z0-9_]{6,16})\.(?P<ext>js|mjs|css)$"
)

RE_VITE_MAP_DEPS = re.compile(
    r"__vite__mapDeps[\s\S]{0,160}?\[([^\[\]]{1,4000})\]"
)

RE_ASSET_EXT_QUOTE = re.compile(r"\.(?:js|mjs|css)(?=[\"'`])")

RE_SIMPLE_QUOTED = re.compile(
    r'"([^"\\\n\r]{1,256})"|\'([^\'\\\n\r]{1,256})\'|`([^`\\\n\r]{1,256})`'
)

RE_TEMPLATE_EXPR = re.compile(r"\$\{[^}\n\r]{1,128}\}")

_API_BODY = (
    r"(?:https?://[^/?#\s\"'`<>]+|\$\{[^}\n\r]{1,64}\})?"
    r"/[A-Za-z0-9_./:?&=%${}~-]{1,256}"
)
RE_API_CANDIDATE = re.compile(
    rf'"(?P<dq>{_API_BODY})"|\'(?P<sq>{_API_BODY})\'|`(?P<bq>{_API_BODY})`'
)

RE_API_PATH = re.compile(
    r"^(?:https?://[^/?#]+)?(/(?:api(?:/|$|\?)|v[0-9]+/|graphql(?:/|$|\?))[^\s\"'`<>]*)$"
)

RE_STATIC_FILE_EXT = re.compile(
    r"\.(?:js|mjs|cjs|css|map|png|jpe?g|gif|svg|ico|webp|avif|woff2?|ttf|eot|otf|"
    r"mp4|mp3|webm|pdf|zip|gz|wasm|txt|xml|html?|json)$",
    re.IGNORECASE,
)

STATIC_PATH_PREFIXES = {
    "assets",
    "static",
    "public",
    "images",
    "img",
    "fonts",
    "icons",
    "media",
    "locales",
    "i18n",
    "docs",
    "node_modules",
    "src",
    "chunks",
    "_next",
    "@vite",
    "@fs",
    "@react-refresh",
}

NON_API_DOMAINS = {
    "w3.org",
    "mozilla.org",
    "reactjs.org",
    "react.dev",
    "github.com",
    "githubusercontent.com",
    "npmjs.com",
    "schema.org",
    "openxmlformats.org",
    "purl.org",
    "googleapis.com",
    "gstatic.com",
    "cloudflare.com",
    "jsdelivr.net",
    "unpkg.com",
    "example.org",
    "wikipedia.org",
}

MIME_TOP_LEVEL_TYPES = {
    "application",
    "text",
    "image",
    "audio",
    "video",
    "font",
    "multipart",
    "message",
    "model",
}

RE_ROUTER_BEFORE = re.compile(
    r"""(?:\b(?:path|pathname|to|from|route|redirectTo|href|link|fallback)\s*[:=]\s*|\b(?:navigate|push|replace)\s*\(\s*)$"""
)

RE_HTTP_CALL_BEFORE = re.compile(
    r"""(?:\bfetch|\baxios|\.\s*(?:get|post|put|patch|delete|head|options|request))\s*\(\s*$|\b(?:apiUrl|baseURL|endpoint)\s*[:=]\s*$""",
    re.IGNORECASE,
)

RE_CLIENT_REL_ENDPOINT = re.compile(
    r"""\.\s*(?P<method>get|post|put|patch|delete)\s*\(\s*(?:"(?P<dq>[a-z][a-z0-9_-]{1,31}/[A-Za-z0-9_./:?&=%${}-]{1,200})"|'(?P<sq>[a-z][a-z0-9_-]{1,31}/[A-Za-z0-9_./:?&=%${}-]{1,200})'|`(?P<bq>[a-z][a-z0-9_-]{1,31}/[A-Za-z0-9_./:?&=%${}-]{1,200})`)""",
    re.IGNORECASE,
)

RE_HTTP_METHOD_PROP = re.compile(
    r"""\bmethod\s*:\s*["'`](GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)["'`]""",
    re.IGNORECASE,
)

RE_HTTP_METHOD_ARG = re.compile(
    r"""^\s*,\s*["'`](GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)["'`]""",
    re.IGNORECASE,
)

RE_HTTP_METHOD_CLIENT = re.compile(
    r"""\.\s*(get|post|put|patch|delete|head|options)\s*\(\s*$""",
    re.IGNORECASE,
)

_ROUTE_BODY = r"/[A-Za-z0-9_:/.\-${}]{0,160}"
RE_ROUTE_KV = re.compile(
    rf"""\b(?:path|to|route|redirectTo)\s*:\s*(?:"(?P<dq>{_ROUTE_BODY})"|'(?P<sq>{_ROUTE_BODY})'|`(?P<bq>{_ROUTE_BODY})`)"""
)

RE_ROUTE_CALL = re.compile(
    rf"""\b(?:navigate|push|replace)\s*\(\s*(?:"(?P<dq>{_ROUTE_BODY})"|'(?P<sq>{_ROUTE_BODY})'|`(?P<bq>{_ROUTE_BODY})`)"""
)

RE_ROUTE_JSX = re.compile(
    rf"""<Route[^>]{{1,120}}\bpath\s*=\s*(?:"(?P<dq>{_ROUTE_BODY})"|'(?P<sq>{_ROUTE_BODY})'|`(?P<bq>{_ROUTE_BODY})`)"""
)

ROLE_ALT = "|".join(sorted(KNOWN_ROLES, key=len, reverse=True))

RE_RBAC_MAP_ENTRY = re.compile(
    rf"""(?<![A-Za-z0-9_])(?P<role>{ROLE_ALT})["'`]?\s*:\s*\[(?P<perms>[^\[\]]{{0,300}})\]""",
    re.IGNORECASE,
)

RE_ROLE_LITERAL = re.compile(
    rf"""["'`](?P<role>{ROLE_ALT})["'`]""",
    re.IGNORECASE,
)

RE_ROLE_CMP_BEFORE = re.compile(r"(?:===?|!==?)\s*$")
RE_ROLE_CMP_AFTER = re.compile(r"^\s*(?:===?|!==?)")
RE_ROLE_CASE_BEFORE = re.compile(r"\bcase\s*$")
RE_ROLE_CALL_BEFORE = re.compile(r"(?:\.(?:includes|has|indexOf)|\bhasRole)\s*\(\s*$")
RE_EXPLICIT_ROLE_BEFORE = re.compile(
    r"""(?:\b(?:role|roles|userRole|currentRole|accountRole|allowedRoles|requiredRoles)\b[^;{}\n]{0,30}|\bhasRole\s*\(\s*)$""",
    re.IGNORECASE,
)
RE_RESOURCE_KEY_BEFORE = re.compile(
    r"""(?:["'`](?P<qkey>[A-Za-z0-9_./:-]{2,64})["'`]|\b(?P<ikey>[A-Za-z_][A-Za-z0-9_-]{1,63}))\s*:\s*$"""
)

ROLE_PROP_SKIP_KEYS = {
    "role",
    "roles",
    "allowedroles",
    "requiredroles",
    "userroles",
    "minroles",
}

RE_PERMISSION_STR = re.compile(r"""["'`](\*|[a-zA-Z0-9_-]+:[a-zA-Z0-9_*.-]+)["'`]""")

RE_FEATURE_FLAG_BLOCK = re.compile(
    r"""\b(?:featureFlags|FEATURE_FLAGS|feature_flags)\s*[:=]\s*\{([^}]{1,2000})\}"""
)

RE_FEATURE_FLAG_KEY = re.compile(
    r"""(?:["'`]([A-Za-z0-9_.-]+)["'`]|([A-Za-z_][A-Za-z0-9_]*))\s*:"""
)

RE_FEATURE_FLAG_CALL = re.compile(
    r"""\b(?:isFeatureEnabled|useFeatureFlag|hasFeature|getFeatureFlag)\s*\(\s*["'`]([A-Za-z0-9_.-]+)["'`]\s*\)"""
)

RE_FEATURE_FLAG_TOKEN = re.compile(
    r"""\b(ff_[A-Za-z0-9_]+|VITE_FF_[A-Z0-9_]+|VITE_FEATURE_[A-Z0-9_]+|FEATURE_[A-Z0-9_]{3,})\b"""
)

RE_BOOL_VAL_COLON = re.compile(r":\s*(?:!0|!1|true|false)\b")
RE_BOOL_FLAG_KEY_LEFT = re.compile(
    r"""(?:["'`](?P<qkey>(?:enable|disable|ff_|ff-|feat_|feat-|flag_|flag-|beta|canary)[A-Za-z0-9_.-]{2,44})["'`]"""
    r"""|\b(?P<ikey>(?:enable[A-Z]|disable[A-Z]|ff_|feat_|flag_)[A-Za-z0-9_]{2,44}))\s*$"""
)

RE_NEW_SET_ARRAY = re.compile(r"\bnew\s+Set\s*\(\s*\[([^\[\]]{2,800})\]\s*\)")

FLAG_KEYWORDS = {
    "admin",
    "beta",
    "alpha",
    "preview",
    "canary",
    "experimental",
    "legacy",
    "shadow",
    "debug",
    "internal",
    "module",
    "modules",
    "modul",
    "flag",
    "flags",
    "feature",
    "features",
    "enable",
    "enabled",
    "disable",
    "disabled",
    "export",
    "audit",
    "keys",
    "key",
    "billing",
    "sso",
    "mfa",
    "ai",
    "triage",
    "bypass",
    "webhook",
    "webhooks",
    "tenant",
    "kurum",
    "report",
    "reports",
    "rapor",
    "ops",
    "dark",
    "v2",
    "new",
    "settings",
    "alerts",
    "bulk",
}

HTTP_METHOD_TOKENS = {"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"}

RE_SQL_LEAK = re.compile(
    r"""\b(?:REVOKE\s+(?:ALL|[A-Z_, ]{2,40})\s+ON\s+[A-Za-z0-9_."]+(?:\s+FROM\s+[A-Za-z0-9_."]+)?"""
    r"""|GRANT\s+(?:ALL|[A-Z_, ]{2,40})\s+ON\s+[A-Za-z0-9_."]+(?:\s+TO\s+[A-Za-z0-9_."]+)?"""
    r"""|DROP\s+TABLE\s+[A-Za-z0-9_."]+"""
    r"""|ALTER\s+ROLE\s+[A-Za-z0-9_."]+"""
    r"""|CREATE\s+USER\s+[A-Za-z0-9_."]+)"""
)

RE_CLI_LEAK = re.compile(
    r"""(?:"""
    r"""\bkubectl\s+[a-z-]+(?:\s+[^\s"'`|;]{1,40}){0,6}"""
    r"""|\bhelm\s+(?:install|upgrade|rollback|delete)\b[^"'`|;]{0,60}"""
    r"""|\bdocker\s+exec\b[^"'`|;]{0,60}"""
    r"""|\bpsql\s+-[a-zA-Z]\b[^"'`|;]{0,60}"""
    r"""|\bpg_dump\b[^"'`|;]{0,60}"""
    r"""|\bsystemctl\s+(?:restart|stop|start|status)\b[^"'`|;]{0,40}"""
    r"""|--(?:yenile|rotate-keys?|reset-db|force-sync|drop-all|sync-all)\b"""
    r""")"""
)

RE_RFC1918_IP = re.compile(
    r"""\b(?:10\.(?:\d{1,3}\.){2}\d{1,3}|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3})(?::\d{1,5})?\b"""
)

RE_INTERNAL_TLD = re.compile(
    r"""\.(?:internal|local|corp|lan|svc\.cluster\.local)(?::\d{1,5})?\b""",
    re.IGNORECASE,
)

RE_HOST_PREFIX = re.compile(
    r"""(?:https?://)?[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*$""",
    re.IGNORECASE,
)

RE_LOCALHOST_PORT = re.compile(
    r"""(?:localhost|127\.0\.0\.1):\d{2,5}\b""",
    re.IGNORECASE,
)

RE_INTERNAL_URI = re.compile(
    r"""(?:postgres|postgresql|redis|mongodb|amqp)://[^\s"'`<>]+""",
    re.IGNORECASE,
)

RE_SOURCEMAP_URL = re.compile(
    r"""(?://#|/\*#)\s*sourceMappingURL\s*=\s*([^\s*]+)"""
)

RE_NAMED_SECRET = re.compile(
    r"""\b(?P<key>api[_-]?key|secret[_-]?key|client[_-]?secret|private[_-]?key|auth[_-]?token|access[_-]?token|signing[_-]?key|bearer[_-]?token|webhook[_-]?secret|supabase[_-]?(?:anon[_-]?)?key|encryption[_-]?key|master[_-]?key|jwt[_-]?secret|session[_-]?secret|sentry[_-]?dsn)\b\s*[:=]\s*(?P<q>["'`])(?P<val>[^"'`\s]{16,160})(?P=q)""",
    re.IGNORECASE,
)

RE_PREFIXED_TOKEN_ANCHOR = re.compile(
    r"""_(?:live|test|prod|secret|tok|key)_[A-Za-z0-9_-]{16,80}\b"""
)

RE_TOKEN_PREFIX_LEFT = re.compile(r"\b([A-Za-z]{2,10})$")

RE_JWT = re.compile(
    r"""\b(?P<val>eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,})\b"""
)

RE_AWS_KEY = re.compile(r"\b(?P<val>(?:AKIA|ASIA)[0-9A-Z]{16})\b")
RE_GCP_API_KEY = re.compile(r"\b(?P<val>AIza[0-9A-Za-z_-]{35})\b")
RE_GITHUB_TOKEN = re.compile(
    r"\b(?P<val>(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{22,}))\b"
)
RE_SLACK_TOKEN = re.compile(r"\b(?P<val>xox[baprs]-[0-9A-Za-z-]{10,})\b")
RE_STRIPE_KEY = re.compile(r"\b(?P<val>(?:sk|rk)_(?:live|test)_[0-9A-Za-z]{16,})\b")
RE_PEM_PRIVATE_KEY = re.compile(
    r"(?P<val>-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----(?:\\n|\r?\n)?[A-Za-z0-9+/=]{0,48})"
)

PLACEHOLDER_SUBSTRINGS = (
    "placeholder",
    "changeme",
    "change_me",
    "change-me",
    "your_api",
    "your-api",
    "your_key",
    "your-key",
    "your_secret",
    "your-secret",
    "example",
    "dummy",
    "replace_me",
    "replace-me",
    "insert_here",
    "not_set",
    "not-set",
    "xxxxxx",
    "00000000",
    "12345678",
)


# --- Helper Functions ---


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
    Parse Vite hashed asset filenames, prioritizing Rollup/Vite's 8-char base64url
    content hash (which may contain '-' or '_', e.g. 'Alerts-Cc3G-jA-.js', 'Panel-Ce-S_Yqq.js')
    and falling back to 6-16 char alphanumeric/underscore build hashes.
    """
    for pattern in (RE_VITE_ASSET_HASH8, RE_VITE_ASSET_HASH_FALLBACK):
        match = pattern.match(filename)
        if not match:
            continue
        build_hash = match.group("hash")
        # Avoid misclassifying plain kebab-case words (e.g. api-client.js, my-app-settings.js)
        if not any(ch.isdigit() or ch.isupper() for ch in build_hash):
            continue
        return {
            "base": match.group("base"),
            "build_hash": build_hash,
            "ext": match.group("ext"),
        }
    return None


def collect_target_files(target: Path) -> tuple[list[Path], list[Path]]:
    """
    Collect scannable source/build files and any .map files under target.
    Returns (scannable_files, map_files), both deterministically sorted.
    """
    if not target.exists():
        raise FileNotFoundError(f"Target not found: {target}")

    if target.is_file():
        ext = target.suffix.lower()
        if ext == ".map":
            return [], [target]
        if ext in SCANNABLE_EXTENSIONS:
            return [target], []
        return [], []

    scannable: list[Path] = []
    map_files: list[Path] = []
    for path in sorted(target.rglob("*")):
        if not path.is_file():
            continue
        ext = path.suffix.lower()
        if ext == ".map":
            map_files.append(path)
        elif ext in SCANNABLE_EXTENSIONS:
            scannable.append(path)
    return scannable, map_files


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
    """Infer HTTP methods near an API endpoint string literal."""
    methods: set[str] = set()

    before = text[max(0, start - 60) : start]
    after = text[end : min(len(text), end + 120)]

    m_client = RE_HTTP_METHOD_CLIENT.search(before)
    if m_client:
        methods.add(m_client.group(1).upper())

    m_arg = RE_HTTP_METHOD_ARG.search(after)
    if m_arg:
        methods.add(m_arg.group(1).upper())

    # Look for method:"POST" in the same statement/call (before next semicolon/newline)
    statement_after = re.split(r"[;\n]", after, maxsplit=1)[0]
    for m_prop in RE_HTTP_METHOD_PROP.finditer(statement_after):
        methods.add(m_prop.group(1).upper())

    return methods


# --- The 7 Core Extractors ---


def _is_valid_relative_endpoint(
    norm_path: str,
    has_base_var: bool,
    has_http_method: bool,
    has_query_params: bool,
    before: str,
    after: str,
) -> bool:
    """Validate relative multi-segment REST paths while filtering static assets & MIME noise."""
    if not norm_path.startswith("/") or norm_path.startswith("//"):
        return False
    if RE_STATIC_FILE_EXT.search(norm_path):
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
        # Single-segment path only qualifies when anchored to a base-URL template + HTTP/query signal
        return has_base_var and (has_http_method or has_query_params)

    for seg in segs[1:]:
        if seg == "{param}":
            continue
        if seg.startswith(":") and len(seg) >= 2:
            continue
        if not re.match(r"^[A-Za-z0-9_.-]{2,48}$", seg):
            return False

    # Avoid duplicating frontend routes or route-to-role map keys unless clearly used as an HTTP call
    if not has_base_var and not has_http_method:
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


def extract_api_surface(text: str) -> dict[str, Any]:
    """Extractor 1: API endpoints (explicit, HTTP-context full URLs, and relative REST paths)."""
    endpoints: dict[str, dict[str, set[str]]] = {}

    for match in RE_API_CANDIDATE.finditer(text):
        raw = (match.group("dq") or match.group("sq") or match.group("bq") or "").strip()
        if not raw or " " in raw:
            continue

        has_base_var = raw.startswith("${")
        val_path = RE_TEMPLATE_EXPR.sub("", raw, count=1) if has_base_var else raw
        is_explicit = bool(RE_API_PATH.match(val_path))

        if not is_explicit:
            methods = _infer_http_methods(text, match.start(), match.end())
            before = text[max(0, match.start() - 50) : match.start()]
            after = text[match.end() : min(len(text), match.end() + 20)]

            if val_path.startswith(("http://", "https://")):
                # Full URL without /api/ prefix: accept ONLY in explicit HTTP call context
                if _is_non_api_domain(val_path):
                    continue
                if not (methods or RE_HTTP_CALL_BEFORE.search(before)):
                    continue
                norm_path, q_params = _normalize_api_endpoint(val_path)
                if not _is_valid_relative_endpoint(
                    norm_path=norm_path,
                    has_base_var=True,
                    has_http_method=True,
                    has_query_params=bool(q_params),
                    before="",
                    after="",
                ):
                    continue
            else:
                norm_path, q_params = _normalize_api_endpoint(val_path)
                if not _is_valid_relative_endpoint(
                    norm_path=norm_path,
                    has_base_var=has_base_var,
                    has_http_method=bool(methods),
                    has_query_params=bool(q_params),
                    before=before,
                    after=after,
                ):
                    continue
        else:
            norm_path, q_params = _normalize_api_endpoint(val_path)
            methods = _infer_http_methods(text, match.start(), match.end())

        entry = endpoints.setdefault(
            norm_path, {"methods": set(), "query_params": set()}
        )
        entry["methods"].update(methods)
        entry["query_params"].update(q_params)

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
                has_query_params=bool(q_params),
                before="",
                after="",
            ):
                continue
            entry = endpoints.setdefault(
                norm_path, {"methods": set(), "query_params": set()}
            )
            entry["methods"].add(method)
            entry["query_params"].update(q_params)

    serialized = {
        path: {
            "methods": sorted(info["methods"]),
            "query_params": sorted(info["query_params"]),
        }
        for path, info in sorted(endpoints.items())
    }
    return serialized


def extract_vite_chunk_refs_raw(text: str) -> dict[str, list[str]]:
    """
    Extract raw (un-rewritten) __vite__mapDeps entries and hashed JS/CSS references,
    preserving leading './', '../', custom assetsDir, and full URLs for accurate urljoin resolution.
    """
    map_deps: set[str] = set()
    raw_refs: set[str] = set()

    for m in RE_VITE_MAP_DEPS.finditer(text):
        body = m.group(1)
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


def extract_routes(text: str) -> dict[str, list[str]]:
    """Extractor 3: Frontend SPA routes (including backtick template routes) and internal tagging."""
    all_routes: set[str] = set()
    if "/" not in text:
        return {"all": [], "internal": []}

    active_patterns: list[re.Pattern[str]] = []
    if any(k in text for k in ("path", "to", "route", "redirectTo")):
        active_patterns.append(RE_ROUTE_KV)
    if any(k in text for k in ("navigate", "push", "replace")):
        active_patterns.append(RE_ROUTE_CALL)
    if "<Route" in text:
        active_patterns.append(RE_ROUTE_JSX)

    for pattern in active_patterns:
        for m in pattern.finditer(text):
            raw_route = (m.group("dq") or m.group("sq") or m.group("bq") or "").strip()
            if not raw_route.startswith("/"):
                continue
            route = RE_TEMPLATE_EXPR.sub("{param}", raw_route).split("?", 1)[0]
            route = re.sub(r"/{2,}", "/", route)
            if len(route) > 1 and route.endswith("/"):
                route = route[:-1]
            # Exclude API paths and static assets
            if RE_API_PATH.match(route):
                continue
            if route.startswith("/assets/") or RE_STATIC_FILE_EXT.search(route):
                continue
            all_routes.add(route)

    internal_routes: set[str] = set()
    for route in all_routes:
        segments = {seg.lower() for seg in route.strip("/").split("/") if seg}
        if segments & INTERNAL_ROUTE_SEGMENTS:
            internal_routes.add(route)

    return {
        "all": sorted(all_routes),
        "internal": sorted(internal_routes),
    }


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


def extract_rbac(text: str) -> dict[str, Any]:
    """Extractor 4: Minify-independent structural RBAC role names and permission/resource matrices."""
    lower_text = text.lower()
    present_roles = sorted(
        (r for r in KNOWN_ROLES if r in lower_text), key=len, reverse=True
    )
    if not present_roles:
        return {"roles": [], "privileged_roles": [], "permission_matrix": {}}

    roles: set[str] = set()
    permission_matrix: dict[str, set[str]] = {}
    seen_arrays: set[tuple[int, int]] = set()

    present_alt = "|".join(re.escape(r) for r in present_roles)
    re_map_entry = re.compile(
        rf"""\b(?P<role>{present_alt})["'`]?\s*:\s*\[(?P<perms>[^\[\]]{{0,300}})\]""",
        re.IGNORECASE,
    )
    re_role_lit = re.compile(
        rf"""["'`](?P<role>{present_alt})["'`]""",
        re.IGNORECASE,
    )

    # 1. Explicit role -> permissions matrix: { superadmin: ["*", "users:write"] }
    #    Require actual permission tokens so UI maps like { editor: ["bold"], owner: [], root: [] }
    #    cannot bypass 2-tier RBAC protection.
    for m in re_map_entry.finditer(text):
        role = m.group("role").lower()
        perms_raw = m.group("perms")
        perms = {p.group(1) for p in RE_PERMISSION_STR.finditer(perms_raw)}
        if perms:
            roles.add(role)
            permission_matrix.setdefault(role, set()).update(perms)

    # 2. Fast role-literal anchored structural checks with 2-tier confidence
    #    Ambiguous UI words (editor, viewer, owner, staff, member, operator, analyst)
    #    require explicit role context or same-statement / same-switch co-occurrence
    #    with a high-signal role (never bleeding across unrelated function blocks).
    present_high_signal = [r for r in present_roles if r in HIGH_SIGNAL_ROLES]
    high_signal_re = (
        re.compile(
            rf"""["'`](?:{"|".join(re.escape(r) for r in present_high_signal)})["'`]""",
            re.IGNORECASE,
        )
        if present_high_signal
        else None
    )

    def _bounded_window(pos_start: int, pos_end: int, stop_chars: str, radius: int = 120) -> str:
        l_bound = max(0, pos_start - radius)
        l_pos = pos_start
        while l_pos > l_bound and text[l_pos - 1] not in stop_chars:
            l_pos -= 1
        r_bound = min(len(text), pos_end + radius)
        r_pos = pos_end
        while r_pos < r_bound and text[r_pos] not in stop_chars:
            r_pos += 1
        return text[l_pos:r_pos]

    def _ambiguous_role_allowed(
        match_start: int, match_end: int, before_s: str, *, is_switch_case: bool = False
    ) -> bool:
        if RE_EXPLICIT_ROLE_BEFORE.search(before_s):
            return True
        if high_signal_re is None:
            return False
        stops = "{}" if is_switch_case else "{};\n"
        local_ctx = _bounded_window(match_start, match_end, stops, radius=120)
        return bool(high_signal_re.search(local_ctx))

    for m in re_role_lit.finditer(text):
        if text[m.start()] != text[m.end() - 1]:
            continue
        role = m.group("role").lower()
        is_ambiguous = role in AMBIGUOUS_ROLES
        before = text[max(0, m.start() - 60) : m.start()]
        after = text[m.end() : min(len(text), m.end() + 60)]

        # 2a. Any-variable comparison: e === 'admin' || e === 'tenant', 'admin' !== t
        if RE_ROLE_CMP_BEFORE.search(before) or RE_ROLE_CMP_AFTER.search(after):
            if role not in roles and (
                not is_ambiguous or _ambiguous_role_allowed(m.start(), m.end(), before)
            ):
                roles.add(role)
            continue

        # 2b. Switch case: case 'admin': or minified case"viewer":
        if RE_ROLE_CASE_BEFORE.search(before) and after.lstrip().startswith(":"):
            if role not in roles and (
                not is_ambiguous
                or _ambiguous_role_allowed(
                    m.start(), m.end(), before, is_switch_case=True
                )
            ):
                roles.add(role)
            continue

        # 2c. Membership check call: _s.has('admin'), t.includes(`tenant`), hasRole("admin")
        if RE_ROLE_CALL_BEFORE.search(before):
            if role not in roles and (
                not is_ambiguous or _ambiguous_role_allowed(m.start(), m.end(), before)
            ):
                roles.add(role)
            continue

        # 2d. Structural role array or resource->roles map:
        #     var _r = { "settings": ["admin"] }, new Set(["admin", "tenant"]), ["admin"].includes(e)
        bounds = _find_enclosing_brackets(text, m.start(), m.end())
        if bounds and bounds not in seen_arrays:
            seen_arrays.add(bounds)
            l_idx, r_idx = bounds
            items = _iter_simple_quoted(text[l_idx + 1 : r_idx])
            if not items or len(items) > 30:
                continue
            if not all(re.match(r"^[A-Za-z0-9_-]{2,28}$", it) for it in items):
                continue
            matched_roles = [it.lower() for it in items if it.lower() in KNOWN_ROLES]
            if not matched_roles or (len(matched_roles) * 2) < len(items):
                continue

            pre_arr = text[max(0, l_idx - 80) : l_idx]
            has_high_signal = any(r in HIGH_SIGNAL_ROLES for r in matched_roles)
            key_m = RE_RESOURCE_KEY_BEFORE.search(pre_arr)
            key_name = (
                (key_m.group("qkey") or key_m.group("ikey") or "").strip()
                if key_m
                else ""
            )
            explicit_role_arr = key_name.lower() in ROLE_PROP_SKIP_KEYS
            if not has_high_signal and not explicit_role_arr:
                continue

            roles.update(matched_roles)

            if key_name and key_name.lower() not in ROLE_PROP_SKIP_KEYS:
                for r_name in matched_roles:
                    permission_matrix.setdefault(r_name, set()).add(
                        f"resource:{key_name}"
                    )

    privileged = sorted(r for r in roles if r in PRIVILEGED_ROLES)

    return {
        "roles": sorted(roles),
        "privileged_roles": privileged,
        "permission_matrix": {
            role: sorted(perms) for role, perms in sorted(permission_matrix.items())
        },
    }


def _looks_like_feature_flag_set(items: list[str]) -> bool:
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

    for it in items:
        low = it.lower()
        if low.startswith(("ff_", "ff-", "feat_", "feat-", "flag_", "flag-", "vite_ff_")):
            return True
        if "-" in low or "_" in low:
            parts = [p for p in re.split(r"[-_.]", low) if p]
            if len(parts) >= 2 and any(p in FLAG_KEYWORDS for p in parts):
                return True
        elif re.match(r"^(?:enable|disable|allow|beta|canary)[A-Z]", it):
            return True
    return False


def extract_feature_flags(text: str) -> list[str]:
    """Extractor 5: Feature flags from named blocks, helpers, minified bool maps, and Set([...])."""
    flags: set[str] = set()

    if any(k in text for k in ("featureFlags", "FEATURE_FLAGS", "feature_flags")):
        for m in RE_FEATURE_FLAG_BLOCK.finditer(text):
            block = m.group(1)
            for km in RE_FEATURE_FLAG_KEY.finditer(block):
                key = (km.group(1) or km.group(2) or "").strip()
                if key:
                    flags.add(key)

    if "Feature" in text:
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
                if key:
                    flags.add(key)

    # Minify-independent Set-based module/feature flags: new Set(["admin-keys", "bulk-export"])
    if "Set(" in text:
        for m in RE_NEW_SET_ARRAY.finditer(text):
            items = _iter_simple_quoted(m.group(1))
            if _looks_like_feature_flag_set(items):
                flags.update(items)

    return sorted(flags)


def _is_inside_quoted_literal(text: str, start: int, end: int, radius: int = 120) -> bool:
    """
    Verify [start, end) sits inside an actual opening/closing JS string literal
    without relying on fragile quote-parity counting across single-line minified bundles.
    """
    text_len = len(text)
    left_limit = max(0, start - radius)
    open_quote = ""

    p = start - 1
    while p >= left_limit:
        ch = text[p]
        if ch in ("\n", "\r", "{", "}"):
            return False
        if ch in ('"', "'", "`"):
            # Skip escaped quotes
            if p > 0 and text[p - 1] == "\\":
                p -= 1
                continue
            # Skip English apostrophes inside double-quoted/backtick strings (e.g. "it's")
            if ch == "'" and p > 0 and text[p - 1].isalnum():
                p -= 1
                continue
            # If immediately followed by a JS code delimiter, this quote CLOSED a previous string
            next_ch = text[p + 1] if p + 1 < text_len else ""
            if next_ch in (";", ",", ")", "]", "}"):
                return False
            # Verify opening quote sits after a plausible JS expression/delimiter character
            prev_ch = text[p - 1] if p > 0 else ""
            if prev_ch and prev_ch.isalnum():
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


def extract_infra_leaks(text: str) -> dict[str, list[str]]:
    """Extractor 6: Internal SQL/DB commands, CLI/ops commands, and RFC1918/internal hosts."""
    sql_db: set[str] = set()
    cli_ops: set[str] = set()
    internal_net: set[str] = set()
    lower_text = text.lower()

    if any(k in text for k in ("REVOKE ", "GRANT ", "DROP TABLE", "ALTER ROLE", "CREATE USER")):
        for m in RE_SQL_LEAK.finditer(text):
            sql_db.add(" ".join(m.group(0).split()))

    if any(
        k in text
        for k in (
            "kubectl",
            "helm ",
            "docker exec",
            "psql ",
            "pg_dump",
            "systemctl",
            "--yenile",
            "--rotate-key",
            "--reset-db",
            "--force-sync",
            "--drop-all",
            "--sync-all",
        )
    ):
        for m in RE_CLI_LEAK.finditer(text):
            cli_ops.add(" ".join(m.group(0).split()))

    if any(k in text for k in ("10.", "172.", "192.168.")):
        for m in RE_RFC1918_IP.finditer(text):
            candidate = m.group(0)
            if is_valid_ipv4(candidate):
                internal_net.add(candidate)

    # Suffix-anchored internal host extraction restricted to URL/quoted string context
    # (prevents false positives on JS property access like e.internal, t.local, dayjs.local())
    if any(tld in lower_text for tld in (".internal", ".local", ".corp", ".lan")):
        text_len = len(text)
        for m in RE_INTERNAL_TLD.finditer(text):
            end_pos = m.end()
            after_ch = text[end_pos] if end_pos < text_len else ""
            # Reject method calls (dayjs.local()) and deeper JS property chains (e.internal.foo)
            if after_ch in ("(", "."):
                continue

            # Fast O(host_len) backward scan instead of regex slice on thousands of JS property hits
            idx = m.start()
            limit = max(0, idx - 120)
            while idx > limit and (text[idx - 1].isalnum() or text[idx - 1] in "-."):
                idx -= 1
            if idx == m.start():
                continue

            # Check optional http:// or https:// scheme right before hostname
            scheme_start = idx
            if idx >= 8 and text[idx - 8 : idx].lower() == "https://":
                scheme_start = idx - 8
            elif idx >= 7 and text[idx - 7 : idx].lower() == "http://":
                scheme_start = idx - 7

            if scheme_start < idx:
                internal_net.add(text[scheme_start:end_pos])
                continue

            # Bare hostname without http(s):// must sit inside a string literal and not be a 1-char minified var
            prefix = text[idx : m.start()]
            first_label = prefix.split(".", 1)[0]
            has_port = ":" in m.group(0)
            if len(first_label) < 2 and not has_port:
                continue

            char_before = text[idx - 1] if idx > 0 else ""
            if char_before in ('"', "'", "`"):
                if after_ch in ('"', "'", "`", "/", "?", "#", " ", "\t", ",", ";", ""):
                    internal_net.add(text[idx:end_pos])
            elif char_before in ("@", " ", "\t", "/", "=", ","):
                if _is_inside_quoted_literal(text, idx, end_pos):
                    internal_net.add(text[idx:end_pos])

    if "localhost:" in lower_text or "127.0.0.1:" in text:
        for m in RE_LOCALHOST_PORT.finditer(text):
            left_scheme = text[max(0, m.start() - 8) : m.start()]
            scheme = ""
            if left_scheme.lower().endswith("https://"):
                scheme = left_scheme[-8:]
            elif left_scheme.lower().endswith("http://"):
                scheme = left_scheme[-7:]
            internal_net.add(scheme + m.group(0))

    if "://" in text and any(
        proto in lower_text for proto in ("postgres://", "postgresql://", "redis://", "mongodb://", "amqp://")
    ):
        for m in RE_INTERNAL_URI.finditer(text):
            internal_net.add(m.group(0))

    return {
        "sql_db": sorted(sql_db),
        "cli_ops": sorted(cli_ops),
        "internal_net": sorted(internal_net),
    }


def _is_placeholder_secret(val: str) -> bool:
    """Filter obvious placeholder strings and plain lowercase snake/kebab English phrases."""
    low = val.lower()
    if any(tok in low for tok in PLACEHOLDER_SUBSTRINGS):
        return True
    # Plain lowercase snake_case/kebab-case phrase with no digits/uppercase (e.g. "my_dev_secret_value")
    if (
        ("_" in val or "-" in val)
        and not any(ch.isdigit() or ch.isupper() for ch in val)
        and re.match(r"^[a-z_-]+$", val)
    ):
        return True
    return False


def extract_sourcemaps_and_secrets(text: str, rel_path: str) -> dict[str, list[dict[str, Any]]]:
    """Extractor 7: sourceMappingURL directives and high-signal / high-entropy secret candidates."""
    source_maps: list[dict[str, Any]] = []
    secrets: list[dict[str, Any]] = []
    seen_secret_hashes: set[str] = set()

    if "sourceMappingURL" in text:
        for m in RE_SOURCEMAP_URL.finditer(text):
            target_map = m.group(1).strip()
            source_maps.append({"file": rel_path, "source_map": target_map, "kind": "directive"})

    structured_kinds = {
        "jwt",
        "aws_key",
        "gcp_api_key",
        "github_token",
        "slack_token",
        "stripe_key",
        "pem_private_key",
    }

    def _record_secret(kind: str, raw_val: str, key_name: str | None = None) -> None:
        if kind != "pem_private_key" and raw_val.startswith(("http://", "https://", "/")):
            # Allow Sentry DSN URLs only when explicitly paired with a dsn key and credentials
            if not (key_name and "dsn" in key_name.lower() and "@" in raw_val):
                return
        ent = round(shannon_entropy(raw_val), 2)
        if kind not in structured_kinds:
            if _is_placeholder_secret(raw_val):
                return
            min_ent = 4.0 if kind == "named_secret" else 3.8
            if ent < min_ent:
                return
        digest = sha256_bytes(raw_val.encode("utf-8"))[:16]
        if digest in seen_secret_hashes:
            return
        seen_secret_hashes.add(digest)
        entry: dict[str, Any] = {
            "file": rel_path,
            "kind": kind,
            "preview": mask_secret(raw_val),
            "length": len(raw_val),
            "entropy": ent,
            "fingerprint": digest,
        }
        if key_name:
            entry["key"] = key_name
        secrets.append(entry)

    # High-signal provider secret formats (literal-anchored, zero backtracking)
    if "AKIA" in text or "ASIA" in text:
        for m in RE_AWS_KEY.finditer(text):
            _record_secret("aws_key", m.group("val"))

    if "AIza" in text:
        for m in RE_GCP_API_KEY.finditer(text):
            _record_secret("gcp_api_key", m.group("val"))

    if any(k in text for k in ("ghp_", "gho_", "ghu_", "ghs_", "ghr_", "github_pat_")):
        for m in RE_GITHUB_TOKEN.finditer(text):
            _record_secret("github_token", m.group("val"))

    if "xox" in text:
        for m in RE_SLACK_TOKEN.finditer(text):
            _record_secret("slack_token", m.group("val"))

    if any(k in text for k in ("sk_live_", "sk_test_", "rk_live_", "rk_test_")):
        for m in RE_STRIPE_KEY.finditer(text):
            _record_secret("stripe_key", m.group("val"))

    if "PRIVATE KEY-----" in text:
        for m in RE_PEM_PRIVATE_KEY.finditer(text):
            _record_secret("pem_private_key", m.group("val"))

    lower_text = text.lower()
    if any(
        k in lower_text
        for k in (
            "apikey",
            "api_key",
            "api-key",
            "secret",
            "privatekey",
            "private_key",
            "private-key",
            "authtoken",
            "auth_token",
            "auth-token",
            "accesstoken",
            "access_token",
            "access-token",
            "signingkey",
            "signing_key",
            "signing-key",
            "bearertoken",
            "bearer_token",
            "bearer-token",
            "supabase",
            "encryption",
            "masterkey",
            "master_key",
            "master-key",
            "sentry_dsn",
            "sentry-dsn",
            "sentrydsn",
        )
    ):
        for m in RE_NAMED_SECRET.finditer(text):
            _record_secret("named_secret", m.group("val"), key_name=m.group("key"))

    if any(k in text for k in ("_live_", "_test_", "_prod_", "_secret_", "_tok_", "_key_")):
        for m in RE_PREFIXED_TOKEN_ANCHOR.finditer(text):
            left_slice = text[max(0, m.start() - 12) : m.start()]
            pm = RE_TOKEN_PREFIX_LEFT.search(left_slice)
            if pm:
                _record_secret("prefixed_token", pm.group(1) + m.group(0))

    if "eyJ" in text:
        for m in RE_JWT.finditer(text):
            _record_secret("jwt", m.group("val"))

    secrets.sort(key=lambda x: (x["file"], x["kind"], x["fingerprint"]))
    return {
        "source_maps": source_maps,
        "secrets": secrets,
    }


# --- Risk Scoring & Remediation ---


def calculate_risk_score(findings: dict[str, Any]) -> dict[str, Any]:
    """
    Calculate weighted 0-100 OPSEC risk score and Blue Team recommendations.
    Categories (max 100):
      - Pre-auth API endpoint density: 25
      - Privileged roles / RBAC map: 20
      - Feature flags & internal/stub routes: 15
      - Internal infra / CLI / DB leaks: 15
      - Source maps (.map) or high-entropy secrets: 25
    """
    breakdown: list[dict[str, Any]] = []
    recommendations: list[str] = []

    # 1. API endpoint density (max 25)
    api_count = len(findings["api_endpoints"])
    if api_count == 0:
        api_score = 0
    elif api_count <= 10:
        api_score = 8
    elif api_count <= 50:
        api_score = 16
    else:
        api_score = 25
    breakdown.append(
        {
            "category": "Pre-auth API endpoint density",
            "score": api_score,
            "max": 25,
            "detail": f"{api_count} unique API endpoint(s) detected",
        }
    )
    if api_score > 0:
        recommendations.append(
            "Split the minimal login shell from the main SPA bundle and gate authenticated assets behind Nginx auth_request or a session wall."
        )

    # 2. Privileged roles & RBAC map (max 20)
    rbac = findings["rbac"]
    priv_count = len(rbac["privileged_roles"])
    role_count = len(rbac["roles"])
    has_matrix = bool(rbac["permission_matrix"])
    if priv_count > 0 and (has_matrix or role_count >= 3):
        rbac_score = 20
    elif priv_count > 0:
        rbac_score = 14
    elif role_count > 0:
        rbac_score = 8
    else:
        rbac_score = 0
    breakdown.append(
        {
            "category": "Privileged roles & RBAC matrix",
            "score": rbac_score,
            "max": 20,
            "detail": f"{role_count} role(s) ({priv_count} privileged), permission matrix: {'yes' if has_matrix else 'no'}",
        }
    )
    if rbac_score > 0:
        recommendations.append(
            "Do not embed full RBAC permission matrices or privileged role lists in pre-auth bundles; return only the active user's permissions post-login."
        )

    # 3. Feature flags & internal/stub routes (max 15)
    ff_count = len(findings["feature_flags"])
    internal_route_count = len(findings["routes"]["internal"])
    ff_score = (8 if ff_count > 0 else 0) + (7 if internal_route_count > 0 else 0)
    breakdown.append(
        {
            "category": "Feature flags & internal/stub routes",
            "score": ff_score,
            "max": 15,
            "detail": f"{ff_count} feature flag(s), {internal_route_count} internal/privileged route(s)",
        }
    )
    if ff_score > 0:
        recommendations.append(
            "Evaluate feature flags server-side and isolate admin/internal modules into gated chunks unreachable before authentication."
        )

    # 4. Internal infra / CLI / DB leaks (max 15)
    infra = findings["infra_leaks"]
    subtypes_hit = sum(
        1 for key in ("sql_db", "cli_ops", "internal_net") if infra[key]
    )
    total_infra = sum(len(infra[key]) for key in ("sql_db", "cli_ops", "internal_net"))
    if subtypes_hit == 0:
        infra_score = 0
    elif subtypes_hit >= 3 or total_infra >= 4:
        infra_score = 15
    elif subtypes_hit == 2:
        infra_score = 12
    else:
        infra_score = 8
    breakdown.append(
        {
            "category": "Internal infra / CLI / DB string leaks",
            "score": infra_score,
            "max": 15,
            "detail": (
                f"SQL/DB: {len(infra['sql_db'])}, CLI: {len(infra['cli_ops'])}, "
                f"Internal net: {len(infra['internal_net'])}"
            ),
        }
    )
    if infra_score > 0:
        recommendations.append(
            "Strip internal IP addresses, private hostnames, operational CLI commands, and SQL/DB strings from client-side bundles before build."
        )

    # 5. Source maps or high-entropy secrets (max 25)
    sm_count = len(findings["source_maps"])
    sec_count = len(findings["secrets"])
    sm_sec_score = min(25, (12 if sm_count > 0 else 0) + (18 if sec_count > 0 else 0))
    breakdown.append(
        {
            "category": "Source maps (.map) or high-entropy secrets",
            "score": sm_sec_score,
            "max": 25,
            "detail": f"{sm_count} source map indicator(s), {sec_count} high-entropy secret candidate(s)",
        }
    )
    if sm_count > 0:
        recommendations.append(
            "Set build.sourcemap: false (or hidden) in production builds and block .map files from being served publicly."
        )
    if sec_count > 0:
        recommendations.append(
            "Rotate any high-entropy keys or tokens exposed in frontend bundles and proxy privileged API calls through the backend."
        )

    total_score = min(100, sum(item["score"] for item in breakdown))
    if total_score <= 24:
        band = "Low"
    elif total_score <= 49:
        band = "Medium"
    elif total_score <= 74:
        band = "High"
    else:
        band = "Critical (Pre-Auth OPSEC)"

    return {
        "score": total_score,
        "max_score": 100,
        "band": band,
        "breakdown": breakdown,
        "recommendations": recommendations,
    }


# --- Scan Orchestrator ---


def scan_target(target_path: Path) -> dict[str, Any]:
    """Run all 7 extractors across a local file or dist/ directory."""
    started = time.perf_counter()
    target = target_path.resolve()
    base_dir = target if target.is_dir() else target.parent

    scannable_files, map_files = collect_target_files(target)

    files_meta: list[dict[str, Any]] = []
    api_merged: dict[str, dict[str, set[str]]] = {}
    vite_map_deps: set[str] = set()
    vite_asset_refs: set[str] = set()
    routes_all: set[str] = set()
    routes_internal: set[str] = set()
    roles_all: set[str] = set()
    roles_priv: set[str] = set()
    perm_matrix: dict[str, set[str]] = {}
    feature_flags: set[str] = set()
    infra_sql: set[str] = set()
    infra_cli: set[str] = set()
    infra_net: set[str] = set()
    source_maps: list[dict[str, Any]] = []
    secrets: list[dict[str, Any]] = []
    seen_secret_fps: set[str] = set()

    for mf in map_files:
        rel = mf.relative_to(base_dir).as_posix()
        raw = mf.read_bytes()
        files_meta.append(
            {
                "path": rel,
                "size_bytes": len(raw),
                "sha256": sha256_bytes(raw),
                "vite_asset": None,
            }
        )
        source_maps.append({"file": rel, "source_map": rel, "kind": "file"})

    for fpath in scannable_files:
        rel = fpath.relative_to(base_dir).as_posix()
        raw = fpath.read_bytes()
        text = raw.decode("utf-8", errors="replace")
        ext = fpath.suffix.lower()

        files_meta.append(
            {
                "path": rel,
                "size_bytes": len(raw),
                "sha256": sha256_bytes(raw),
                "vite_asset": parse_vite_asset_name(fpath.name),
            }
        )

        # 1. API surface (JS/TS/HTML)
        if ext != ".css":
            api_res = extract_api_surface(text)
            for ep, info in api_res.items():
                slot = api_merged.setdefault(
                    ep, {"methods": set(), "query_params": set()}
                )
                slot["methods"].update(info["methods"])
                slot["query_params"].update(info["query_params"])

        # 2. Vite chunks (all scannable)
        vite_res = extract_vite_chunks(text)
        vite_map_deps.update(vite_res["map_deps"])
        vite_asset_refs.update(vite_res["asset_refs"])

        # 3-6. Routes, RBAC, Feature flags, Infra leaks (skip CSS)
        if ext != ".css":
            rt_res = extract_routes(text)
            routes_all.update(rt_res["all"])
            routes_internal.update(rt_res["internal"])

            rbac_res = extract_rbac(text)
            roles_all.update(rbac_res["roles"])
            roles_priv.update(rbac_res["privileged_roles"])
            for role, perms in rbac_res["permission_matrix"].items():
                perm_matrix.setdefault(role, set()).update(perms)

            feature_flags.update(extract_feature_flags(text))

            infra_res = extract_infra_leaks(text)
            infra_sql.update(infra_res["sql_db"])
            infra_cli.update(infra_res["cli_ops"])
            infra_net.update(infra_res["internal_net"])

        # 7. Source maps & secrets (all scannable, including CSS sourceMappingURL)
        sm_sec = extract_sourcemaps_and_secrets(text, rel)
        source_maps.extend(sm_sec["source_maps"])
        for sec in sm_sec["secrets"]:
            if sec["fingerprint"] not in seen_secret_fps:
                seen_secret_fps.add(sec["fingerprint"])
                secrets.append(sec)

    files_meta.sort(key=lambda x: x["path"])
    source_maps.sort(key=lambda x: (x["file"], x["source_map"], x["kind"]))
    secrets.sort(key=lambda x: (x["file"], x["kind"], x["fingerprint"]))

    findings: dict[str, Any] = {
        "files": files_meta,
        "api_endpoints": {
            ep: {
                "methods": sorted(info["methods"]),
                "query_params": sorted(info["query_params"]),
            }
            for ep, info in sorted(api_merged.items())
        },
        "vite_chunks": {
            "map_deps": sorted(vite_map_deps),
            "asset_refs": sorted(vite_asset_refs),
        },
        "routes": {
            "all": sorted(routes_all),
            "internal": sorted(routes_internal),
        },
        "rbac": {
            "roles": sorted(roles_all),
            "privileged_roles": sorted(roles_priv),
            "permission_matrix": {
                r: sorted(p) for r, p in sorted(perm_matrix.items())
            },
        },
        "feature_flags": sorted(feature_flags),
        "infra_leaks": {
            "sql_db": sorted(infra_sql),
            "cli_ops": sorted(infra_cli),
            "internal_net": sorted(infra_net),
        },
        "source_maps": source_maps,
        "secrets": secrets,
    }

    risk = calculate_risk_score(findings)
    warnings: list[str] = []
    if not files_meta:
        supported = ", ".join(sorted(SCANNABLE_EXTENSIONS | {".map"}))
        warnings.append(
            f"WARNING: No supported SPA/build files found in '{target_path}' "
            f"(supported extensions: {supported}). Risk score 0/100 does not indicate a verified clean build."
        )

    elapsed_ms = round((time.perf_counter() - started) * 1000, 2)

    return {
        "tool": "preauth-lens",
        "version": VERSION,
        "mode": "scan",
        "target": str(target_path),
        "elapsed_ms": elapsed_ms,
        "warnings": warnings,
        "summary": {
            "files_scanned": len(files_meta),
            "api_endpoints": len(findings["api_endpoints"]),
            "vite_chunks": len(set(findings["vite_chunks"]["map_deps"]) | set(findings["vite_chunks"]["asset_refs"])),
            "routes": len(findings["routes"]["all"]),
            "internal_routes": len(findings["routes"]["internal"]),
            "roles": len(findings["rbac"]["roles"]),
            "privileged_roles": len(findings["rbac"]["privileged_roles"]),
            "feature_flags": len(findings["feature_flags"]),
            "infra_leaks": (
                len(findings["infra_leaks"]["sql_db"])
                + len(findings["infra_leaks"]["cli_ops"])
                + len(findings["infra_leaks"]["internal_net"])
            ),
            "source_maps": len(findings["source_maps"]),
            "secrets": len(findings["secrets"]),
        },
        "risk": risk,
        "findings": findings,
    }


# --- Terminal Output Formatter ---


def format_scan_terminal(result: dict[str, Any]) -> str:
    """Format scan results as a clean, readable terminal report."""
    lines: list[str] = []
    risk = result["risk"]
    f = result["findings"]
    s = result["summary"]

    lines.append("=" * 72)
    lines.append(f"preauth-lens v{result['version']} | SPA OPSEC Audit Report")
    lines.append("=" * 72)
    lines.append(f"Target      : {result['target']}")
    lines.append(f"Scanned     : {s['files_scanned']} file(s) ({result['elapsed_ms']} ms)")
    lines.append(f"OPSEC Score : {risk['score']}/{risk['max_score']}  [{risk['band']}]")
    lines.append("-" * 72)

    if result.get("warnings"):
        lines.append("[WARNING]")
        for warn in result["warnings"]:
            lines.append(f"  ! {warn}")
        lines.append("-" * 72)

    lines.append("[Score Breakdown]")
    for item in risk["breakdown"]:
        lines.append(
            f"  - {item['category']:<44} {item['score']:>2}/{item['max']:<2}  ({item['detail']})"
        )

    lines.append("")
    lines.append(f"[1. API Endpoints ({s['api_endpoints']})]")
    if f["api_endpoints"]:
        for ep, meta in f["api_endpoints"].items():
            m_str = ",".join(meta["methods"]) if meta["methods"] else "-"
            q_str = f" ?{','.join(meta['query_params'])}" if meta["query_params"] else ""
            lines.append(f"  - [{m_str:<10}] {ep}{q_str}")
    else:
        lines.append("  (None detected)")

    lines.append("")
    lines.append(f"[2. Vite Chunks & File Hashes ({s['files_scanned']} file(s))]")
    for fm in f["files"]:
        va = fm["vite_asset"]
        tag = f" [chunk:{va['base']} hash:{va['build_hash']}]" if va else ""
        lines.append(
            f"  - {fm['path']} ({fm['size_bytes']} B, sha256:{fm['sha256'][:12]}){tag}"
        )
    if f["vite_chunks"]["map_deps"]:
        lines.append("  __vite__mapDeps:")
        for dep in f["vite_chunks"]["map_deps"]:
            lines.append(f"    * {dep}")

    lines.append("")
    lines.append(
        f"[3. Frontend Routes ({s['routes']} total, {s['internal_routes']} internal/privileged)]"
    )
    if f["routes"]["all"]:
        internal_set = set(f["routes"]["internal"])
        for route in f["routes"]["all"]:
            mark = " [INTERNAL/PRIVILEGED]" if route in internal_set else ""
            lines.append(f"  - {route}{mark}")
    else:
        lines.append("  (None detected)")

    lines.append("")
    lines.append(
        f"[4. RBAC & Roles ({s['roles']} role(s), {s['privileged_roles']} privileged)]"
    )
    if f["rbac"]["roles"]:
        priv_set = set(f["rbac"]["privileged_roles"])
        role_tags = [
            f"{r}*" if r in priv_set else r for r in f["rbac"]["roles"]
        ]
        lines.append(f"  Roles: {', '.join(role_tags)} (* = privileged)")
        if f["rbac"]["permission_matrix"]:
            lines.append("  Permission Matrix:")
            for role, perms in f["rbac"]["permission_matrix"].items():
                lines.append(f"    * {role}: {', '.join(perms)}")
    else:
        lines.append("  (None detected)")

    lines.append("")
    lines.append(f"[5. Feature Flags ({s['feature_flags']})]")
    if f["feature_flags"]:
        lines.append("  " + ", ".join(f["feature_flags"]))
    else:
        lines.append("  (None detected)")

    lines.append("")
    lines.append(f"[6. Internal Infra / CLI / DB Leaks ({s['infra_leaks']})]")
    if s["infra_leaks"] > 0:
        for label, key in (
            ("SQL/DB", "sql_db"),
            ("CLI/Ops", "cli_ops"),
            ("Internal Net", "internal_net"),
        ):
            for entry in f["infra_leaks"][key]:
                lines.append(f"  - [{label}] {entry}")
    else:
        lines.append("  (None detected)")

    lines.append("")
    lines.append(
        f"[7. Source Maps ({s['source_maps']}) & High-Entropy Secrets ({s['secrets']})]"
    )
    if f["source_maps"]:
        for sm in f["source_maps"]:
            lines.append(
                f"  - [SourceMap:{sm['kind']}] {sm['file']} -> {sm['source_map']}"
            )
    if f["secrets"]:
        for sec in f["secrets"]:
            key_hint = f" key={sec['key']}" if sec.get("key") else ""
            lines.append(
                f"  - [Secret:{sec['kind']}] {sec['file']}{key_hint} "
                f"preview={sec['preview']} len={sec['length']} H={sec['entropy']}"
            )
    if not f["source_maps"] and not f["secrets"]:
        lines.append("  (None detected)")

    if risk["recommendations"]:
        lines.append("")
        lines.append("[Blue Team Remediation Checklist]")
        for idx, rec in enumerate(risk["recommendations"], start=1):
            lines.append(f"  {idx}. {rec}")

    lines.append("=" * 72)
    return "\n".join(lines)


# --- Semantic Diff Engine ---

JS_EXTENSIONS = {".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx"}
CSS_EXTENSIONS = {".css"}


def _logical_asset_key(rel_path: str) -> str:
    """
    Normalize Vite hashed asset paths to a stable logical key so hash rotation
    maps to 'changed' rather than 'removed + added'.
    Example: 'assets/index-A1B2C3D4.js' -> 'assets/index.js'
    """
    parts = rel_path.rsplit("/", 1)
    if len(parts) == 2:
        parent, name = parts
    else:
        parent, name = "", parts[0]

    parsed = parse_vite_asset_name(name)
    if not parsed:
        return rel_path
    logical_name = f"{parsed['base']}.{parsed['ext']}"
    return f"{parent}/{logical_name}" if parent else logical_name


def _logical_map_name(source_map: str) -> str:
    """Normalize hashed .map target names (e.g. index-A1B2C3D4.js.map -> index.js.map)."""
    if source_map.endswith(".map"):
        stem = source_map[:-4]
        return _logical_asset_key(stem) + ".map"
    return _logical_asset_key(source_map)


def _file_ext(path_str: str) -> str:
    return Path(path_str).suffix.lower()


def _index_files_by_logical_key(files_meta: list[dict[str, Any]]) -> dict[str, dict[str, Any]]:
    indexed: dict[str, dict[str, Any]] = {}
    for fm in files_meta:
        key = _logical_asset_key(fm["path"])
        if key in indexed:
            key = fm["path"]
        indexed[key] = fm
    return indexed


def _diff_chunks_and_files(
    old_files: list[dict[str, Any]],
    new_files: list[dict[str, Any]],
    single_file_pair: bool,
) -> dict[str, list[dict[str, Any]]]:
    added: list[dict[str, Any]] = []
    removed: list[dict[str, Any]] = []
    changed: list[dict[str, Any]] = []
    unchanged: list[dict[str, Any]] = []

    if single_file_pair and len(old_files) == 1 and len(new_files) == 1:
        of = old_files[0]
        nf = new_files[0]
        old_key = _logical_asset_key(of["path"])
        new_key = _logical_asset_key(nf["path"])
        logical = new_key if old_key == new_key else f"{of['path']} -> {nf['path']}"
        old_bh = of["vite_asset"]["build_hash"] if of.get("vite_asset") else None
        new_bh = nf["vite_asset"]["build_hash"] if nf.get("vite_asset") else None
        if of["sha256"] != nf["sha256"] or old_bh != new_bh:
            changed.append(
                {
                    "logical": logical,
                    "old_path": of["path"],
                    "new_path": nf["path"],
                    "ext": _file_ext(nf["path"]),
                    "old_build_hash": old_bh,
                    "new_build_hash": new_bh,
                    "old_sha256": of["sha256"],
                    "new_sha256": nf["sha256"],
                    "old_size_bytes": of["size_bytes"],
                    "new_size_bytes": nf["size_bytes"],
                    "size_delta": nf["size_bytes"] - of["size_bytes"],
                }
            )
        else:
            unchanged.append(
                {
                    "logical": logical,
                    "path": nf["path"],
                    "ext": _file_ext(nf["path"]),
                    "size_bytes": nf["size_bytes"],
                    "sha256": nf["sha256"],
                    "build_hash": new_bh,
                }
            )
        return {
            "added": added,
            "removed": removed,
            "changed": changed,
            "unchanged": unchanged,
        }

    old_map = _index_files_by_logical_key(old_files)
    new_map = _index_files_by_logical_key(new_files)

    for key in sorted(set(old_map) | set(new_map)):
        if key not in old_map:
            nf = new_map[key]
            added.append(
                {
                    "logical": key,
                    "path": nf["path"],
                    "ext": _file_ext(nf["path"]),
                    "size_bytes": nf["size_bytes"],
                    "sha256": nf["sha256"],
                    "build_hash": (
                        nf["vite_asset"]["build_hash"] if nf.get("vite_asset") else None
                    ),
                }
            )
        elif key not in new_map:
            of = old_map[key]
            removed.append(
                {
                    "logical": key,
                    "path": of["path"],
                    "ext": _file_ext(of["path"]),
                    "size_bytes": of["size_bytes"],
                    "sha256": of["sha256"],
                    "build_hash": (
                        of["vite_asset"]["build_hash"] if of.get("vite_asset") else None
                    ),
                }
            )
        else:
            of = old_map[key]
            nf = new_map[key]
            old_bh = of["vite_asset"]["build_hash"] if of.get("vite_asset") else None
            new_bh = nf["vite_asset"]["build_hash"] if nf.get("vite_asset") else None
            if of["sha256"] != nf["sha256"] or old_bh != new_bh:
                changed.append(
                    {
                        "logical": key,
                        "old_path": of["path"],
                        "new_path": nf["path"],
                        "ext": _file_ext(nf["path"]),
                        "old_build_hash": old_bh,
                        "new_build_hash": new_bh,
                        "old_sha256": of["sha256"],
                        "new_sha256": nf["sha256"],
                        "old_size_bytes": of["size_bytes"],
                        "new_size_bytes": nf["size_bytes"],
                        "size_delta": nf["size_bytes"] - of["size_bytes"],
                    }
                )
            else:
                unchanged.append(
                    {
                        "logical": key,
                        "path": nf["path"],
                        "ext": _file_ext(nf["path"]),
                        "size_bytes": nf["size_bytes"],
                        "sha256": nf["sha256"],
                        "build_hash": new_bh,
                    }
                )

    return {
        "added": added,
        "removed": removed,
        "changed": changed,
        "unchanged": unchanged,
    }


def _diff_map_deps(old_deps: list[str], new_deps: list[str]) -> dict[str, Any]:
    old_idx = {_logical_asset_key(d): d for d in old_deps}
    new_idx = {_logical_asset_key(d): d for d in new_deps}
    added: list[str] = []
    removed: list[str] = []
    changed: list[dict[str, str]] = []
    unchanged: list[str] = []

    for key in sorted(set(old_idx) | set(new_idx)):
        if key not in old_idx:
            added.append(new_idx[key])
        elif key not in new_idx:
            removed.append(old_idx[key])
        elif old_idx[key] != new_idx[key]:
            changed.append({"logical": key, "old": old_idx[key], "new": new_idx[key]})
        else:
            unchanged.append(new_idx[key])

    return {
        "added": added,
        "removed": removed,
        "changed": changed,
        "unchanged": unchanged,
    }


def build_deploy_summary(chunk_diff: dict[str, list[dict[str, Any]]]) -> str:
    """
    Generate an automatic human-readable deploy summary from file/chunk hash changes.
    Examples:
      - 'CSS unchanged, JS-only update + 1 new chunk added'
      - 'Full CSS + JS rebuild'
      - 'JS unchanged, CSS-only update'
      - 'No changes (all file and chunk hashes unchanged)'
    """
    counts = {
        "js": {"added": 0, "removed": 0, "changed": 0, "unchanged": 0},
        "css": {"added": 0, "removed": 0, "changed": 0, "unchanged": 0},
        "other": {"added": 0, "removed": 0, "changed": 0, "unchanged": 0},
    }

    for state in ("added", "removed", "changed", "unchanged"):
        for item in chunk_diff[state]:
            ext = item.get("ext", "")
            if ext in JS_EXTENSIONS:
                bucket = "js"
            elif ext in CSS_EXTENSIONS:
                bucket = "css"
            else:
                bucket = "other"
            counts[bucket][state] += 1

    js = counts["js"]
    css = counts["css"]
    other = counts["other"]

    js_total = sum(js.values())
    css_total = sum(css.values())
    js_touched = (js["changed"] + js["added"] + js["removed"]) > 0
    css_touched = (css["changed"] + css["added"] + css["removed"]) > 0
    other_touched = (other["changed"] + other["added"] + other["removed"]) > 0

    if not (js_touched or css_touched or other_touched):
        return "No changes (all file and chunk hashes unchanged)"

    chunks_added = js["added"] + css["added"]
    chunks_removed = js["removed"] + css["removed"]

    if css_touched and js_touched:
        base = "Full CSS + JS rebuild"
    elif css_total > 0 and not css_touched and js_touched:
        if js["changed"] > 0:
            base = "CSS unchanged, JS-only update"
        else:
            base = "CSS unchanged, JS chunk layout changed"
    elif js_total > 0 and not js_touched and css_touched:
        if css["changed"] > 0:
            base = "JS unchanged, CSS-only update"
        else:
            base = "JS unchanged, CSS chunk layout changed"
    elif js_touched and css_total == 0:
        if js["changed"] > 0:
            base = "JS bundle changed"
        else:
            base = "JS chunk layout changed"
    elif css_touched and js_total == 0:
        if css["changed"] > 0:
            base = "CSS bundle changed"
        else:
            base = "CSS chunk layout changed"
    else:
        return "JS and CSS unchanged, HTML/shell file only changed"

    extras: list[str] = []
    if chunks_added > 0:
        word = "chunk" if chunks_added == 1 else "chunks"
        extras.append(f"+ {chunks_added} new {word} added")
    if chunks_removed > 0:
        word = "chunk" if chunks_removed == 1 else "chunks"
        extras.append(f"- {chunks_removed} {word} removed")

    if extras:
        return f"{base} {' '.join(extras)}"
    return base


def _diff_sorted_lists(old_items: list[str], new_items: list[str]) -> dict[str, list[str]]:
    old_set = set(old_items)
    new_set = set(new_items)
    return {
        "added": sorted(new_set - old_set),
        "removed": sorted(old_set - new_set),
    }


def diff_targets(old_path: Path, new_path: Path) -> dict[str, Any]:
    """
    Compare two local build directories or JS/HTML files semantically.
    Ignores minified variable name mangling while reporting real API, chunk,
    route, RBAC, feature flag, infra leak, source map, and secret changes.
    """
    started = time.perf_counter()
    old_scan = scan_target(old_path)
    new_scan = scan_target(new_path)

    single_file_pair = old_path.resolve().is_file() and new_path.resolve().is_file()

    old_f = old_scan["findings"]
    new_f = new_scan["findings"]

    # 1. File / Vite chunk hash diff + automatic deploy summary
    chunks_diff = _diff_chunks_and_files(
        old_f["files"], new_f["files"], single_file_pair=single_file_pair
    )
    deploy_summary = build_deploy_summary(chunks_diff)
    map_deps_diff = _diff_map_deps(
        old_f["vite_chunks"]["map_deps"], new_f["vite_chunks"]["map_deps"]
    )

    # 2. API endpoints diff (added / removed / method or query-param changes)
    old_apis = old_f["api_endpoints"]
    new_apis = new_f["api_endpoints"]
    apis_added = {ep: new_apis[ep] for ep in sorted(set(new_apis) - set(old_apis))}
    apis_removed = {ep: old_apis[ep] for ep in sorted(set(old_apis) - set(new_apis))}
    apis_changed: dict[str, dict[str, list[str]]] = {}
    for ep in sorted(set(old_apis) & set(new_apis)):
        m_diff = _diff_sorted_lists(old_apis[ep]["methods"], new_apis[ep]["methods"])
        q_diff = _diff_sorted_lists(
            old_apis[ep]["query_params"], new_apis[ep]["query_params"]
        )
        if any(
            (m_diff["added"], m_diff["removed"], q_diff["added"], q_diff["removed"])
        ):
            apis_changed[ep] = {
                "methods_added": m_diff["added"],
                "methods_removed": m_diff["removed"],
                "query_params_added": q_diff["added"],
                "query_params_removed": q_diff["removed"],
            }

    # 3. Frontend routes diff
    routes_all_diff = _diff_sorted_lists(old_f["routes"]["all"], new_f["routes"]["all"])
    routes_int_diff = _diff_sorted_lists(
        old_f["routes"]["internal"], new_f["routes"]["internal"]
    )

    # 4. RBAC roles & permission matrix diff
    roles_diff = _diff_sorted_lists(old_f["rbac"]["roles"], new_f["rbac"]["roles"])
    priv_diff = _diff_sorted_lists(
        old_f["rbac"]["privileged_roles"], new_f["rbac"]["privileged_roles"]
    )
    old_pm = old_f["rbac"]["permission_matrix"]
    new_pm = new_f["rbac"]["permission_matrix"]
    pm_added = {r: new_pm[r] for r in sorted(set(new_pm) - set(old_pm))}
    pm_removed = {r: old_pm[r] for r in sorted(set(old_pm) - set(new_pm))}
    pm_changed: dict[str, dict[str, list[str]]] = {}
    for r in sorted(set(old_pm) & set(new_pm)):
        p_diff = _diff_sorted_lists(old_pm[r], new_pm[r])
        if p_diff["added"] or p_diff["removed"]:
            pm_changed[r] = p_diff

    # 5. Feature flags diff
    ff_diff = _diff_sorted_lists(old_f["feature_flags"], new_f["feature_flags"])

    # 6. Infra leaks diff
    infra_diff = {
        key: _diff_sorted_lists(old_f["infra_leaks"][key], new_f["infra_leaks"][key])
        for key in ("sql_db", "cli_ops", "internal_net")
    }

    # 7. Source maps & secrets semantic diff (immune to Vite chunk hash rotation)
    def _sm_key(item: dict[str, Any]) -> tuple[str, str, str]:
        file_key = (
            "<target>" if single_file_pair else _logical_asset_key(item["file"])
        )
        return (file_key, item["kind"], _logical_map_name(item["source_map"]))

    old_sm_idx = {_sm_key(sm): sm for sm in old_f["source_maps"]}
    new_sm_idx = {_sm_key(sm): sm for sm in new_f["source_maps"]}
    sm_added = [new_sm_idx[k] for k in sorted(set(new_sm_idx) - set(old_sm_idx))]
    sm_removed = [old_sm_idx[k] for k in sorted(set(old_sm_idx) - set(new_sm_idx))]

    def _sec_key(item: dict[str, Any]) -> tuple[str, str]:
        return (item["fingerprint"], item["kind"])

    old_sec_idx = {_sec_key(s): s for s in old_f["secrets"]}
    new_sec_idx = {_sec_key(s): s for s in new_f["secrets"]}
    sec_added = [new_sec_idx[k] for k in sorted(set(new_sec_idx) - set(old_sec_idx))]
    sec_removed = [old_sec_idx[k] for k in sorted(set(old_sec_idx) - set(new_sec_idx))]

    semantic_change_count = (
        len(apis_added)
        + len(apis_removed)
        + len(apis_changed)
        + len(routes_all_diff["added"])
        + len(routes_all_diff["removed"])
        + len(roles_diff["added"])
        + len(roles_diff["removed"])
        + len(pm_added)
        + len(pm_removed)
        + len(pm_changed)
        + len(ff_diff["added"])
        + len(ff_diff["removed"])
        + sum(len(infra_diff[k]["added"]) + len(infra_diff[k]["removed"]) for k in infra_diff)
        + len(sm_added)
        + len(sm_removed)
        + len(sec_added)
        + len(sec_removed)
    )

    old_risk = old_scan["risk"]
    new_risk = new_scan["risk"]
    warnings: list[str] = []
    if old_scan["summary"]["files_scanned"] == 0:
        warnings.append(
            f"WARNING: Baseline target '{old_path}' contains 0 supported SPA/build files."
        )
    if new_scan["summary"]["files_scanned"] == 0:
        warnings.append(
            f"WARNING: New target '{new_path}' contains 0 supported SPA/build files."
        )
    elapsed_ms = round((time.perf_counter() - started) * 1000, 2)

    return {
        "tool": "preauth-lens",
        "version": VERSION,
        "mode": "diff",
        "old_target": str(old_path),
        "new_target": str(new_path),
        "elapsed_ms": elapsed_ms,
        "warnings": warnings,
        "deploy_summary": deploy_summary,
        "risk": {
            "old_score": old_risk["score"],
            "new_score": new_risk["score"],
            "score_delta": new_risk["score"] - old_risk["score"],
            "old_band": old_risk["band"],
            "new_band": new_risk["band"],
        },
        "summary": {
            "semantic_change_count": semantic_change_count,
            "chunks_added": len(chunks_diff["added"]),
            "chunks_removed": len(chunks_diff["removed"]),
            "chunks_changed": len(chunks_diff["changed"]),
            "chunks_unchanged": len(chunks_diff["unchanged"]),
            "api_added": len(apis_added),
            "api_removed": len(apis_removed),
            "api_changed": len(apis_changed),
            "routes_added": len(routes_all_diff["added"]),
            "routes_removed": len(routes_all_diff["removed"]),
            "roles_added": len(roles_diff["added"]),
            "roles_removed": len(roles_diff["removed"]),
            "feature_flags_added": len(ff_diff["added"]),
            "feature_flags_removed": len(ff_diff["removed"]),
            "infra_leaks_added": sum(len(infra_diff[k]["added"]) for k in infra_diff),
            "infra_leaks_removed": sum(len(infra_diff[k]["removed"]) for k in infra_diff),
            "source_maps_added": len(sm_added),
            "source_maps_removed": len(sm_removed),
            "secrets_added": len(sec_added),
            "secrets_removed": len(sec_removed),
        },
        "diff": {
            "chunks": chunks_diff,
            "map_deps": map_deps_diff,
            "api_endpoints": {
                "added": apis_added,
                "removed": apis_removed,
                "changed": apis_changed,
            },
            "routes": {
                "added": routes_all_diff["added"],
                "removed": routes_all_diff["removed"],
                "internal_added": routes_int_diff["added"],
                "internal_removed": routes_int_diff["removed"],
            },
            "rbac": {
                "roles_added": roles_diff["added"],
                "roles_removed": roles_diff["removed"],
                "privileged_roles_added": priv_diff["added"],
                "privileged_roles_removed": priv_diff["removed"],
                "permission_matrix": {
                    "added": pm_added,
                    "removed": pm_removed,
                    "changed": pm_changed,
                },
            },
            "feature_flags": ff_diff,
            "infra_leaks": infra_diff,
            "source_maps": {"added": sm_added, "removed": sm_removed},
            "secrets": {"added": sec_added, "removed": sec_removed},
        },
    }


def format_diff_terminal(result: dict[str, Any]) -> str:
    """Format semantic diff results as a noise-free terminal report."""
    lines: list[str] = []
    d = result["diff"]
    s = result["summary"]
    r = result["risk"]

    delta_sign = "+" if r["score_delta"] > 0 else ""

    lines.append("=" * 72)
    lines.append(f"preauth-lens v{result['version']} | Semantic JS Diff Report")
    lines.append("=" * 72)
    lines.append(f"Old            : {result['old_target']}")
    lines.append(f"New            : {result['new_target']}")
    lines.append(f"Elapsed        : {result['elapsed_ms']} ms")
    lines.append(f"Deploy Summary : {result['deploy_summary']}")
    lines.append(
        f"OPSEC Score    : {r['old_score']} [{r['old_band']}] -> "
        f"{r['new_score']} [{r['new_band']}] (delta: {delta_sign}{r['score_delta']})"
    )
    lines.append(
        f"Semantic Diff  : {s['semantic_change_count']} change(s) "
        "(minified variable mangling filtered)"
    )
    lines.append("-" * 72)

    if result.get("warnings"):
        lines.append("[WARNING]")
        for warn in result["warnings"]:
            lines.append(f"  ! {warn}")
        lines.append("-" * 72)

    # 1. Chunks & file hashes
    ch = d["chunks"]
    lines.append(
        f"[1. File & Chunk Hash Diff] "
        f"(+{s['chunks_added']} / -{s['chunks_removed']} / ~{s['chunks_changed']} / ={s['chunks_unchanged']})"
    )
    for item in ch["added"]:
        bh = f" [hash:{item['build_hash']}]" if item["build_hash"] else ""
        lines.append(
            f"  + ADDED     {item['path']} ({item['size_bytes']} B, sha256:{item['sha256'][:12]}){bh}"
        )
    for item in ch["removed"]:
        bh = f" [hash:{item['build_hash']}]" if item["build_hash"] else ""
        lines.append(
            f"  - REMOVED   {item['path']} ({item['size_bytes']} B, sha256:{item['sha256'][:12]}){bh}"
        )
    for item in ch["changed"]:
        sd = item["size_delta"]
        sd_str = f"+{sd}" if sd > 0 else str(sd)
        if item["old_build_hash"] or item["new_build_hash"]:
            hash_info = f"hash:{item['old_build_hash']} -> {item['new_build_hash']}"
        else:
            hash_info = f"sha256:{item['old_sha256'][:12]} -> {item['new_sha256'][:12]}"
        lines.append(
            f"  ~ CHANGED   {item['logical']} ({hash_info}, size:{sd_str} B)"
        )
    for item in ch["unchanged"]:
        bh = f" [hash:{item['build_hash']}]" if item["build_hash"] else ""
        lines.append(f"  = UNCHANGED {item['path']}{bh}")

    md = d["map_deps"]
    if md["added"] or md["removed"] or md["changed"]:
        lines.append("  __vite__mapDeps diff:")
        for dep in md["added"]:
            lines.append(f"    + {dep}")
        for dep in md["removed"]:
            lines.append(f"    - {dep}")
        for dep in md["changed"]:
            lines.append(f"    ~ {dep['logical']}: {dep['old']} -> {dep['new']}")

    # 2. API endpoints
    api = d["api_endpoints"]
    lines.append("")
    lines.append(
        f"[2. API Endpoints] (+{s['api_added']} / -{s['api_removed']} / ~{s['api_changed']})"
    )
    if api["added"] or api["removed"] or api["changed"]:
        for ep, meta in api["added"].items():
            m_str = ",".join(meta["methods"]) if meta["methods"] else "-"
            q_str = f" ?{','.join(meta['query_params'])}" if meta["query_params"] else ""
            lines.append(f"  + [{m_str:<10}] {ep}{q_str}")
        for ep, meta in api["removed"].items():
            m_str = ",".join(meta["methods"]) if meta["methods"] else "-"
            q_str = f" ?{','.join(meta['query_params'])}" if meta["query_params"] else ""
            lines.append(f"  - [{m_str:<10}] {ep}{q_str}")
        for ep, chg in api["changed"].items():
            parts: list[str] = []
            if chg["methods_added"]:
                parts.append(f"+methods:{','.join(chg['methods_added'])}")
            if chg["methods_removed"]:
                parts.append(f"-methods:{','.join(chg['methods_removed'])}")
            if chg["query_params_added"]:
                parts.append(f"+params:{','.join(chg['query_params_added'])}")
            if chg["query_params_removed"]:
                parts.append(f"-params:{','.join(chg['query_params_removed'])}")
            lines.append(f"  ~ {ep} ({'; '.join(parts)})")
    else:
        lines.append("  (No changes)")

    # 3. Routes
    rt = d["routes"]
    lines.append("")
    lines.append(f"[3. Frontend Routes] (+{s['routes_added']} / -{s['routes_removed']})")
    if rt["added"] or rt["removed"]:
        int_add = set(rt["internal_added"])
        int_rem = set(rt["internal_removed"])
        for route in rt["added"]:
            mark = " [INTERNAL/PRIVILEGED]" if route in int_add else ""
            lines.append(f"  + {route}{mark}")
        for route in rt["removed"]:
            mark = " [INTERNAL/PRIVILEGED]" if route in int_rem else ""
            lines.append(f"  - {route}{mark}")
    else:
        lines.append("  (No changes)")

    # 4. RBAC
    rb = d["rbac"]
    pm = rb["permission_matrix"]
    rbac_touched = any(
        (rb["roles_added"], rb["roles_removed"], pm["added"], pm["removed"], pm["changed"])
    )
    lines.append("")
    lines.append(f"[4. RBAC & Roles] (+{s['roles_added']} / -{s['roles_removed']})")
    if rbac_touched:
        for role in rb["roles_added"]:
            mark = "*" if role in rb["privileged_roles_added"] else ""
            lines.append(f"  + role: {role}{mark}")
        for role in rb["roles_removed"]:
            mark = "*" if role in rb["privileged_roles_removed"] else ""
            lines.append(f"  - role: {role}{mark}")
        for role, perms in pm["added"].items():
            lines.append(f"  + matrix[{role}]: {', '.join(perms)}")
        for role, perms in pm["removed"].items():
            lines.append(f"  - matrix[{role}]: {', '.join(perms)}")
        for role, chg in pm["changed"].items():
            parts = []
            if chg["added"]:
                parts.append(f"+{','.join(chg['added'])}")
            if chg["removed"]:
                parts.append(f"-{','.join(chg['removed'])}")
            lines.append(f"  ~ matrix[{role}]: {' '.join(parts)}")
    else:
        lines.append("  (No changes)")

    # 5. Feature flags
    ff = d["feature_flags"]
    lines.append("")
    lines.append(
        f"[5. Feature Flags] (+{s['feature_flags_added']} / -{s['feature_flags_removed']})"
    )
    if ff["added"] or ff["removed"]:
        for flag in ff["added"]:
            lines.append(f"  + {flag}")
        for flag in ff["removed"]:
            lines.append(f"  - {flag}")
    else:
        lines.append("  (No changes)")

    # 6. Infra leaks
    inf = d["infra_leaks"]
    lines.append("")
    lines.append(
        f"[6. Internal Infra / CLI / DB Leaks] "
        f"(+{s['infra_leaks_added']} / -{s['infra_leaks_removed']})"
    )
    if s["infra_leaks_added"] or s["infra_leaks_removed"]:
        for label, key in (
            ("SQL/DB", "sql_db"),
            ("CLI/Ops", "cli_ops"),
            ("Internal Net", "internal_net"),
        ):
            for entry in inf[key]["added"]:
                lines.append(f"  + [{label}] {entry}")
            for entry in inf[key]["removed"]:
                lines.append(f"  - [{label}] {entry}")
    else:
        lines.append("  (No changes)")

    # 7. Source maps & secrets
    sm = d["source_maps"]
    sec = d["secrets"]
    lines.append("")
    lines.append(
        f"[7. Source Maps & Secrets] "
        f"(+{s['source_maps_added'] + s['secrets_added']} / -{s['source_maps_removed'] + s['secrets_removed']})"
    )
    if sm["added"] or sm["removed"] or sec["added"] or sec["removed"]:
        for item in sm["added"]:
            lines.append(f"  + [SourceMap:{item['kind']}] {item['file']} -> {item['source_map']}")
        for item in sm["removed"]:
            lines.append(f"  - [SourceMap:{item['kind']}] {item['file']} -> {item['source_map']}")
        for item in sec["added"]:
            lines.append(
                f"  + [Secret:{item['kind']}] {item['file']} preview={item['preview']} H={item['entropy']}"
            )
        for item in sec["removed"]:
            lines.append(
                f"  - [Secret:{item['kind']}] {item['file']} preview={item['preview']} H={item['entropy']}"
            )
    else:
        lines.append("  (No changes)")

    lines.append("=" * 72)
    return "\n".join(lines)


# --- Self-Contained Interactive HTML Report Generator (Zero CDN, XSS-Safe) ---


def _esc(value: Any) -> str:
    """Strictly HTML-escape all dynamic text (including quotes) to prevent XSS."""
    return html_lib.escape(str(value), quote=True)


def _risk_css_class(score: int) -> str:
    if score <= 24:
        return "sev-low"
    if score <= 49:
        return "sev-med"
    if score <= 74:
        return "sev-high"
    return "sev-crit"


def _render_html_shell(
    title: str,
    mode_badge: str,
    subtitle: str,
    kpi_html: str,
    top_extra_html: str,
    sections_html: str,
) -> str:
    """Wrap escaped report body in a zero-CDN, dark/light, searchable HTML document."""
    return f"""<!doctype html>
<html lang="en" data-theme="dark">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; img-src 'none'; connect-src 'none'; font-src 'none'; object-src 'none'; base-uri 'none';" />
  <title>{_esc(title)}</title>
  <style>
    :root {{
      --bg: #0b1120;
      --surface: #111827;
      --surface-alt: #1e293b;
      --border: #263348;
      --text: #e2e8f0;
      --muted: #94a3b8;
      --accent: #38bdf8;
      --accent-soft: rgba(56, 189, 248, 0.14);
      --low: #22c55e;
      --med: #eab308;
      --high: #f97316;
      --crit: #ef4444;
      --add-bg: rgba(34, 197, 94, 0.14);
      --add-fg: #4ade80;
      --rem-bg: rgba(239, 68, 68, 0.14);
      --rem-fg: #f87171;
      --chg-bg: rgba(234, 179, 8, 0.14);
      --chg-fg: #facc15;
      --mono: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
      --sans: system-ui, -apple-system, Segoe UI, Roboto, Helvetica, Arial, sans-serif;
    }}
    :root[data-theme="light"] {{
      --bg: #f8fafc;
      --surface: #ffffff;
      --surface-alt: #f1f5f9;
      --border: #cbd5e1;
      --text: #0f172a;
      --muted: #475569;
      --accent: #0284c7;
      --accent-soft: rgba(2, 132, 199, 0.10);
      --low: #15803d;
      --med: #a16207;
      --high: #c2410c;
      --crit: #b91c1c;
      --add-bg: rgba(21, 128, 61, 0.12);
      --add-fg: #15803d;
      --rem-bg: rgba(185, 28, 28, 0.12);
      --rem-fg: #b91c1c;
      --chg-bg: rgba(161, 98, 7, 0.12);
      --chg-fg: #a16207;
    }}
    * {{ box-sizing: border-box; }}
    body {{
      margin: 0;
      font-family: var(--sans);
      background: var(--bg);
      color: var(--text);
      line-height: 1.5;
    }}
    .wrap {{
      max-width: 1120px;
      margin: 0 auto;
      padding: 24px 20px 56px;
    }}
    header {{
      display: flex;
      flex-wrap: wrap;
      justify-content: space-between;
      align-items: center;
      gap: 12px;
      padding-bottom: 18px;
      border-bottom: 1px solid var(--border);
      margin-bottom: 20px;
    }}
    .brand {{
      display: flex;
      align-items: center;
      gap: 10px;
      flex-wrap: wrap;
    }}
    .brand h1 {{
      margin: 0;
      font-size: 1.35rem;
      letter-spacing: -0.02em;
    }}
    .subtitle {{
      width: 100%;
      color: var(--muted);
      font-size: 0.9rem;
      font-family: var(--mono);
      word-break: break-all;
    }}
    .pill {{
      display: inline-block;
      padding: 3px 10px;
      border-radius: 999px;
      font-size: 0.75rem;
      font-weight: 700;
      letter-spacing: 0.04em;
      text-transform: uppercase;
      background: var(--accent-soft);
      color: var(--accent);
      border: 1px solid var(--border);
    }}
    .btn {{
      background: var(--surface);
      color: var(--text);
      border: 1px solid var(--border);
      border-radius: 8px;
      padding: 7px 13px;
      font-size: 0.85rem;
      font-weight: 600;
      cursor: pointer;
    }}
    .btn:hover {{
      border-color: var(--accent);
    }}
    .kpi-grid {{
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(175px, 1fr));
      gap: 12px;
      margin-bottom: 18px;
    }}
    .kpi {{
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: 10px;
      padding: 14px 16px;
    }}
    .kpi-label {{
      color: var(--muted);
      font-size: 0.78rem;
      text-transform: uppercase;
      letter-spacing: 0.04em;
    }}
    .kpi-val {{
      font-size: 1.45rem;
      font-weight: 700;
      margin-top: 4px;
    }}
    .kpi-sub {{
      font-size: 0.82rem;
      color: var(--muted);
      margin-top: 2px;
    }}
    .sev-low {{ color: var(--low); }}
    .sev-med {{ color: var(--med); }}
    .sev-high {{ color: var(--high); }}
    .sev-crit {{ color: var(--crit); }}
    .banner {{
      background: var(--surface);
      border: 1px solid var(--border);
      border-left: 4px solid var(--accent);
      border-radius: 10px;
      padding: 14px 16px;
      margin-bottom: 18px;
    }}
    .banner-warn {{
      border-left-color: var(--high);
      background: var(--chg-bg);
    }}
    .banner-warn .banner-title {{
      color: var(--chg-fg);
      font-weight: 700;
    }}
    .banner-title {{
      font-size: 0.8rem;
      text-transform: uppercase;
      letter-spacing: 0.05em;
      color: var(--muted);
      margin-bottom: 4px;
    }}
    .banner-body {{
      font-size: 1rem;
      font-weight: 600;
    }}
    .card {{
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: 10px;
      padding: 16px 18px;
      margin-bottom: 16px;
    }}
    .card h2 {{
      margin: 0 0 12px;
      font-size: 1.02rem;
      display: flex;
      justify-content: space-between;
      align-items: center;
      gap: 8px;
    }}
    .bar-row {{
      margin-bottom: 10px;
    }}
    .bar-head {{
      display: flex;
      justify-content: space-between;
      font-size: 0.86rem;
      margin-bottom: 4px;
      gap: 8px;
    }}
    .bar-track {{
      width: 100%;
      height: 8px;
      background: var(--surface-alt);
      border-radius: 999px;
      overflow: hidden;
    }}
    .bar-fill {{
      height: 100%;
      background: var(--accent);
      border-radius: 999px;
    }}
    .bar-fill.sev-crit {{ background: var(--crit); }}
    .bar-fill.sev-high {{ background: var(--high); }}
    .bar-fill.sev-med {{ background: var(--med); }}
    .bar-fill.sev-low {{ background: var(--low); }}
    .toolbar {{
      position: sticky;
      top: 0;
      z-index: 10;
      background: var(--bg);
      padding: 12px 0;
      margin-bottom: 14px;
      border-bottom: 1px solid var(--border);
      display: flex;
      flex-wrap: wrap;
      gap: 10px;
      align-items: center;
    }}
    .search-box {{
      flex: 1 1 260px;
      padding: 8px 12px;
      border-radius: 8px;
      border: 1px solid var(--border);
      background: var(--surface);
      color: var(--text);
      font-size: 0.9rem;
    }}
    .filter-group {{
      display: flex;
      flex-wrap: wrap;
      gap: 6px;
    }}
    .filter-btn {{
      background: var(--surface);
      color: var(--muted);
      border: 1px solid var(--border);
      border-radius: 999px;
      padding: 5px 11px;
      font-size: 0.8rem;
      font-weight: 600;
      cursor: pointer;
    }}
    .filter-btn.active {{
      background: var(--accent-soft);
      color: var(--accent);
      border-color: var(--accent);
    }}
    .match-count {{
      font-size: 0.8rem;
      color: var(--muted);
      font-family: var(--mono);
    }}
    table {{
      width: 100%;
      border-collapse: collapse;
      font-size: 0.88rem;
    }}
    th, td {{
      text-align: left;
      padding: 8px 10px;
      border-bottom: 1px solid var(--border);
      vertical-align: top;
      word-break: break-word;
    }}
    th {{
      color: var(--muted);
      font-size: 0.78rem;
      text-transform: uppercase;
      letter-spacing: 0.04em;
    }}
    code {{
      font-family: var(--mono);
      font-size: 0.84rem;
      background: var(--surface-alt);
      padding: 2px 6px;
      border-radius: 5px;
    }}
    .badge {{
      display: inline-block;
      padding: 2px 7px;
      border-radius: 5px;
      font-size: 0.74rem;
      font-weight: 700;
      font-family: var(--mono);
      background: var(--surface-alt);
      color: var(--text);
      margin-right: 4px;
      margin-bottom: 2px;
    }}
    .badge-add {{ background: var(--add-bg); color: var(--add-fg); }}
    .badge-rem {{ background: var(--rem-bg); color: var(--rem-fg); }}
    .badge-chg {{ background: var(--chg-bg); color: var(--chg-fg); }}
    .badge-warn {{ background: var(--rem-bg); color: var(--rem-fg); }}
    .list-clean {{
      list-style: none;
      padding: 0;
      margin: 0;
    }}
    .list-clean li {{
      padding: 7px 10px;
      border-bottom: 1px solid var(--border);
      font-size: 0.88rem;
      word-break: break-word;
    }}
    .list-clean li:last-child {{ border-bottom: none; }}
    .rec-list {{
      margin: 0;
      padding-left: 20px;
    }}
    .rec-list li {{
      margin-bottom: 6px;
      font-size: 0.9rem;
    }}
    .muted {{ color: var(--muted); font-size: 0.86rem; }}
    .empty-global {{
      text-align: center;
      padding: 28px;
      color: var(--muted);
      border: 1px dashed var(--border);
      border-radius: 10px;
    }}
    footer {{
      margin-top: 28px;
      text-align: center;
      color: var(--muted);
      font-size: 0.8rem;
    }}
    [hidden] {{ display: none !important; }}
  </style>
</head>
<body>
  <div class="wrap">
    <header>
      <div class="brand">
        <h1>preauth-lens</h1>
        <span class="pill">{_esc(mode_badge)}</span>
        <span class="pill">v{_esc(VERSION)}</span>
        <div class="subtitle">{_esc(subtitle)}</div>
      </div>
      <button id="theme-toggle" class="btn" type="button">Light Theme</button>
    </header>

    <div class="kpi-grid">{kpi_html}</div>
    {top_extra_html}

    <div class="toolbar">
      <input id="search-input" class="search-box" type="search" placeholder="Search endpoints, chunks, routes, roles, flags, leaks..." aria-label="Search findings" />
      <div class="filter-group" id="filter-group">
        <button class="filter-btn active" type="button" data-cat="all">All</button>
        <button class="filter-btn" type="button" data-cat="api">API</button>
        <button class="filter-btn" type="button" data-cat="chunks">Chunks</button>
        <button class="filter-btn" type="button" data-cat="routes">Routes</button>
        <button class="filter-btn" type="button" data-cat="rbac">RBAC</button>
        <button class="filter-btn" type="button" data-cat="flags">Flags</button>
        <button class="filter-btn" type="button" data-cat="infra">Infra</button>
        <button class="filter-btn" type="button" data-cat="secrets">Maps &amp; Secrets</button>
      </div>
      <span id="match-counter" class="match-count"></span>
    </div>

    <main id="report-sections">
      {sections_html}
    </main>
    <div id="empty-global" class="empty-global" hidden>No matching findings for the active filter.</div>

    <footer>
      Generated offline by preauth-lens v{_esc(VERSION)} &middot; Zero external dependencies &middot; Zero network requests
    </footer>
  </div>

  <script>
    (function () {{
      var root = document.documentElement;
      var themeBtn = document.getElementById("theme-toggle");
      var searchInput = document.getElementById("search-input");
      var filterGroup = document.getElementById("filter-group");
      var sections = Array.prototype.slice.call(document.querySelectorAll("section.card[data-category]"));
      var counterEl = document.getElementById("match-counter");
      var emptyGlobal = document.getElementById("empty-global");
      var activeCat = "all";

      function applyFilters() {{
        var query = (searchInput.value || "").trim().toLowerCase();
        var visibleItems = 0;
        var visibleSections = 0;

        sections.forEach(function (sec) {{
          var cat = sec.getAttribute("data-category");
          var catMatch = activeCat === "all" || cat === activeCat;
          if (!catMatch) {{
            sec.hidden = true;
            return;
          }}

          var items = Array.prototype.slice.call(sec.querySelectorAll(".finding-item"));
          if (items.length === 0) {{
            sec.hidden = query.length > 0;
            if (!sec.hidden) {{ visibleSections += 1; }}
            return;
          }}

          var secMatches = 0;
          items.forEach(function (item) {{
            var text = (item.textContent || "").toLowerCase();
            var matched = !query || text.indexOf(query) !== -1;
            item.hidden = !matched;
            if (matched) {{
              secMatches += 1;
              visibleItems += 1;
            }}
          }});

          sec.hidden = secMatches === 0;
          if (!sec.hidden) {{ visibleSections += 1; }}
        }});

        counterEl.textContent = visibleItems + " item(s)";
        emptyGlobal.hidden = visibleSections > 0;
      }}

      themeBtn.addEventListener("click", function () {{
        var next = root.getAttribute("data-theme") === "dark" ? "light" : "dark";
        root.setAttribute("data-theme", next);
        themeBtn.textContent = next === "dark" ? "Light Theme" : "Dark Theme";
      }});

      filterGroup.addEventListener("click", function (ev) {{
        var btn = ev.target;
        if (!btn || !btn.classList.contains("filter-btn")) {{ return; }}
        activeCat = btn.getAttribute("data-cat") || "all";
        var allBtns = filterGroup.querySelectorAll(".filter-btn");
        for (var i = 0; i < allBtns.length; i += 1) {{
          allBtns[i].classList.toggle("active", allBtns[i] === btn);
        }}
        applyFilters();
      }});

      searchInput.addEventListener("input", applyFilters);
      applyFilters();
    }})();
  </script>
</body>
</html>
"""


def _render_scan_html(result: dict[str, Any]) -> str:
    r = result["risk"]
    s = result["summary"]
    f = result["findings"]
    sev_cls = _risk_css_class(r["score"])

    kpi_html = (
        f'<div class="kpi"><div class="kpi-label">OPSEC Risk Score</div>'
        f'<div class="kpi-val {sev_cls}">{_esc(r["score"])} / {_esc(r["max_score"])}</div>'
        f'<div class="kpi-sub">{_esc(r["band"])}</div></div>'
        f'<div class="kpi"><div class="kpi-label">Files Scanned</div>'
        f'<div class="kpi-val">{_esc(s["files_scanned"])}</div>'
        f'<div class="kpi-sub">{_esc(result["elapsed_ms"])} ms</div></div>'
        f'<div class="kpi"><div class="kpi-label">API Endpoints</div>'
        f'<div class="kpi-val">{_esc(s["api_endpoints"])}</div>'
        f'<div class="kpi-sub">Normalized surface</div></div>'
        f'<div class="kpi"><div class="kpi-label">RBAC &amp; Routes</div>'
        f'<div class="kpi-val">{_esc(s["roles"])} / {_esc(s["routes"])}</div>'
        f'<div class="kpi-sub">{_esc(s["privileged_roles"])} priv roles, {_esc(s["internal_routes"])} internal routes</div></div>'
        f'<div class="kpi"><div class="kpi-label">Leaks &amp; Secrets</div>'
        f'<div class="kpi-val">{_esc(s["infra_leaks"] + s["source_maps"] + s["secrets"])}</div>'
        f'<div class="kpi-sub">{_esc(s["infra_leaks"])} infra, {_esc(s["source_maps"])} maps, {_esc(s["secrets"])} secrets</div></div>'
    )

    # Risk breakdown + Blue Team recommendations
    bars: list[str] = []
    for item in r["breakdown"]:
        pct = int(round((item["score"] / item["max"]) * 100)) if item["max"] else 0
        bar_cls = _risk_css_class(pct)
        bars.append(
            f'<div class="bar-row">'
            f'<div class="bar-head"><span>{_esc(item["category"])} '
            f'<span class="muted">({_esc(item["detail"])})</span></span>'
            f'<strong>{_esc(item["score"])}/{_esc(item["max"])}</strong></div>'
            f'<div class="bar-track"><div class="bar-fill {bar_cls}" style="width:{pct}%"></div></div>'
            f'</div>'
        )

    recs_html = ""
    if r["recommendations"]:
        rec_items = "".join(f"<li>{_esc(rec)}</li>" for rec in r["recommendations"])
        recs_html = (
            f'<div class="card"><h2>Blue Team Remediation Checklist</h2>'
            f'<ol class="rec-list">{rec_items}</ol></div>'
        )

    warn_html = ""
    if result.get("warnings"):
        warn_items = "".join(
            f'<div class="banner-body" style="font-size:0.92rem;font-weight:500;">{_esc(w)}</div>'
            for w in result["warnings"]
        )
        warn_html = (
            f'<div class="banner banner-warn">'
            f'<div class="banner-title">WARNING</div>{warn_items}</div>'
        )

    top_extra_html = (
        f"{warn_html}"
        f'<div class="card"><h2>Weighted OPSEC Score Breakdown</h2>{"".join(bars)}</div>'
        f"{recs_html}"
    )

    sections: list[str] = []

    # 1. API Endpoints
    if f["api_endpoints"]:
        rows = []
        for ep, meta in f["api_endpoints"].items():
            methods = (
                "".join(f'<span class="badge">{_esc(m)}</span>' for m in meta["methods"])
                if meta["methods"]
                else '<span class="muted">-</span>'
            )
            qparams = (
                "".join(f'<span class="badge">?{_esc(q)}</span>' for q in meta["query_params"])
                if meta["query_params"]
                else '<span class="muted">-</span>'
            )
            rows.append(
                f'<tr class="finding-item"><td>{methods}</td>'
                f"<td><code>{_esc(ep)}</code></td><td>{qparams}</td></tr>"
            )
        api_body = (
            "<table><thead><tr><th>Methods</th><th>Normalized Endpoint</th>"
            f"<th>Query Params</th></tr></thead><tbody>{''.join(rows)}</tbody></table>"
        )
    else:
        api_body = '<p class="muted">No API endpoints detected.</p>'
    sections.append(
        f'<section class="card" data-category="api">'
        f'<h2>1. API Endpoints <span class="badge">{_esc(s["api_endpoints"])}</span></h2>'
        f"{api_body}</section>"
    )

    # 2. Chunks & Files
    file_rows = []
    for fm in f["files"]:
        va = fm.get("vite_asset")
        chunk_badge = (
            f'<span class="badge">{_esc(va["base"])}:{_esc(va["build_hash"])}</span>'
            if va
            else '<span class="muted">-</span>'
        )
        file_rows.append(
            f'<tr class="finding-item"><td><code>{_esc(fm["path"])}</code></td>'
            f"<td>{chunk_badge}</td><td>{_esc(fm['size_bytes'])} B</td>"
            f'<td><code>{_esc(fm["sha256"][:16])}</code></td></tr>'
        )
    deps_html = ""
    if f["vite_chunks"]["map_deps"]:
        dep_items = "".join(
            f'<li class="finding-item"><span class="badge">mapDeps</span> <code>{_esc(dep)}</code></li>'
            for dep in f["vite_chunks"]["map_deps"]
        )
        deps_html = f'<h3 class="muted" style="margin:14px 0 6px;">__vite__mapDeps</h3><ul class="list-clean">{dep_items}</ul>'
    sections.append(
        f'<section class="card" data-category="chunks">'
        f'<h2>2. Vite Chunks &amp; File Hashes <span class="badge">{_esc(s["files_scanned"])}</span></h2>'
        f"<table><thead><tr><th>File</th><th>Vite Chunk</th><th>Size</th><th>SHA-256</th></tr></thead>"
        f"<tbody>{''.join(file_rows)}</tbody></table>{deps_html}</section>"
    )

    # 3. Routes
    if f["routes"]["all"]:
        int_set = set(f["routes"]["internal"])
        route_items = []
        for rt in f["routes"]["all"]:
            tag = (
                ' <span class="badge badge-warn">INTERNAL / PRIVILEGED</span>'
                if rt in int_set
                else ""
            )
            route_items.append(
                f'<li class="finding-item"><code>{_esc(rt)}</code>{tag}</li>'
            )
        routes_body = f'<ul class="list-clean">{"".join(route_items)}</ul>'
    else:
        routes_body = '<p class="muted">No frontend routes detected.</p>'
    sections.append(
        f'<section class="card" data-category="routes">'
        f'<h2>3. Frontend Routes <span class="badge">{_esc(s["routes"])}</span></h2>'
        f"{routes_body}</section>"
    )

    # 4. RBAC & Roles
    if f["rbac"]["roles"]:
        priv_set = set(f["rbac"]["privileged_roles"])
        role_items = []
        for role in f["rbac"]["roles"]:
            tag = (
                '<span class="badge badge-warn">PRIVILEGED</span>'
                if role in priv_set
                else '<span class="badge">ROLE</span>'
            )
            perms = f["rbac"]["permission_matrix"].get(role, [])
            perm_str = (
                " &rarr; " + ", ".join(f"<code>{_esc(p)}</code>" for p in perms)
                if perms
                else ""
            )
            role_items.append(
                f'<li class="finding-item">{tag} <strong>{_esc(role)}</strong>{perm_str}</li>'
            )
        rbac_body = f'<ul class="list-clean">{"".join(role_items)}</ul>'
    else:
        rbac_body = '<p class="muted">No RBAC role maps detected.</p>'
    sections.append(
        f'<section class="card" data-category="rbac">'
        f'<h2>4. RBAC &amp; Roles <span class="badge">{_esc(s["roles"])}</span></h2>'
        f"{rbac_body}</section>"
    )

    # 5. Feature Flags
    if f["feature_flags"]:
        ff_items = "".join(
            f'<li class="finding-item"><span class="badge">FLAG</span> <code>{_esc(flag)}</code></li>'
            for flag in f["feature_flags"]
        )
        ff_body = f'<ul class="list-clean">{ff_items}</ul>'
    else:
        ff_body = '<p class="muted">No feature flags detected.</p>'
    sections.append(
        f'<section class="card" data-category="flags">'
        f'<h2>5. Feature Flags <span class="badge">{_esc(s["feature_flags"])}</span></h2>'
        f"{ff_body}</section>"
    )

    # 6. Infra / CLI / DB Leaks
    infra_items: list[str] = []
    for label, key in (("SQL/DB", "sql_db"), ("CLI/Ops", "cli_ops"), ("Internal Net", "internal_net")):
        for entry in f["infra_leaks"][key]:
            infra_items.append(
                f'<li class="finding-item"><span class="badge badge-warn">{_esc(label)}</span> '
                f"<code>{_esc(entry)}</code></li>"
            )
    infra_body = (
        f'<ul class="list-clean">{"".join(infra_items)}</ul>'
        if infra_items
        else '<p class="muted">No internal infrastructure leaks detected.</p>'
    )
    sections.append(
        f'<section class="card" data-category="infra">'
        f'<h2>6. Internal Infra / CLI / DB Leaks <span class="badge">{_esc(s["infra_leaks"])}</span></h2>'
        f"{infra_body}</section>"
    )

    # 7. Source Maps & Secrets
    sm_sec_items: list[str] = []
    for sm in f["source_maps"]:
        sm_sec_items.append(
            f'<li class="finding-item"><span class="badge badge-chg">SourceMap:{_esc(sm["kind"])}</span> '
            f'<code>{_esc(sm["file"])}</code> &rarr; <code>{_esc(sm["source_map"])}</code></li>'
        )
    for sec in f["secrets"]:
        key_hint = f' key=<code>{_esc(sec["key"])}</code>' if sec.get("key") else ""
        sm_sec_items.append(
            f'<li class="finding-item"><span class="badge badge-warn">Secret:{_esc(sec["kind"])}</span> '
            f'<code>{_esc(sec["file"])}</code>{key_hint} preview=<code>{_esc(sec["preview"])}</code> '
            f'len={_esc(sec["length"])} H={_esc(sec["entropy"])}</li>'
        )
    sm_sec_body = (
        f'<ul class="list-clean">{"".join(sm_sec_items)}</ul>'
        if sm_sec_items
        else '<p class="muted">No source maps or high-entropy secrets detected.</p>'
    )
    sections.append(
        f'<section class="card" data-category="secrets">'
        f'<h2>7. Source Maps &amp; Secrets <span class="badge">{_esc(s["source_maps"] + s["secrets"])}</span></h2>'
        f"{sm_sec_body}</section>"
    )

    return _render_html_shell(
        title=f"preauth-lens | OPSEC Scan Report - {result['target']}",
        mode_badge="OPSEC SCAN",
        subtitle=f"Target: {result['target']}",
        kpi_html=kpi_html,
        top_extra_html=top_extra_html,
        sections_html="".join(sections),
    )


def _render_diff_html(result: dict[str, Any]) -> str:
    r = result["risk"]
    s = result["summary"]
    d = result["diff"]
    delta_sign = "+" if r["score_delta"] > 0 else ""
    new_sev_cls = _risk_css_class(r["new_score"])

    kpi_html = (
        f'<div class="kpi"><div class="kpi-label">OPSEC Score</div>'
        f'<div class="kpi-val {new_sev_cls}">{_esc(r["old_score"])} &rarr; {_esc(r["new_score"])}</div>'
        f'<div class="kpi-sub">Delta: {_esc(delta_sign + str(r["score_delta"]))} ({_esc(r["new_band"])})</div></div>'
        f'<div class="kpi"><div class="kpi-label">Semantic Changes</div>'
        f'<div class="kpi-val">{_esc(s["semantic_change_count"])}</div>'
        f'<div class="kpi-sub">Variable mangling filtered</div></div>'
        f'<div class="kpi"><div class="kpi-label">Chunks Diff</div>'
        f'<div class="kpi-val">+{_esc(s["chunks_added"])} / ~{_esc(s["chunks_changed"])} / -{_esc(s["chunks_removed"])}</div>'
        f'<div class="kpi-sub">{_esc(s["chunks_unchanged"])} unchanged</div></div>'
        f'<div class="kpi"><div class="kpi-label">API Diff</div>'
        f'<div class="kpi-val">+{_esc(s["api_added"])} / -{_esc(s["api_removed"])} / ~{_esc(s["api_changed"])}</div>'
        f'<div class="kpi-sub">{_esc(result["elapsed_ms"])} ms</div></div>'
    )

    warn_html = ""
    if result.get("warnings"):
        warn_items = "".join(
            f'<div class="banner-body" style="font-size:0.92rem;font-weight:500;">{_esc(w)}</div>'
            for w in result["warnings"]
        )
        warn_html = (
            f'<div class="banner banner-warn">'
            f'<div class="banner-title">WARNING</div>{warn_items}</div>'
        )

    top_extra_html = (
        f"{warn_html}"
        f'<div class="banner"><div class="banner-title">Automatic Deploy Summary</div>'
        f'<div class="banner-body">{_esc(result["deploy_summary"])}</div></div>'
    )

    sections: list[str] = []

    # 1. API Diff
    api = d["api_endpoints"]
    api_items: list[str] = []
    for ep, meta in api["added"].items():
        m = ", ".join(meta["methods"]) if meta["methods"] else "-"
        q = f" ?{','.join(meta['query_params'])}" if meta["query_params"] else ""
        api_items.append(
            f'<li class="finding-item"><span class="badge badge-add">ADDED</span> '
            f'<span class="badge">{_esc(m)}</span> <code>{_esc(ep + q)}</code></li>'
        )
    for ep, meta in api["removed"].items():
        m = ", ".join(meta["methods"]) if meta["methods"] else "-"
        q = f" ?{','.join(meta['query_params'])}" if meta["query_params"] else ""
        api_items.append(
            f'<li class="finding-item"><span class="badge badge-rem">REMOVED</span> '
            f'<span class="badge">{_esc(m)}</span> <code>{_esc(ep + q)}</code></li>'
        )
    for ep, chg in api["changed"].items():
        notes: list[str] = []
        if chg["methods_added"]:
            notes.append("+methods:" + ",".join(chg["methods_added"]))
        if chg["methods_removed"]:
            notes.append("-methods:" + ",".join(chg["methods_removed"]))
        if chg["query_params_added"]:
            notes.append("+params:" + ",".join(chg["query_params_added"]))
        if chg["query_params_removed"]:
            notes.append("-params:" + ",".join(chg["query_params_removed"]))
        api_items.append(
            f'<li class="finding-item"><span class="badge badge-chg">CHANGED</span> '
            f'<code>{_esc(ep)}</code> <span class="muted">({_esc("; ".join(notes))})</span></li>'
        )
    api_body = (
        f'<ul class="list-clean">{"".join(api_items)}</ul>'
        if api_items
        else '<p class="muted">No API endpoint changes.</p>'
    )
    sections.append(
        f'<section class="card" data-category="api">'
        f'<h2>1. API Endpoints Diff <span class="badge">+{_esc(s["api_added"])} / -{_esc(s["api_removed"])} / ~{_esc(s["api_changed"])}</span></h2>'
        f"{api_body}</section>"
    )

    # 2. Chunks & File Hashes Diff
    ch = d["chunks"]
    chunk_items: list[str] = []
    for item in ch["added"]:
        chunk_items.append(
            f'<li class="finding-item"><span class="badge badge-add">ADDED</span> '
            f'<code>{_esc(item["path"])}</code> ({_esc(item["size_bytes"])} B, sha256:<code>{_esc(item["sha256"][:12])}</code>)</li>'
        )
    for item in ch["removed"]:
        chunk_items.append(
            f'<li class="finding-item"><span class="badge badge-rem">REMOVED</span> '
            f'<code>{_esc(item["path"])}</code> ({_esc(item["size_bytes"])} B)</li>'
        )
    for item in ch["changed"]:
        sd = item["size_delta"]
        sd_str = f"+{sd}" if sd > 0 else str(sd)
        h_info = (
            f"{item['old_build_hash']} -> {item['new_build_hash']}"
            if item["old_build_hash"] or item["new_build_hash"]
            else f"{item['old_sha256'][:12]} -> {item['new_sha256'][:12]}"
        )
        chunk_items.append(
            f'<li class="finding-item"><span class="badge badge-chg">CHANGED</span> '
            f'<code>{_esc(item["logical"])}</code> hash:<code>{_esc(h_info)}</code> (size:{_esc(sd_str)} B)</li>'
        )
    for item in ch["unchanged"]:
        chunk_items.append(
            f'<li class="finding-item"><span class="badge">UNCHANGED</span> '
            f'<code>{_esc(item["path"])}</code></li>'
        )
    md = d["map_deps"]
    for dep in md["added"]:
        chunk_items.append(
            f'<li class="finding-item"><span class="badge badge-add">mapDeps +</span> <code>{_esc(dep)}</code></li>'
        )
    for dep in md["removed"]:
        chunk_items.append(
            f'<li class="finding-item"><span class="badge badge-rem">mapDeps -</span> <code>{_esc(dep)}</code></li>'
        )
    for dep in md["changed"]:
        chunk_items.append(
            f'<li class="finding-item"><span class="badge badge-chg">mapDeps ~</span> '
            f'<code>{_esc(dep["logical"])}</code>: <code>{_esc(dep["old"])}</code> &rarr; <code>{_esc(dep["new"])}</code></li>'
        )
    sections.append(
        f'<section class="card" data-category="chunks">'
        f'<h2>2. File &amp; Chunk Hashes <span class="badge">+{_esc(s["chunks_added"])} / -{_esc(s["chunks_removed"])} / ~{_esc(s["chunks_changed"])} / ={_esc(s["chunks_unchanged"])}</span></h2>'
        f'<ul class="list-clean">{"".join(chunk_items)}</ul></section>'
    )

    # 3. Routes Diff
    rt = d["routes"]
    rt_items: list[str] = []
    int_add = set(rt["internal_added"])
    int_rem = set(rt["internal_removed"])
    for route in rt["added"]:
        tag = ' <span class="badge badge-warn">INTERNAL</span>' if route in int_add else ""
        rt_items.append(
            f'<li class="finding-item"><span class="badge badge-add">ADDED</span> <code>{_esc(route)}</code>{tag}</li>'
        )
    for route in rt["removed"]:
        tag = ' <span class="badge badge-warn">INTERNAL</span>' if route in int_rem else ""
        rt_items.append(
            f'<li class="finding-item"><span class="badge badge-rem">REMOVED</span> <code>{_esc(route)}</code>{tag}</li>'
        )
    rt_body = (
        f'<ul class="list-clean">{"".join(rt_items)}</ul>'
        if rt_items
        else '<p class="muted">No frontend route changes.</p>'
    )
    sections.append(
        f'<section class="card" data-category="routes">'
        f'<h2>3. Frontend Routes Diff <span class="badge">+{_esc(s["routes_added"])} / -{_esc(s["routes_removed"])}</span></h2>'
        f"{rt_body}</section>"
    )

    # 4. RBAC Diff
    rb = d["rbac"]
    pm = rb["permission_matrix"]
    rb_items: list[str] = []
    for role in rb["roles_added"]:
        rb_items.append(
            f'<li class="finding-item"><span class="badge badge-add">ROLE +</span> <strong>{_esc(role)}</strong></li>'
        )
    for role in rb["roles_removed"]:
        rb_items.append(
            f'<li class="finding-item"><span class="badge badge-rem">ROLE -</span> <strong>{_esc(role)}</strong></li>'
        )
    for role, perms in pm["added"].items():
        rb_items.append(
            f'<li class="finding-item"><span class="badge badge-add">MATRIX +</span> '
            f'<strong>{_esc(role)}</strong>: <code>{_esc(", ".join(perms))}</code></li>'
        )
    for role, perms in pm["removed"].items():
        rb_items.append(
            f'<li class="finding-item"><span class="badge badge-rem">MATRIX -</span> '
            f'<strong>{_esc(role)}</strong>: <code>{_esc(", ".join(perms))}</code></li>'
        )
    for role, chg in pm["changed"].items():
        parts = []
        if chg["added"]:
            parts.append("+" + ",".join(chg["added"]))
        if chg["removed"]:
            parts.append("-" + ",".join(chg["removed"]))
        rb_items.append(
            f'<li class="finding-item"><span class="badge badge-chg">MATRIX ~</span> '
            f'<strong>{_esc(role)}</strong>: <code>{_esc(" ".join(parts))}</code></li>'
        )
    rb_body = (
        f'<ul class="list-clean">{"".join(rb_items)}</ul>'
        if rb_items
        else '<p class="muted">No RBAC or role changes.</p>'
    )
    sections.append(
        f'<section class="card" data-category="rbac">'
        f'<h2>4. RBAC &amp; Roles Diff <span class="badge">+{_esc(s["roles_added"])} / -{_esc(s["roles_removed"])}</span></h2>'
        f"{rb_body}</section>"
    )

    # 5. Feature Flags Diff
    ff = d["feature_flags"]
    ff_items = [
        f'<li class="finding-item"><span class="badge badge-add">ADDED</span> <code>{_esc(flag)}</code></li>'
        for flag in ff["added"]
    ] + [
        f'<li class="finding-item"><span class="badge badge-rem">REMOVED</span> <code>{_esc(flag)}</code></li>'
        for flag in ff["removed"]
    ]
    ff_body = (
        f'<ul class="list-clean">{"".join(ff_items)}</ul>'
        if ff_items
        else '<p class="muted">No feature flag changes.</p>'
    )
    sections.append(
        f'<section class="card" data-category="flags">'
        f'<h2>5. Feature Flags Diff <span class="badge">+{_esc(s["feature_flags_added"])} / -{_esc(s["feature_flags_removed"])}</span></h2>'
        f"{ff_body}</section>"
    )

    # 6. Infra Leaks Diff
    inf = d["infra_leaks"]
    inf_items: list[str] = []
    for label, key in (("SQL/DB", "sql_db"), ("CLI/Ops", "cli_ops"), ("Internal Net", "internal_net")):
        for entry in inf[key]["added"]:
            inf_items.append(
                f'<li class="finding-item"><span class="badge badge-add">ADDED</span> '
                f'<span class="badge">{_esc(label)}</span> <code>{_esc(entry)}</code></li>'
            )
        for entry in inf[key]["removed"]:
            inf_items.append(
                f'<li class="finding-item"><span class="badge badge-rem">REMOVED</span> '
                f'<span class="badge">{_esc(label)}</span> <code>{_esc(entry)}</code></li>'
            )
    inf_body = (
        f'<ul class="list-clean">{"".join(inf_items)}</ul>'
        if inf_items
        else '<p class="muted">No internal infrastructure leak changes.</p>'
    )
    sections.append(
        f'<section class="card" data-category="infra">'
        f'<h2>6. Internal Infra / CLI / DB Diff <span class="badge">+{_esc(s["infra_leaks_added"])} / -{_esc(s["infra_leaks_removed"])}</span></h2>'
        f"{inf_body}</section>"
    )

    # 7. Source Maps & Secrets Diff
    sm = d["source_maps"]
    sec = d["secrets"]
    sec_items: list[str] = []
    for item in sm["added"]:
        sec_items.append(
            f'<li class="finding-item"><span class="badge badge-add">SourceMap +</span> '
            f'<code>{_esc(item["file"])}</code> &rarr; <code>{_esc(item["source_map"])}</code></li>'
        )
    for item in sm["removed"]:
        sec_items.append(
            f'<li class="finding-item"><span class="badge badge-rem">SourceMap -</span> '
            f'<code>{_esc(item["file"])}</code> &rarr; <code>{_esc(item["source_map"])}</code></li>'
        )
    for item in sec["added"]:
        sec_items.append(
            f'<li class="finding-item"><span class="badge badge-add">Secret +</span> '
            f'<code>{_esc(item["file"])}</code> preview=<code>{_esc(item["preview"])}</code> H={_esc(item["entropy"])}</li>'
        )
    for item in sec["removed"]:
        sec_items.append(
            f'<li class="finding-item"><span class="badge badge-rem">Secret -</span> '
            f'<code>{_esc(item["file"])}</code> preview=<code>{_esc(item["preview"])}</code> H={_esc(item["entropy"])}</li>'
        )
    sec_body = (
        f'<ul class="list-clean">{"".join(sec_items)}</ul>'
        if sec_items
        else '<p class="muted">No source map or secret changes.</p>'
    )
    sections.append(
        f'<section class="card" data-category="secrets">'
        f'<h2>7. Source Maps &amp; Secrets Diff <span class="badge">+{_esc(s["source_maps_added"] + s["secrets_added"])} / -{_esc(s["source_maps_removed"] + s["secrets_removed"])}</span></h2>'
        f"{sec_body}</section>"
    )

    return _render_html_shell(
        title=f"preauth-lens | Semantic JS Diff - {result['old_target']} -> {result['new_target']}",
        mode_badge="SEMANTIC DIFF",
        subtitle=f"{result['old_target']}  ->  {result['new_target']}",
        kpi_html=kpi_html,
        top_extra_html=top_extra_html,
        sections_html="".join(sections),
    )


def render_html_report(result: dict[str, Any]) -> str:
    """Render a self-contained, zero-CDN, XSS-safe interactive HTML report."""
    mode = result.get("mode")
    if mode == "scan":
        return _render_scan_html(result)
    if mode == "diff":
        return _render_diff_html(result)
    raise ValueError(f"Unsupported report mode: {mode}")


# --- CLI Entrypoint ---


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="preauth-lens",
        description="Offline SPA OPSEC auditor and noise-free semantic JS diff CLI.",
    )
    parser.add_argument(
        "--version", action="version", version=f"%(prog)s {VERSION}"
    )

    subparsers = parser.add_subparsers(dest="command", required=True)

    scan_p = subparsers.add_parser(
        "scan",
        help="Run a pre-auth OPSEC audit on a local file or dist/ build directory.",
    )
    scan_p.add_argument("target", help="Local file or dist/ directory path to audit")
    scan_p.add_argument(
        "--json",
        dest="json_out",
        metavar="PATH",
        help="Write JSON output to PATH (use '-' for stdout)",
    )
    scan_p.add_argument(
        "--html",
        dest="html_out",
        metavar="PATH",
        help="Write self-contained, zero-CDN interactive HTML report to PATH",
    )
    scan_p.add_argument(
        "--fail-above",
        type=int,
        metavar="SCORE",
        help="Exit with code 2 if the OPSEC risk score exceeds SCORE (0-100)",
    )

    diff_p = subparsers.add_parser(
        "diff",
        help="Compute a noise-free semantic diff between two local files or dist/ builds.",
    )
    diff_p.add_argument("old_target", help="Baseline (v1) file or dist/ directory path")
    diff_p.add_argument("new_target", help="Target (v2) file or dist/ directory path")
    diff_p.add_argument(
        "--json",
        dest="json_out",
        metavar="PATH",
        help="Write JSON output to PATH (use '-' for stdout)",
    )
    diff_p.add_argument(
        "--html",
        dest="html_out",
        metavar="PATH",
        help="Write self-contained, zero-CDN interactive HTML report to PATH",
    )
    diff_p.add_argument(
        "--fail-above",
        type=int,
        metavar="SCORE",
        help="Exit with code 2 if the new build's OPSEC risk score exceeds SCORE (0-100)",
    )

    return parser


def _emit_outputs(
    result: dict[str, Any],
    formatter: Any,
    json_out: str | None,
    html_out: str | None,
) -> None:
    if html_out:
        html_path = Path(html_out)
        html_path.parent.mkdir(parents=True, exist_ok=True)
        html_path.write_text(render_html_report(result), encoding="utf-8")

    if json_out == "-":
        print(json.dumps(result, ensure_ascii=False, indent=2))
        return

    print(formatter(result))
    if json_out:
        out_path = Path(json_out)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(
            json.dumps(result, ensure_ascii=False, indent=2) + "\n",
            encoding="utf-8",
        )


def main(argv: list[str] | None = None) -> int:
    if hasattr(sys.stdout, "reconfigure"):
        try:
            sys.stdout.reconfigure(encoding="utf-8", errors="replace")
        except Exception:
            pass

    parser = build_arg_parser()
    args = parser.parse_args(argv)

    if args.fail_above is not None and not (0 <= args.fail_above <= 100):
        print("Error: --fail-above must be between 0 and 100.", file=sys.stderr)
        return 1

    if args.command == "scan":
        try:
            result = scan_target(Path(args.target))
        except FileNotFoundError as exc:
            print(f"Error: {exc}", file=sys.stderr)
            return 1

        _emit_outputs(result, format_scan_terminal, args.json_out, args.html_out)
        if args.fail_above is not None and result["risk"]["score"] > args.fail_above:
            return 2
        return 0

    if args.command == "diff":
        try:
            result = diff_targets(Path(args.old_target), Path(args.new_target))
        except FileNotFoundError as exc:
            print(f"Error: {exc}", file=sys.stderr)
            return 1

        _emit_outputs(result, format_diff_terminal, args.json_out, args.html_out)
        if (
            args.fail_above is not None
            and result["risk"]["new_score"] > args.fail_above
        ):
            return 2
        return 0

    return 1


if __name__ == "__main__":
    raise SystemExit(main())
