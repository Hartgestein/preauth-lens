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
import base64
import fnmatch
import hashlib
import html as html_lib
import json
import math
import re
import sys
import time
from pathlib import Path
from typing import Any

VERSION = "1.4.1"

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

HIGH_SIGNAL_ROLES = {
    "superadmin",
    "super_admin",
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
    "root",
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
    r"\.(?:js|mjs|cjs|jsx|tsx?|css|map|png|jpe?g|gif|svg|ico|webp|avif|woff2?|ttf|eot|otf|"
    r"mp4|mp3|webm|pdf|zip|gz|wasm|txt|xml|html?|json)$",
    re.IGNORECASE,
)

RE_NON_API_MEDIA_EXT = re.compile(
    r"\.(?:png|jpe?g|gif|svg|ico|webp|avif|woff2?|ttf|eot|otf|"
    r"mp4|mp3|webm|css|js|mjs|cjs|jsx|tsx?|map|wasm)$",
    re.IGNORECASE,
)

FRONTEND_NAV_PREFIXES = {
    "modul",
    "module",
    "modules",
    "uygulamalar",
    "pages",
    "sayfa",
    "sayfalar",
    "views",
    "ekran",
}

RE_API_CONCAT_AFTER = re.compile(
    r"""\s*\+\s*(?:"(?P<dq>[A-Za-z0-9_./:?&=%${}~-]{1,128})"|'(?P<sq>[A-Za-z0-9_./:?&=%${}~-]{1,128})')"""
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

RE_CUSTOM_NAV_ROUTE = re.compile(
    r"""(?P<q>["'`])(?P<route>/(?:modul|modules|uygulamalar)/[A-Za-z0-9_:/.\-${}]{1,120})(?P=q)"""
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

RE_DYNAMIC_ROLE_KEY_BEFORE = re.compile(
    r"""(?:["'`](?P<qkey>[a-zA-Z][a-zA-Z0-9_-]{1,39})["'`]|\b(?P<ikey>[a-zA-Z][a-zA-Z0-9_-]{1,39}))\s*:\s*$"""
)

RE_STRICT_PERM_STR = re.compile(
    r"""(?P<q>["'`])(?P<res>[a-zA-Z][a-zA-Z0-9_-]{1,24}):(?P<act>[a-zA-Z0-9_*.-]{1,24})(?P=q)"""
)

NON_PERM_COLON_PREFIXES = {
    "http",
    "https",
    "ws",
    "wss",
    "ftp",
    "data",
    "blob",
    "mailto",
    "tel",
    "urn",
    "xmlns",
    "xml",
    "xlink",
    "svg",
    "aria",
    "charset",
    "utf",
    "iso",
    "sha256",
    "sha384",
    "sha512",
    "md5",
    "bearer",
    "basic",
    "text",
    "image",
    "font",
    "audio",
    "video",
    "application",
    "multipart",
    "content-type",
    "max-age",
    "no-cache",
    "nth-child",
    "hover",
    "focus",
    "active",
    "before",
    "after",
}

NON_ROLE_MAP_KEYS = {
    "role",
    "roles",
    "allowedroles",
    "requiredroles",
    "userroles",
    "minroles",
    "permissions",
    "perms",
    "scopes",
    "actions",
    "events",
    "headers",
    "rules",
    "tags",
    "icons",
    "colors",
    "styles",
    "classes",
    "fonts",
    "media",
    "sources",
    "targets",
    "default",
    "items",
    "values",
    "options",
    "fields",
    "columns",
    "allowed",
    "denied",
    "required",
    "patterns",
    "endpoints",
    "routes",
    "methods",
}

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
    r"""|\b(?P<ikey>(?:enable[A-Z]|disable[A-Z]|ff_|feat_|flag_|beta[A-Z]|canary[A-Z])[A-Za-z0-9_]{2,44}))\s*$"""
)

BOOL_FLAG_DOMAIN_TOKENS = {
    "beta",
    "alpha",
    "audit",
    "export",
    "shadow",
    "legacy",
    "triage",
    "canary",
    "experimental",
    "dark",
    "ops",
    "admin",
    "bypass",
    "feature",
    "features",
    "flag",
    "flags",
    "billing",
    "sso",
    "mfa",
    "webhook",
    "webhooks",
    "bulk",
    "ai",
    "v2",
    "preview",
    "internal",
    "debug",
}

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
    "capability",
    "capabilities",
    "yetenek",
    "yetenekler",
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
    r"""\b(?:REVOKE\s+(?:ALL|[A-Z_, ]{2,40})\s+ON\s+[A-Za-z0-9_.]+(?:\s+FROM\s+[A-Za-z0-9_.]+)?"""
    r"""|GRANT\s+(?:ALL|[A-Z_, ]{2,40})\s+ON\s+[A-Za-z0-9_.]+(?:\s+TO\s+[A-Za-z0-9_.]+)?"""
    r"""|DROP\s+TABLE\s+[A-Za-z0-9_.]+"""
    r"""|ALTER\s+ROLE\s+[A-Za-z0-9_.]+"""
    r"""|CREATE\s+USER\s+[A-Za-z0-9_.]+)"""
)

RE_VERSION_CONTEXT_BEFORE = re.compile(
    r"""(?:\b(?:version|ver|release|pkg|package|sdk|build|schema|clientVersion|appVersion|apiVersion)\b[\s:="']*|\bv[-_./\s]+)$""",
    re.IGNORECASE,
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
RE_STRIPE_PUBLISHABLE_KEY = re.compile(
    r"\b(?P<val>pk_(?:live|test)_[0-9A-Za-z]{16,})\b"
)
RE_PEM_PRIVATE_KEY = re.compile(
    r"(?P<val>-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----(?:\\n|\r?\n)?[A-Za-z0-9+/=]{0,48})"
)

CRITICAL_SECRET_KINDS = {
    "aws_key",
    "github_token",
    "slack_token",
    "stripe_key",
    "pem_private_key",
}
CRITICAL_SECRET_FLOOR = 75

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


def collect_target_files(
    target: Path, exclude_patterns: list[str] | None = None
) -> tuple[list[Path], list[Path]]:
    """
    Collect scannable source/build files and any .map files under target,
    applying optional glob --exclude patterns against relative POSIX paths and basenames.
    Returns (scannable_files, map_files), both deterministically sorted.
    """
    if not target.exists():
        raise FileNotFoundError(f"Target not found: {target}")

    patterns = [p for p in (exclude_patterns or []) if p]
    base_dir = target if target.is_dir() else target.parent

    if target.is_file():
        if _matches_exclude(target, base_dir, patterns):
            return [], []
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
        if _matches_exclude(path, base_dir, patterns):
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
    has_http_call: bool,
    has_query_params: bool,
    before: str,
    after: str,
) -> bool:
    """Validate relative REST paths while filtering static assets, custom nav routes & MIME noise."""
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
    if not has_base_var and not has_http_call:
        if first_l in FRONTEND_NAV_PREFIXES:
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


def extract_api_surface(text: str) -> dict[str, Any]:
    """Extractor 1: API endpoints (explicit, HTTP-context full URLs, relative REST paths & simple concat)."""
    endpoints: dict[str, dict[str, set[str]]] = {}
    skip_until = -1

    for match in RE_API_CANDIDATE.finditer(text):
        if match.start() < skip_until:
            continue
        raw = (match.group("dq") or match.group("sq") or match.group("bq") or "").strip()
        if not raw or " " in raw:
            continue

        end_pos = match.end()
        # Normalize simple string concatenation: fetch("/api/" + "v1/secret")
        if match.group("bq") is None and "+" in text[end_pos : end_pos + 8]:
            concat_m = RE_API_CONCAT_AFTER.match(text, end_pos)
            if concat_m:
                part2 = (concat_m.group("dq") or concat_m.group("sq") or "").strip()
                if part2 and (
                    raw.endswith("/")
                    or part2.startswith("/")
                    or bool(RE_API_PATH.match(raw))
                ):
                    raw = raw + part2
                    end_pos = concat_m.end()
                    skip_until = end_pos

        has_base_var = raw.startswith("${")
        val_path = RE_TEMPLATE_EXPR.sub("", raw, count=1) if has_base_var else raw
        is_explicit = bool(RE_API_PATH.match(val_path))

        if not is_explicit:
            methods = _infer_http_methods(text, match.start(), end_pos)
            before = text[max(0, match.start() - 50) : match.start()]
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
                    before=before,
                    after=after,
                ):
                    continue
        else:
            norm_path, q_params = _normalize_api_endpoint(val_path)
            if RE_NON_API_MEDIA_EXT.search(norm_path):
                continue
            methods = _infer_http_methods(text, match.start(), end_pos)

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
                has_http_call=True,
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

    # Custom-router SPA navigation paths (/modul/*, /modules/*, /uygulamalar/*)
    if any(k in text for k in ("/modul/", "/modules/", "/uygulamalar/")):
        for m in RE_CUSTOM_NAV_ROUTE.finditer(text):
            before = text[max(0, m.start() - 50) : m.start()]
            if RE_HTTP_CALL_BEFORE.search(before):
                continue
            raw_route = m.group("route").strip()
            route = RE_TEMPLATE_EXPR.sub("{param}", raw_route).split("?", 1)[0]
            route = re.sub(r"/{2,}", "/", route)
            if len(route) > 1 and route.endswith("/"):
                route = route[:-1]
            if RE_STATIC_FILE_EXT.search(route):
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
    has_dynamic_candidates = ":" in text and "[" in text
    if not present_roles and not has_dynamic_candidates:
        return {"roles": [], "privileged_roles": [], "permission_matrix": {}}

    roles: set[str] = set()
    permission_matrix: dict[str, set[str]] = {}
    seen_arrays: set[tuple[int, int]] = set()
    seen_dyn_arrays: set[tuple[int, int]] = set()

    if present_roles:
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
        #    Ambiguous UI words (root, editor, viewer, owner, staff, member, operator, analyst)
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

    # 3. Dynamic custom enterprise role matrices:
    #    { billing_manager: ["invoices:write"], support_l2: ["tickets:all"] }
    #    Anchored on strict `resource:action` permission tokens inside [...]
    if has_dynamic_candidates:
        for pm in RE_STRICT_PERM_STR.finditer(text):
            if pm.group("res").lower() in NON_PERM_COLON_PREFIXES:
                continue
            bounds = _find_enclosing_brackets(text, pm.start(), pm.end(), radius=260)
            if not bounds or bounds in seen_dyn_arrays:
                continue
            seen_dyn_arrays.add(bounds)
            l_idx, r_idx = bounds
            pre_arr = text[max(0, l_idx - 64) : l_idx]
            key_m = RE_DYNAMIC_ROLE_KEY_BEFORE.search(pre_arr)
            if not key_m:
                continue
            role_key = (key_m.group("qkey") or key_m.group("ikey") or "").strip().lower()
            if not role_key or len(role_key) < 2 or role_key in NON_ROLE_MAP_KEYS:
                continue
            arr_body = text[l_idx + 1 : r_idx]
            all_items = _iter_simple_quoted(arr_body)
            if not all_items or len(all_items) > 40:
                continue
            valid_perms: set[str] = set()
            strict_count = 0
            for item in all_items:
                if item == "*":
                    valid_perms.add("*")
                elif ":" in item:
                    res_part, act_part = item.split(":", 1)
                    if (
                        res_part.lower() not in NON_PERM_COLON_PREFIXES
                        and re.match(r"^[a-zA-Z][a-zA-Z0-9_-]{1,24}$", res_part)
                        and re.match(r"^[a-zA-Z0-9_*.-]{1,24}$", act_part)
                    ):
                        valid_perms.add(item)
                        strict_count += 1
            if strict_count == 0 or (len(valid_perms) * 2) < len(all_items):
                continue
            roles.add(role_key)
            permission_matrix.setdefault(role_key, set()).update(valid_perms)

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

    flag_hits = 0
    for it in items:
        low = it.lower()
        if low.startswith(("ff_", "ff-", "feat_", "feat-", "flag_", "flag-", "vite_ff_")):
            flag_hits += 1
        elif "-" in low or "_" in low:
            parts = [p for p in re.split(r"[-_.]", low) if p]
            if len(parts) >= 2 and any(p in FLAG_KEYWORDS for p in parts):
                flag_hits += 1
        elif _is_flag_bool_key(it):
            flag_hits += 1
    return flag_hits > 0 and (flag_hits * 2) >= len(items)


def _is_flag_bool_key(key: str) -> bool:
    """Filter UI component boolean props (e.g. MUI/TanStack enableSorting, disableBackdropClick)."""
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
                if key and _is_flag_bool_key(key):
                    flags.add(key)

    # Minify-independent Set-based module/feature flags: new Set(["admin-keys", "bulk-export"])
    if "Set(" in text:
        for m in RE_NEW_SET_ARRAY.finditer(text):
            items = _iter_simple_quoted(m.group(1))
            if _looks_like_feature_flag_set(items):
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
            if not is_valid_ipv4(candidate):
                continue
            # Filter RFC1918 subnet-base placeholders (e.g. Faker 10.0.0.0, 172.16.0.0, 192.168.0.0)
            # and 4-part package/app version numbers (e.g. version:"10.2.3.4", v 10.2.3.4)
            if ":" not in candidate:
                if candidate.endswith(".0.0"):
                    continue
                before_ip = text[max(0, m.start() - 32) : m.start()]
                if RE_VERSION_CONTEXT_BEFORE.search(before_ip):
                    continue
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


def _is_supabase_anon_jwt(token: str) -> bool:
    """Detect intentionally public Supabase anon JWTs (never service_role)."""
    parts = token.split(".")
    if len(parts) != 3:
        return False
    payload_b64 = parts[1]
    pad = "=" * (-len(payload_b64) % 4)
    try:
        raw = base64.urlsafe_b64decode(payload_b64 + pad)
        data = json.loads(raw.decode("utf-8", errors="strict"))
    except Exception:
        return False
    if not isinstance(data, dict):
        return False
    role = str(data.get("role", "")).lower()
    iss = str(data.get("iss", "")).lower()
    return role == "anon" and "supabase" in iss


def extract_sourcemaps_and_secrets(text: str, rel_path: str) -> dict[str, list[dict[str, Any]]]:
    """Extractor 7: sourceMappingURL directives, secrets (critical/high), and public client keys (info)."""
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
        "github_token",
        "slack_token",
        "stripe_key",
        "pem_private_key",
        "public_client_key",
    }

    def _record_secret(
        kind: str,
        raw_val: str,
        key_name: str | None = None,
        *,
        severity: str | None = None,
        provider: str | None = None,
    ) -> None:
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
        resolved_sev = severity or (
            "critical"
            if kind in CRITICAL_SECRET_KINDS
            else ("info" if kind == "public_client_key" else "high")
        )
        entry: dict[str, Any] = {
            "file": rel_path,
            "kind": kind,
            "severity": resolved_sev,
            "preview": mask_secret(raw_val),
            "length": len(raw_val),
            "entropy": ent,
            "fingerprint": digest,
        }
        if provider:
            entry["provider"] = provider
        if key_name:
            entry["key"] = key_name
        secrets.append(entry)

    # High-signal critical provider secret formats (literal-anchored, zero backtracking)
    if "AKIA" in text or "ASIA" in text:
        for m in RE_AWS_KEY.finditer(text):
            _record_secret("aws_key", m.group("val"), severity="critical")

    if any(k in text for k in ("ghp_", "gho_", "ghu_", "ghs_", "ghr_", "github_pat_")):
        for m in RE_GITHUB_TOKEN.finditer(text):
            _record_secret("github_token", m.group("val"), severity="critical")

    if "xox" in text:
        for m in RE_SLACK_TOKEN.finditer(text):
            _record_secret("slack_token", m.group("val"), severity="critical")

    if any(k in text for k in ("sk_live_", "sk_test_", "rk_live_", "rk_test_")):
        for m in RE_STRIPE_KEY.finditer(text):
            _record_secret("stripe_key", m.group("val"), severity="critical")

    if "PRIVATE KEY-----" in text:
        for m in RE_PEM_PRIVATE_KEY.finditer(text):
            _record_secret("pem_private_key", m.group("val"), severity="critical")

    # Intentionally public client keys (recorded as severity="info" before generic matchers
    # so they never inflate risk score or double-match as named_secret/prefixed_token)
    if "pk_live_" in text or "pk_test_" in text:
        for m in RE_STRIPE_PUBLISHABLE_KEY.finditer(text):
            _record_secret(
                "public_client_key",
                m.group("val"),
                severity="info",
                provider="stripe_publishable",
            )

    if "AIza" in text:
        for m in RE_GCP_API_KEY.finditer(text):
            _record_secret(
                "public_client_key",
                m.group("val"),
                severity="info",
                provider="firebase_gcp_api_key",
            )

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
            k_name = m.group("key")
            raw_val = m.group("val")
            k_low = k_name.lower()
            if "supabase" in k_low and "anon" in k_low:
                _record_secret(
                    "public_client_key",
                    raw_val,
                    key_name=k_name,
                    severity="info",
                    provider="supabase_anon_key",
                )
            else:
                _record_secret("named_secret", raw_val, key_name=k_name)

    if any(k in text for k in ("_live_", "_test_", "_prod_", "_secret_", "_tok_", "_key_")):
        for m in RE_PREFIXED_TOKEN_ANCHOR.finditer(text):
            left_slice = text[max(0, m.start() - 12) : m.start()]
            pm = RE_TOKEN_PREFIX_LEFT.search(left_slice)
            if pm:
                prefix = pm.group(1)
                suffix = m.group(0)
                # Explicitly exclude Stripe publishable keys (pk_live_ / pk_test_)
                if prefix.lower() == "pk" and suffix.startswith(("_live_", "_test_")):
                    continue
                _record_secret("prefixed_token", prefix + suffix)

    if "eyJ" in text:
        for m in RE_JWT.finditer(text):
            jwt_val = m.group("val")
            if _is_supabase_anon_jwt(jwt_val):
                _record_secret(
                    "public_client_key",
                    jwt_val,
                    severity="info",
                    provider="supabase_anon_key",
                )
            else:
                _record_secret("jwt", jwt_val)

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

    # 5. Source maps or high-entropy secrets (max 25; critical provider secrets enforce >=75 floor)
    sm_count = len(findings["source_maps"])
    actionable_secrets = [
        s for s in findings["secrets"] if s.get("severity") != "info"
    ]
    public_client_keys = [
        s for s in findings["secrets"] if s.get("severity") == "info"
    ]
    critical_secrets = [
        s for s in actionable_secrets if s.get("kind") in CRITICAL_SECRET_KINDS
    ]
    sec_count = len(actionable_secrets)
    pub_count = len(public_client_keys)
    sm_sec_score = min(25, (12 if sm_count > 0 else 0) + (18 if sec_count > 0 else 0))

    sec_detail = (
        f"{sm_count} source map indicator(s), {sec_count} secret candidate(s)"
    )
    if pub_count > 0:
        sec_detail += f", {pub_count} public client key(s) [info]"
    if critical_secrets:
        sec_detail += f" (critical secret floor >= {CRITICAL_SECRET_FLOOR})"

    breakdown.append(
        {
            "category": "Source maps (.map) or high-entropy secrets",
            "score": sm_sec_score,
            "max": 25,
            "detail": sec_detail,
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
    critical_floor_applied = False
    if critical_secrets and total_score < CRITICAL_SECRET_FLOOR:
        total_score = CRITICAL_SECRET_FLOOR
        critical_floor_applied = True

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
        "critical_secret_floor_applied": critical_floor_applied,
        "breakdown": breakdown,
        "recommendations": recommendations,
    }


# --- Scan Orchestrator ---


def scan_target(
    target_path: Path, exclude: list[str] | None = None
) -> dict[str, Any]:
    """Run all 7 extractors across a local file or dist/ directory with provenance & --exclude."""
    started = time.perf_counter()
    target = target_path.resolve()
    base_dir = target if target.is_dir() else target.parent
    exclude_patterns = [p for p in (exclude or []) if p]

    all_scannable, all_maps = collect_target_files(target)
    if exclude_patterns:
        scannable_files, map_files = collect_target_files(
            target, exclude_patterns=exclude_patterns
        )
        files_excluded = (len(all_scannable) + len(all_maps)) - (
            len(scannable_files) + len(map_files)
        )
    else:
        scannable_files, map_files = all_scannable, all_maps
        files_excluded = 0

    files_meta: list[dict[str, Any]] = []
    api_merged: dict[str, dict[str, set[str]]] = {}
    vite_map_deps: set[str] = set()
    vite_asset_refs: set[str] = set()
    routes_all: set[str] = set()
    routes_internal: set[str] = set()
    route_sources: dict[str, set[str]] = {}
    roles_all: set[str] = set()
    roles_priv: set[str] = set()
    perm_matrix: dict[str, set[str]] = {}
    rbac_sources: dict[str, set[str]] = {}
    feature_flags: set[str] = set()
    ff_sources: dict[str, set[str]] = {}
    infra_sql: set[str] = set()
    infra_cli: set[str] = set()
    infra_net: set[str] = set()
    infra_sources: dict[str, set[str]] = {}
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
                    ep, {"methods": set(), "query_params": set(), "sources": set()}
                )
                slot["methods"].update(info["methods"])
                slot["query_params"].update(info["query_params"])
                slot["sources"].add(rel)

        # 2. Vite chunks (all scannable)
        vite_res = extract_vite_chunks(text)
        vite_map_deps.update(vite_res["map_deps"])
        vite_asset_refs.update(vite_res["asset_refs"])

        # 3-6. Routes, RBAC, Feature flags, Infra leaks (skip CSS)
        if ext != ".css":
            rt_res = extract_routes(text)
            routes_all.update(rt_res["all"])
            routes_internal.update(rt_res["internal"])
            for rt in rt_res["all"]:
                route_sources.setdefault(rt, set()).add(rel)

            rbac_res = extract_rbac(text)
            roles_all.update(rbac_res["roles"])
            roles_priv.update(rbac_res["privileged_roles"])
            for role in rbac_res["roles"]:
                rbac_sources.setdefault(role, set()).add(rel)
            for role, perms in rbac_res["permission_matrix"].items():
                perm_matrix.setdefault(role, set()).update(perms)

            ff_res = extract_feature_flags(text)
            feature_flags.update(ff_res)
            for flag in ff_res:
                ff_sources.setdefault(flag, set()).add(rel)

            infra_res = extract_infra_leaks(text)
            infra_sql.update(infra_res["sql_db"])
            infra_cli.update(infra_res["cli_ops"])
            infra_net.update(infra_res["internal_net"])
            for bucket in ("sql_db", "cli_ops", "internal_net"):
                for item in infra_res[bucket]:
                    infra_sources.setdefault(item, set()).add(rel)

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

    api_sources_map = {
        ep: sorted(info["sources"]) for ep, info in sorted(api_merged.items())
    }
    routes_sources_map = {r: sorted(fs) for r, fs in sorted(route_sources.items())}
    rbac_sources_map = {r: sorted(fs) for r, fs in sorted(rbac_sources.items())}
    ff_sources_map = {fl: sorted(fs) for fl, fs in sorted(ff_sources.items())}
    infra_sources_map = {item: sorted(fs) for item, fs in sorted(infra_sources.items())}

    findings: dict[str, Any] = {
        "files": files_meta,
        "api_endpoints": {
            ep: {
                "methods": sorted(info["methods"]),
                "query_params": sorted(info["query_params"]),
                "sources": sorted(info["sources"]),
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
            "sources": routes_sources_map,
        },
        "rbac": {
            "roles": sorted(roles_all),
            "privileged_roles": sorted(roles_priv),
            "permission_matrix": {
                r: sorted(p) for r, p in sorted(perm_matrix.items())
            },
            "sources": rbac_sources_map,
        },
        "feature_flags": sorted(feature_flags),
        "feature_flag_sources": ff_sources_map,
        "infra_leaks": {
            "sql_db": sorted(infra_sql),
            "cli_ops": sorted(infra_cli),
            "internal_net": sorted(infra_net),
            "sources": infra_sources_map,
        },
        "source_maps": source_maps,
        "secrets": secrets,
        "sources": {
            "api_endpoints": api_sources_map,
            "routes": routes_sources_map,
            "rbac": rbac_sources_map,
            "feature_flags": ff_sources_map,
            "infra_leaks": infra_sources_map,
            "source_maps": sorted({sm["file"] for sm in source_maps}),
            "secrets": sorted({sec["file"] for sec in secrets}),
        },
    }

    risk = calculate_risk_score(findings)
    warnings: list[str] = []
    if not files_meta:
        supported = ", ".join(sorted(SCANNABLE_EXTENSIONS | {".map"}))
        warnings.append(
            f"WARNING: No supported SPA/build files found in '{target_path}' "
            f"(supported extensions: {supported}). Risk score 0/100 does not indicate a verified clean build."
        )

    actionable_secret_count = sum(
        1 for sec in findings["secrets"] if sec.get("severity") != "info"
    )
    public_key_count = sum(
        1 for sec in findings["secrets"] if sec.get("severity") == "info"
    )

    elapsed_ms = round((time.perf_counter() - started) * 1000, 2)

    return {
        "tool": "preauth-lens",
        "version": VERSION,
        "mode": "scan",
        "target": str(target_path),
        "excluded_patterns": exclude_patterns,
        "elapsed_ms": elapsed_ms,
        "warnings": warnings,
        "summary": {
            "files_scanned": len(files_meta),
            "files_excluded": files_excluded,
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
            "secrets": actionable_secret_count,
            "public_client_keys": public_key_count,
        },
        "risk": risk,
        "findings": findings,
    }


# --- Terminal Output Formatter ---


def _fmt_sources_tag(sources: list[str] | None) -> str:
    if not sources:
        return ""
    if len(sources) <= 2:
        return f"  [src: {', '.join(sources)}]"
    return f"  [src: {', '.join(sources[:2])} (+{len(sources) - 2})]"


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
    excl_note = (
        f", {s['files_excluded']} excluded"
        if s.get("files_excluded", 0) > 0
        else ""
    )
    lines.append(
        f"Scanned     : {s['files_scanned']} file(s){excl_note} ({result['elapsed_ms']} ms)"
    )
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
            src_str = _fmt_sources_tag(meta.get("sources"))
            lines.append(f"  - [{m_str:<10}] {ep}{q_str}{src_str}")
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
        rt_sources = f["routes"].get("sources", {})
        for route in f["routes"]["all"]:
            mark = " [INTERNAL/PRIVILEGED]" if route in internal_set else ""
            src_str = _fmt_sources_tag(rt_sources.get(route))
            lines.append(f"  - {route}{mark}{src_str}")
    else:
        lines.append("  (None detected)")

    lines.append("")
    lines.append(
        f"[4. RBAC & Roles ({s['roles']} role(s), {s['privileged_roles']} privileged)]"
    )
    if f["rbac"]["roles"]:
        priv_set = set(f["rbac"]["privileged_roles"])
        rbac_sources = f["rbac"].get("sources", {})
        role_tags = [
            f"{r}*" if r in priv_set else r for r in f["rbac"]["roles"]
        ]
        lines.append(f"  Roles: {', '.join(role_tags)} (* = privileged)")
        if rbac_sources:
            all_rbac_files = sorted(
                {sf for flist in rbac_sources.values() for sf in flist}
            )
            lines.append(f"  Sources: {', '.join(all_rbac_files)}")
        if f["rbac"]["permission_matrix"]:
            lines.append("  Permission Matrix:")
            for role, perms in f["rbac"]["permission_matrix"].items():
                src_str = _fmt_sources_tag(rbac_sources.get(role))
                lines.append(f"    * {role}: {', '.join(perms)}{src_str}")
    else:
        lines.append("  (None detected)")

    lines.append("")
    lines.append(f"[5. Feature Flags ({s['feature_flags']})]")
    if f["feature_flags"]:
        ff_sources = f.get("feature_flag_sources", {})
        for flag in f["feature_flags"]:
            src_str = _fmt_sources_tag(ff_sources.get(flag))
            lines.append(f"  - {flag}{src_str}")
    else:
        lines.append("  (None detected)")

    lines.append("")
    lines.append(f"[6. Internal Infra / CLI / DB Leaks ({s['infra_leaks']})]")
    if s["infra_leaks"] > 0:
        inf_sources = f["infra_leaks"].get("sources", {})
        for label, key in (
            ("SQL/DB", "sql_db"),
            ("CLI/Ops", "cli_ops"),
            ("Internal Net", "internal_net"),
        ):
            for entry in f["infra_leaks"][key]:
                src_str = _fmt_sources_tag(inf_sources.get(entry))
                lines.append(f"  - [{label}] {entry}{src_str}")
    else:
        lines.append("  (None detected)")

    lines.append("")
    pub_count = s.get("public_client_keys", 0)
    pub_suffix = f", {pub_count} Public Client Key(s) [info]" if pub_count else ""
    lines.append(
        f"[7. Source Maps ({s['source_maps']}) & Secrets ({s['secrets']}){pub_suffix}]"
    )
    if f["source_maps"]:
        for sm in f["source_maps"]:
            lines.append(
                f"  - [SourceMap:{sm['kind']}] {sm['file']} -> {sm['source_map']}"
            )
    if f["secrets"]:
        for sec in f["secrets"]:
            key_hint = f" key={sec['key']}" if sec.get("key") else ""
            if sec.get("severity") == "info":
                prov = sec.get("provider") or sec["kind"]
                lines.append(
                    f"  - [PublicKey:{prov} (info)] {sec['file']}{key_hint} "
                    f"preview={sec['preview']} len={sec['length']}"
                )
            else:
                sev_tag = f" ({sec['severity']})" if sec.get("severity") else ""
                lines.append(
                    f"  - [Secret:{sec['kind']}{sev_tag}] {sec['file']}{key_hint} "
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


def diff_targets(
    old_path: Path, new_path: Path, exclude: list[str] | None = None
) -> dict[str, Any]:
    """
    Compare two local build directories or JS/HTML files semantically.
    Ignores minified variable name mangling while reporting real API, chunk,
    route, RBAC, feature flag, infra leak, source map, and secret changes.
    """
    started = time.perf_counter()
    old_scan = scan_target(old_path, exclude=exclude)
    new_scan = scan_target(new_path, exclude=exclude)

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


def _method_badge_html(method: str) -> str:
    m = method.upper()
    cls = {
        "GET": "m-get",
        "POST": "m-post",
        "PUT": "m-put",
        "PATCH": "m-put",
        "DELETE": "m-del",
    }.get(m, "m-other")
    return f'<span class="mbadge {cls}">{_esc(m)}</span>'


def _render_html_shell(
    title: str,
    mode_badge: str,
    subtitle: str,
    sidebar_top_html: str,
    nav_counts: dict[str, int],
    top_extra_html: str,
    sections_html: str,
) -> str:
    """Wrap escaped report body in a zero-CDN, dark/light two-pane DevSecOps workbench."""
    nav_specs = [
        ("all", "All Findings", nav_counts.get("all", 0)),
        ("api", "API Endpoints", nav_counts.get("api", 0)),
        ("chunks", "Chunks & Files", nav_counts.get("chunks", 0)),
        ("routes", "Routes", nav_counts.get("routes", 0)),
        ("rbac", "RBAC & Roles", nav_counts.get("rbac", 0)),
        ("flags", "Feature Flags", nav_counts.get("flags", 0)),
        ("infra", "Infra Leaks", nav_counts.get("infra", 0)),
        ("secrets", "Maps & Secrets", nav_counts.get("secrets", 0)),
    ]
    nav_buttons_html = "".join(
        f'<button class="filter-btn{" active" if key == "all" else ""}" type="button" data-cat="{key}">'
        f'<span>{label}</span><span class="nav-count">{_esc(cnt)}</span></button>'
        for key, label, cnt in nav_specs
    )

    return f"""<!doctype html>
<html lang="en" data-theme="dark">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; img-src 'none'; connect-src 'none'; font-src 'none'; object-src 'none'; base-uri 'none';" />
  <title>{_esc(title)}</title>
  <style>
    :root {{
      --bg: #09090b;
      --surface: #111113;
      --surface-alt: #18181b;
      --surface-hover: #202024;
      --border: #27272a;
      --border-strong: #3f3f46;
      --text: #f4f4f5;
      --text-2: #d4d4d8;
      --muted: #8b8b94;
      --accent: #e4e4e7;
      --accent-soft: rgba(255, 255, 255, 0.08);
      --low: #34d399;
      --med: #fbbf24;
      --high: #fb923c;
      --crit: #f87171;
      --add-bg: rgba(52, 211, 153, 0.12);
      --add-fg: #34d399;
      --rem-bg: rgba(248, 113, 113, 0.12);
      --rem-fg: #f87171;
      --chg-bg: rgba(251, 191, 36, 0.12);
      --chg-fg: #fbbf24;
      --post-bg: rgba(96, 165, 250, 0.13);
      --post-fg: #60a5fa;
      --display: "Cinzel", "Copperplate", "Copperplate Gothic Bold", "Constantia", "Palatino Linotype", Georgia, serif;
      --mono: "Cascadia Mono", "JetBrains Mono", Consolas, ui-monospace, SFMono-Regular, Menlo, Monaco, monospace;
      --sans: "Bahnschrift", "Segoe UI", -apple-system, BlinkMacSystemFont, Roboto, Helvetica, Arial, sans-serif;
    }}
    :root[data-theme="light"] {{
      --bg: #f6f6f7;
      --surface: #ffffff;
      --surface-alt: #f4f4f5;
      --surface-hover: #ebebee;
      --border: #e4e4e7;
      --border-strong: #d4d4d8;
      --text: #18181b;
      --text-2: #27272a;
      --muted: #71717a;
      --accent: #18181b;
      --accent-soft: rgba(24, 24, 27, 0.07);
      --low: #059669;
      --med: #b45309;
      --high: #c2410c;
      --crit: #dc2626;
      --add-bg: rgba(5, 150, 105, 0.10);
      --add-fg: #047857;
      --rem-bg: rgba(220, 38, 38, 0.10);
      --rem-fg: #b91c1c;
      --chg-bg: rgba(180, 83, 9, 0.10);
      --chg-fg: #b45309;
      --post-bg: rgba(37, 99, 235, 0.10);
      --post-fg: #1d4ed8;
    }}
    * {{ box-sizing: border-box; }}
    html, body {{
      margin: 0;
      padding: 0;
      background: var(--bg);
      color: var(--text);
      font-family: var(--sans);
      font-size: 13.5px;
      line-height: 1.45;
      -webkit-font-smoothing: antialiased;
    }}
    .topbar {{
      position: sticky;
      top: 0;
      z-index: 30;
      background: var(--surface);
      border-bottom: 1px solid var(--border);
    }}
    .topbar-inner {{
      max-width: 1440px;
      margin: 0 auto;
      padding: 10px 20px;
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 16px;
    }}
    .brand-row {{
      display: flex;
      align-items: center;
      gap: 10px;
      min-width: 0;
      flex-wrap: wrap;
    }}
    .brand-row h1 {{
      margin: 0;
      font-family: var(--display);
      font-variant-numeric: lining-nums tabular-nums;
      font-size: 1.12rem;
      font-weight: 700;
      letter-spacing: 0.08em;
      text-transform: uppercase;
      white-space: nowrap;
    }}
    .sep {{
      color: var(--border-strong);
      user-select: none;
    }}
    .target-path {{
      color: var(--muted);
      font-family: var(--mono);
      font-size: 0.78rem;
      overflow: hidden;
      text-overflow: ellipsis;
      white-space: nowrap;
      max-width: 560px;
    }}
    .pill {{
      display: inline-flex;
      align-items: center;
      padding: 2px 7px;
      border-radius: 4px;
      font-size: 0.7rem;
      font-weight: 600;
      font-family: var(--mono);
      letter-spacing: 0.03em;
      text-transform: uppercase;
      background: var(--surface-alt);
      color: var(--text-2);
      border: 1px solid var(--border);
      white-space: nowrap;
    }}
    .btn {{
      background: var(--surface-alt);
      color: var(--text-2);
      border: 1px solid var(--border);
      border-radius: 6px;
      padding: 5px 10px;
      font-size: 0.78rem;
      font-weight: 600;
      cursor: pointer;
      white-space: nowrap;
    }}
    .btn:hover {{
      background: var(--surface-hover);
      border-color: var(--border-strong);
      color: var(--text);
    }}
    .shell {{
      max-width: 1440px;
      margin: 0 auto;
      padding: 18px 20px 48px;
      display: grid;
      grid-template-columns: 296px minmax(0, 1fr);
      gap: 20px;
      align-items: start;
    }}
    .sidebar {{
      position: sticky;
      top: 62px;
      display: flex;
      flex-direction: column;
      gap: 12px;
    }}
    .panel {{
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: 8px;
      padding: 14px;
    }}
    .score-head {{
      display: flex;
      align-items: baseline;
      justify-content: space-between;
      gap: 8px;
      margin-bottom: 4px;
    }}
    .score-num {{
      font-family: var(--display);
      font-variant-numeric: lining-nums tabular-nums;
      font-size: 2rem;
      font-weight: 700;
      letter-spacing: 0.02em;
      line-height: 1.05;
    }}
    .score-band {{
      font-size: 0.74rem;
      font-weight: 700;
      text-transform: uppercase;
      letter-spacing: 0.04em;
      padding: 2px 7px;
      border-radius: 4px;
      border: 1px solid currentColor;
    }}
    .meta-strip {{
      display: flex;
      flex-wrap: wrap;
      gap: 10px;
      margin-top: 8px;
      padding-top: 8px;
      border-top: 1px solid var(--border);
      font-size: 0.76rem;
      color: var(--muted);
      font-family: var(--mono);
      font-variant-numeric: tabular-nums;
    }}
    .sev-low {{ color: var(--low); }}
    .sev-med {{ color: var(--med); }}
    .sev-high {{ color: var(--high); }}
    .sev-crit {{ color: var(--crit); }}
    .side-title {{
      font-family: var(--display);
      font-variant-numeric: lining-nums tabular-nums;
      font-size: 0.74rem;
      font-weight: 700;
      text-transform: uppercase;
      letter-spacing: 0.1em;
      color: var(--muted);
      margin: 0 0 11px;
    }}
    .bar-row {{
      margin-bottom: 9px;
    }}
    .bar-row:last-child {{
      margin-bottom: 0;
    }}
    .bar-head {{
      display: flex;
      justify-content: space-between;
      align-items: baseline;
      gap: 8px;
      font-size: 0.76rem;
      margin-bottom: 4px;
    }}
    .bar-name {{
      color: var(--text-2);
      overflow: hidden;
      text-overflow: ellipsis;
      white-space: nowrap;
    }}
    .bar-val {{
      font-family: var(--mono);
      font-size: 0.74rem;
      font-variant-numeric: tabular-nums;
      color: var(--muted);
      flex-shrink: 0;
    }}
    .bar-track {{
      width: 100%;
      height: 4px;
      background: var(--surface-alt);
      border-radius: 999px;
      overflow: hidden;
    }}
    .bar-fill {{
      height: 100%;
      background: var(--muted);
      border-radius: 999px;
    }}
    .bar-fill.sev-crit {{ background: var(--crit); }}
    .bar-fill.sev-high {{ background: var(--high); }}
    .bar-fill.sev-med {{ background: var(--med); }}
    .bar-fill.sev-low {{ background: var(--low); }}
    .filter-group {{
      display: flex;
      flex-direction: column;
      gap: 2px;
    }}
    .filter-btn {{
      width: 100%;
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 8px;
      background: transparent;
      color: var(--muted);
      border: 1px solid transparent;
      border-radius: 6px;
      padding: 6px 9px;
      font-size: 0.82rem;
      font-weight: 500;
      cursor: pointer;
      text-align: left;
    }}
    .filter-btn:hover {{
      background: var(--surface-alt);
      color: var(--text);
    }}
    .filter-btn.active {{
      background: var(--surface-alt);
      color: var(--text);
      border-color: var(--border-strong);
      font-weight: 600;
    }}
    .nav-count {{
      font-family: var(--mono);
      font-size: 0.73rem;
      font-variant-numeric: tabular-nums;
      color: var(--muted);
      background: var(--bg);
      border: 1px solid var(--border);
      padding: 1px 6px;
      border-radius: 999px;
    }}
    .filter-btn.active .nav-count {{
      color: var(--text);
      border-color: var(--border-strong);
    }}
    .workspace {{
      min-width: 0;
      display: flex;
      flex-direction: column;
      gap: 12px;
    }}
    .toolbar {{
      position: sticky;
      top: 52px;
      z-index: 20;
      background: var(--bg);
      padding: 4px 0 8px;
      display: flex;
      align-items: center;
      gap: 8px;
      flex-wrap: wrap;
    }}
    .search-box {{
      flex: 1 1 280px;
      padding: 7px 11px;
      border-radius: 6px;
      border: 1px solid var(--border);
      background: var(--surface);
      color: var(--text);
      font-size: 0.84rem;
      font-family: var(--sans);
      outline: none;
    }}
    .search-box:focus {{
      border-color: var(--border-strong);
    }}
    .match-count {{
      font-size: 0.76rem;
      color: var(--muted);
      font-family: var(--mono);
      font-variant-numeric: tabular-nums;
      padding: 0 4px;
    }}
    .banner {{
      background: var(--surface);
      border: 1px solid var(--border);
      border-left: 3px solid var(--text-2);
      border-radius: 6px;
      padding: 10px 14px;
    }}
    .banner-warn {{
      border-left-color: var(--high);
      background: var(--chg-bg);
    }}
    .banner-warn .banner-title {{
      color: var(--chg-fg);
    }}
    .banner-title {{
      font-size: 0.7rem;
      font-weight: 700;
      text-transform: uppercase;
      letter-spacing: 0.06em;
      color: var(--muted);
      margin-bottom: 2px;
    }}
    .banner-body {{
      font-size: 0.88rem;
      font-weight: 600;
    }}
    .card {{
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: 8px;
      overflow: hidden;
    }}
    .card-head {{
      display: flex;
      justify-content: space-between;
      align-items: center;
      gap: 8px;
      padding: 11px 15px;
      border-bottom: 1px solid var(--border);
      background: var(--surface);
    }}
    .card-head h2 {{
      margin: 0;
      font-family: var(--display);
      font-variant-numeric: lining-nums tabular-nums;
      font-size: 1.02rem;
      font-weight: 700;
      letter-spacing: 0.05em;
      text-transform: uppercase;
      display: flex;
      align-items: center;
      gap: 9px;
      line-height: 1.2;
    }}
    .sec-idx {{
      font-family: var(--mono);
      font-variant-numeric: lining-nums tabular-nums;
      font-size: 0.76rem;
      font-weight: 700;
      color: var(--muted);
      background: var(--surface-alt);
      border: 1px solid var(--border);
      padding: 2px 6px;
      border-radius: 4px;
      letter-spacing: 0.04em;
    }}
    .card-hint {{
      font-size: 0.74rem;
      color: var(--muted);
      font-family: var(--mono);
    }}
    .card-body {{
      padding: 10px 14px;
    }}
    .card-body-flush {{
      padding: 0;
    }}
    .remediation-card {{
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: 8px;
      padding: 10px 14px;
    }}
    .remediation-card summary {{
      cursor: pointer;
      font-family: var(--display);
      font-variant-numeric: lining-nums tabular-nums;
      font-size: 0.92rem;
      font-weight: 700;
      letter-spacing: 0.05em;
      text-transform: uppercase;
      color: var(--text);
      list-style: none;
      display: flex;
      align-items: center;
      justify-content: space-between;
    }}
    .remediation-card summary::-webkit-details-marker {{ display: none; }}
    .remediation-card[open] summary {{
      margin-bottom: 8px;
      padding-bottom: 8px;
      border-bottom: 1px solid var(--border);
    }}
    .rec-list {{
      margin: 0;
      padding-left: 18px;
      color: var(--text-2);
    }}
    .rec-list li {{
      margin-bottom: 4px;
      font-size: 0.82rem;
    }}
    .rec-list li:last-child {{ margin-bottom: 0; }}
    table {{
      width: 100%;
      border-collapse: collapse;
      font-size: 0.82rem;
    }}
    th, td {{
      text-align: left;
      padding: 6px 12px;
      border-bottom: 1px solid var(--border);
      vertical-align: middle;
      word-break: break-word;
    }}
    tr:last-child td {{ border-bottom: none; }}
    tbody tr:hover {{ background: var(--surface-alt); }}
    th {{
      color: var(--muted);
      font-size: 0.69rem;
      font-weight: 600;
      text-transform: uppercase;
      letter-spacing: 0.05em;
      background: var(--surface-alt);
      padding: 6px 12px;
    }}
    .mono {{
      font-family: var(--mono);
      font-size: 0.79rem;
    }}
    code {{
      font-family: var(--mono);
      font-size: 0.79rem;
      color: var(--text);
    }}
    .code-chip {{
      font-family: var(--mono);
      font-size: 0.75rem;
      background: var(--surface-alt);
      border: 1px solid var(--border);
      padding: 1px 6px;
      border-radius: 4px;
      display: inline-block;
    }}
    .src-cell {{
      color: var(--muted);
      font-family: var(--mono);
      font-size: 0.74rem;
      white-space: nowrap;
    }}
    .src-tag {{
      color: var(--muted);
      font-family: var(--mono);
      font-size: 0.73rem;
      margin-left: 8px;
    }}
    .mbadge {{
      display: inline-block;
      padding: 1px 6px;
      border-radius: 4px;
      font-size: 0.68rem;
      font-weight: 700;
      font-family: var(--mono);
      letter-spacing: 0.02em;
      margin-right: 3px;
    }}
    .m-get {{ background: var(--add-bg); color: var(--add-fg); }}
    .m-post {{ background: var(--post-bg); color: var(--post-fg); }}
    .m-put {{ background: var(--chg-bg); color: var(--chg-fg); }}
    .m-del {{ background: var(--rem-bg); color: var(--rem-fg); }}
    .m-other {{ background: var(--surface-alt); color: var(--muted); border: 1px solid var(--border); }}
    .badge {{
      display: inline-block;
      padding: 1px 6px;
      border-radius: 4px;
      font-size: 0.69rem;
      font-weight: 600;
      font-family: var(--mono);
      background: var(--surface-alt);
      color: var(--text-2);
      border: 1px solid var(--border);
      margin-right: 4px;
    }}
    .badge-add {{ background: var(--add-bg); color: var(--add-fg); border-color: transparent; }}
    .badge-rem {{ background: var(--rem-bg); color: var(--rem-fg); border-color: transparent; }}
    .badge-chg {{ background: var(--chg-bg); color: var(--chg-fg); border-color: transparent; }}
    .badge-warn {{ background: var(--rem-bg); color: var(--rem-fg); border-color: transparent; }}
    .list-clean {{
      list-style: none;
      padding: 0;
      margin: 0;
    }}
    .list-clean li {{
      padding: 6px 12px;
      border-bottom: 1px solid var(--border);
      font-size: 0.82rem;
      display: flex;
      align-items: baseline;
      justify-content: space-between;
      gap: 10px;
      flex-wrap: wrap;
      word-break: break-word;
    }}
    .list-clean li:hover {{ background: var(--surface-alt); }}
    .list-clean li:last-child {{ border-bottom: none; }}
    .li-main {{
      display: flex;
      align-items: center;
      gap: 6px;
      flex-wrap: wrap;
      min-width: 0;
    }}
    .table-scroll {{
      max-height: 400px;
      overflow-y: auto;
      scrollbar-width: thin;
      scrollbar-color: var(--border-strong) transparent;
    }}
    .list-scroll {{
      max-height: 280px;
      overflow-y: auto;
      scrollbar-width: thin;
      scrollbar-color: var(--border-strong) transparent;
    }}
    .workspace.single-cat .table-scroll,
    .workspace.single-cat .list-scroll {{
      max-height: 74vh;
    }}
    .table-scroll thead th {{
      position: sticky;
      top: 0;
      z-index: 2;
      box-shadow: inset 0 -1px 0 var(--border);
    }}
    .rbac-item {{
      padding: 10px 14px;
      border-bottom: 1px solid var(--border);
    }}
    .rbac-item:last-child {{ border-bottom: none; }}
    .rbac-item:hover {{ background: var(--surface-alt); }}
    .rbac-head {{
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 10px;
      margin-bottom: 6px;
    }}
    .rbac-perms {{
      display: flex;
      flex-wrap: wrap;
      gap: 5px;
      padding-left: 2px;
    }}
    details.fold-block {{
      border-bottom: 1px solid var(--border);
    }}
    details.fold-block:last-child {{
      border-bottom: none;
    }}
    details.fold-block summary {{
      cursor: pointer;
      padding: 7px 14px;
      font-size: 0.81rem;
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 10px;
      user-select: none;
      list-style: none;
      background: var(--surface);
    }}
    details.fold-block summary::-webkit-details-marker {{ display: none; }}
    details.fold-block summary:hover {{
      background: var(--surface-alt);
    }}
    details.fold-block[open] summary {{
      background: var(--surface-alt);
      border-bottom: 1px solid var(--border);
    }}
    .grp-left {{
      display: flex;
      align-items: center;
      gap: 8px;
      min-width: 0;
    }}
    .grp-caret {{
      font-family: var(--mono);
      font-size: 0.72rem;
      color: var(--muted);
      width: 12px;
      display: inline-block;
    }}
    details.fold-block[open] .grp-caret {{
      transform: rotate(90deg);
    }}
    .grp-name {{
      font-family: var(--mono);
      font-weight: 600;
      color: var(--text);
    }}
    .grp-right {{
      display: flex;
      align-items: center;
      gap: 5px;
      flex-shrink: 0;
    }}
    .flag-grid {{
      display: flex;
      flex-wrap: wrap;
      gap: 6px;
      padding: 10px 14px;
    }}
    .flag-pill {{
      display: inline-flex;
      align-items: center;
      gap: 6px;
      background: var(--surface-alt);
      border: 1px solid var(--border);
      border-radius: 6px;
      padding: 4px 9px;
      font-size: 0.8rem;
    }}
    .muted {{ color: var(--muted); font-size: 0.8rem; }}
    .empty-msg {{
      padding: 14px;
      margin: 0;
      color: var(--muted);
      font-size: 0.82rem;
    }}
    .empty-global {{
      text-align: center;
      padding: 32px;
      color: var(--muted);
      border: 1px dashed var(--border);
      border-radius: 8px;
    }}
    footer {{
      margin-top: 8px;
      padding-top: 12px;
      border-top: 1px solid var(--border);
      color: var(--muted);
      font-size: 0.74rem;
      font-family: var(--mono);
      display: flex;
      justify-content: space-between;
      flex-wrap: wrap;
      gap: 8px;
    }}
    [hidden] {{ display: none !important; }}
    @media (max-width: 960px) {{
      .shell {{
        grid-template-columns: 1fr;
      }}
      .sidebar {{
        position: static;
      }}
      .filter-group {{
        flex-direction: row;
        flex-wrap: wrap;
      }}
      .filter-btn {{
        width: auto;
      }}
    }}
  </style>
</head>
<body>
  <header class="topbar">
    <div class="topbar-inner">
      <div class="brand-row">
        <h1>preauth-lens</h1>
        <span class="pill">{_esc(mode_badge)}</span>
        <span class="pill">v{_esc(VERSION)}</span>
        <span class="sep">/</span>
        <span class="target-path" title="{_esc(subtitle)}">{_esc(subtitle)}</span>
      </div>
      <button id="theme-toggle" class="btn" type="button">Light Theme</button>
    </div>
  </header>

  <div class="shell">
    <aside class="sidebar">
      {sidebar_top_html}
      <nav class="panel" aria-label="Categories">
        <div class="side-title">Sections</div>
        <div class="filter-group" id="filter-group">
          {nav_buttons_html}
        </div>
      </nav>
    </aside>

    <div class="workspace" id="workspace">
      {top_extra_html}

      <div class="toolbar">
        <input id="search-input" class="search-box" type="search" placeholder="Filter endpoints, chunks, routes, roles, flags, source files..." aria-label="Search findings" />
        <span id="match-counter" class="match-count"></span>
      </div>

      <main id="report-sections" style="display:flex;flex-direction:column;gap:12px;">
        {sections_html}
      </main>
      <div id="empty-global" class="empty-global" hidden>No matching findings for the active filter.</div>

      <footer>
        <span>preauth-lens v{_esc(VERSION)} &middot; offline static audit</span>
        <span>zero CDN &middot; zero network requests</span>
      </footer>
    </div>
  </div>

  <script>
    (function () {{
      var root = document.documentElement;
      var workspaceEl = document.getElementById("workspace");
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
        if (workspaceEl) {{
          workspaceEl.classList.toggle("single-cat", activeCat !== "all");
        }}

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

          var folds = Array.prototype.slice.call(sec.querySelectorAll("details.fold-block"));
          folds.forEach(function (fold) {{
            var foldItems = Array.prototype.slice.call(fold.querySelectorAll(".finding-item"));
            var foldVisible = foldItems.filter(function (it) {{ return !it.hidden; }}).length;
            fold.hidden = foldItems.length > 0 && foldVisible === 0;
            if (query && foldVisible > 0) {{
              fold.open = true;
            }}
          }});

          sec.hidden = secMatches === 0;
          if (!sec.hidden) {{ visibleSections += 1; }}
        }});

        counterEl.textContent = query ? (visibleItems + " match(es)") : (visibleItems + " indexed");
        emptyGlobal.hidden = visibleSections > 0;
      }}

      themeBtn.addEventListener("click", function () {{
        var next = root.getAttribute("data-theme") === "dark" ? "light" : "dark";
        root.setAttribute("data-theme", next);
        themeBtn.textContent = next === "dark" ? "Light Theme" : "Dark Theme";
      }});

      filterGroup.addEventListener("click", function (ev) {{
        var btn = ev.target.closest ? ev.target.closest(".filter-btn") : ev.target;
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


def _html_sources_span(sources: list[str] | None) -> str:
    if not sources:
        return ""
    joined = ", ".join(sources[:2])
    if len(sources) > 2:
        joined += f" (+{len(sources) - 2})"
    return f'<span class="src-tag">{_esc(joined)}</span>'


def _render_api_rows_html(items: list[tuple[str, dict[str, Any]]]) -> str:
    rows: list[str] = []
    for ep, meta in items:
        methods = (
            "".join(_method_badge_html(m) for m in meta["methods"])
            if meta["methods"]
            else '<span class="muted">-</span>'
        )
        qparams = (
            "".join(f'<span class="badge">?{_esc(q)}</span>' for q in meta["query_params"])
            if meta["query_params"]
            else '<span class="muted">-</span>'
        )
        srcs = meta.get("sources") or []
        src_text = ", ".join(srcs[:2]) + (f" (+{len(srcs) - 2})" if len(srcs) > 2 else "")
        src_cell = f'<span class="src-cell">{_esc(src_text)}</span>' if srcs else '<span class="muted">-</span>'
        rows.append(
            f'<tr class="finding-item"><td style="width:110px;">{methods}</td>'
            f'<td><code>{_esc(ep)}</code></td>'
            f'<td style="width:160px;">{qparams}</td>'
            f'<td style="width:190px;">{src_cell}</td></tr>'
        )
    return (
        "<table><thead><tr><th>Method</th><th>Endpoint</th>"
        f"<th>Params</th><th>Source</th></tr></thead><tbody>{''.join(rows)}</tbody></table>"
    )


def _render_scan_html(result: dict[str, Any]) -> str:
    r = result["risk"]
    s = result["summary"]
    f = result["findings"]
    sev_cls = _risk_css_class(r["score"])

    # Sidebar: compact score card + tight 5-row score breakdown
    bars: list[str] = []
    for item in r["breakdown"]:
        pct = int(round((item["score"] / item["max"]) * 100)) if item["max"] else 0
        bar_cls = _risk_css_class(pct)
        bars.append(
            f'<div class="bar-row" title="{_esc(item["detail"])}">'
            f'<div class="bar-head">'
            f'<span class="bar-name">{_esc(item["category"])}</span>'
            f'<span class="bar-val">{_esc(item["score"])}/{_esc(item["max"])}</span></div>'
            f'<div class="bar-track"><div class="bar-fill {bar_cls}" style="width:{pct}%"></div></div>'
            f'</div>'
        )

    excl_str = f" &middot; {s['files_excluded']} excl" if s.get("files_excluded") else ""
    sidebar_top_html = (
        f'<div class="panel">'
        f'<div class="side-title">OPSEC Risk Score</div>'
        f'<div class="score-head">'
        f'<div class="score-num {sev_cls}">{_esc(r["score"])} / {_esc(r["max_score"])}</div>'
        f'<span class="score-band {sev_cls}">{_esc(r["band"])}</span>'
        f'</div>'
        f'<div class="meta-strip">'
        f'<span>{_esc(s["files_scanned"])} file(s){excl_str}</span>'
        f'<span>{_esc(result["elapsed_ms"])} ms</span>'
        f'</div>'
        f'</div>'
        f'<div class="panel">'
        f'<div class="side-title">Score Breakdown</div>'
        f'{"".join(bars)}'
        f'</div>'
    )

    warn_html = ""
    if result.get("warnings"):
        warn_items = "".join(
            f'<div class="banner-body" style="font-size:0.84rem;font-weight:500;">{_esc(w)}</div>'
            for w in result["warnings"]
        )
        warn_html = (
            f'<div class="banner banner-warn">'
            f'<div class="banner-title">WARNING</div>{warn_items}</div>'
        )

    recs_html = ""
    if r["recommendations"]:
        rec_items = "".join(f"<li>{_esc(rec)}</li>" for rec in r["recommendations"])
        recs_html = (
            f'<details class="remediation-card" open>'
            f'<summary><span>Blue Team Remediation Checklist</span>'
            f'<span class="card-hint">{_esc(len(r["recommendations"]))} action(s)</span></summary>'
            f'<ol class="rec-list">{rec_items}</ol></details>'
        )

    top_extra_html = f"{warn_html}{recs_html}"

    sections: list[str] = []

    # 1. API Endpoints (single clean flat table inside a fixed-height scrollable viewport)
    api_items_all = list(f["api_endpoints"].items())
    if api_items_all:
        wrap_cls = "table-scroll" if len(api_items_all) > 10 else ""
        table_html = _render_api_rows_html(api_items_all)
        api_body = f'<div class="{wrap_cls}">{table_html}</div>' if wrap_cls else table_html
        api_hint = f"{len(api_items_all)} endpoint(s)"
    else:
        api_body = '<p class="empty-msg">No API endpoints detected.</p>'
        api_hint = "0"
    sections.append(
        f'<section class="card" data-category="api">'
        f'<div class="card-head"><h2><span class="sec-idx">01</span> API Endpoints <span class="badge">{_esc(s["api_endpoints"])}</span></h2>'
        f'<span class="card-hint">{api_hint}</span></div>'
        f'<div class="card-body-flush">{api_body}</div></section>'
    )

    # 2. Chunks & Files
    file_rows = []
    for fm in f["files"]:
        va = fm.get("vite_asset")
        chunk_badge = (
            f'<span class="code-chip">{_esc(va["base"])}:{_esc(va["build_hash"])}</span>'
            if va
            else '<span class="muted">-</span>'
        )
        file_rows.append(
            f'<tr class="finding-item"><td><code>{_esc(fm["path"])}</code></td>'
            f"<td>{chunk_badge}</td><td class=\"mono\">{_esc(fm['size_bytes'])} B</td>"
            f'<td class="src-cell">{_esc(fm["sha256"][:16])}</td></tr>'
        )
    deps_html = ""
    if f["vite_chunks"]["map_deps"]:
        dep_count = len(f["vite_chunks"]["map_deps"])
        dep_items = "".join(
            f'<li class="finding-item"><span class="li-main"><span class="badge">mapDeps</span> '
            f'<code>{_esc(dep)}</code></span></li>'
            for dep in f["vite_chunks"]["map_deps"]
        )
        open_attr = " open" if dep_count <= 5 else ""
        deps_html = (
            f'<details class="fold-block"{open_attr} style="border-top:1px solid var(--border);">'
            f'<summary><span class="grp-left"><span class="grp-caret">&rsaquo;</span>'
            f'<span class="grp-name">__vite__mapDeps</span></span>'
            f'<span class="grp-right"><span class="badge">{_esc(dep_count)}</span></span></summary>'
            f'<ul class="list-clean">{dep_items}</ul></details>'
        )
    if file_rows:
        raw_files_table = (
            "<table><thead><tr><th>File</th><th>Vite Chunk</th><th>Size</th><th>SHA-256</th></tr></thead>"
            f"<tbody>{''.join(file_rows)}</tbody></table>"
        )
        files_table = (
            f'<div class="table-scroll">{raw_files_table}</div>'
            if len(file_rows) > 10
            else raw_files_table
        )
    else:
        files_table = '<p class="empty-msg">No supported files scanned.</p>'
    sections.append(
        f'<section class="card" data-category="chunks">'
        f'<div class="card-head"><h2><span class="sec-idx">02</span> Vite Chunks &amp; File Hashes <span class="badge">{_esc(s["files_scanned"])}</span></h2>'
        f'<span class="card-hint">{_esc(len(f["vite_chunks"]["map_deps"]))} lazy mapDeps</span></div>'
        f'<div class="card-body-flush">{files_table}{deps_html}</div></section>'
    )

    # 3. Routes (single clean flat list inside a fixed-height scrollable viewport when long)
    routes_all = f["routes"]["all"]
    int_set = set(f["routes"]["internal"])
    rt_sources = f["routes"].get("sources", {})
    if routes_all:
        route_items = []
        for rt in routes_all:
            tag = '<span class="badge badge-warn">INTERNAL</span>' if rt in int_set else ""
            route_items.append(
                f'<li class="finding-item"><span class="li-main"><code>{_esc(rt)}</code>{tag}</span>'
                f'{_html_sources_span(rt_sources.get(rt))}</li>'
            )
        list_html = f'<ul class="list-clean">{"".join(route_items)}</ul>'
        routes_body = f'<div class="list-scroll">{list_html}</div>' if len(routes_all) > 10 else list_html
        routes_hint = f"{s['internal_routes']} internal"
    else:
        routes_body = '<p class="empty-msg">No frontend routes detected.</p>'
        routes_hint = "0"
    sections.append(
        f'<section class="card" data-category="routes">'
        f'<div class="card-head"><h2><span class="sec-idx">03</span> Frontend Routes <span class="badge">{_esc(s["routes"])}</span></h2>'
        f'<span class="card-hint">{routes_hint}</span></div>'
        f'<div class="card-body-flush">{routes_body}</div></section>'
    )

    # 4. RBAC & Roles
    if f["rbac"]["roles"]:
        priv_set = set(f["rbac"]["privileged_roles"])
        rbac_sources = f["rbac"].get("sources", {})
        role_items = []
        for role in f["rbac"]["roles"]:
            tag = (
                '<span class="badge badge-warn">PRIVILEGED</span>'
                if role in priv_set
                else '<span class="badge">ROLE</span>'
            )
            perms = f["rbac"]["permission_matrix"].get(role, [])
            perm_block = (
                f'<div class="rbac-perms">'
                + "".join(f'<span class="code-chip">{_esc(p)}</span>' for p in perms)
                + "</div>"
                if perms
                else ""
            )
            role_items.append(
                f'<div class="finding-item rbac-item">'
                f'<div class="rbac-head"><span class="li-main">{tag} '
                f'<strong class="mono">{_esc(role)}</strong></span>'
                f'{_html_sources_span(rbac_sources.get(role))}</div>'
                f'{perm_block}</div>'
            )
        rbac_body = "".join(role_items)
    else:
        rbac_body = '<p class="empty-msg">No RBAC role maps detected.</p>'
    sections.append(
        f'<section class="card" data-category="rbac">'
        f'<div class="card-head"><h2><span class="sec-idx">04</span> RBAC &amp; Roles <span class="badge">{_esc(s["roles"])}</span></h2>'
        f'<span class="card-hint">{_esc(s["privileged_roles"])} privileged</span></div>'
        f'<div class="card-body-flush">{rbac_body}</div></section>'
    )

    # 5. Feature Flags (compact pill wrap)
    if f["feature_flags"]:
        ff_sources = f.get("feature_flag_sources", {})
        ff_items = "".join(
            f'<span class="finding-item flag-pill"><code>{_esc(flag)}</code>'
            f'{_html_sources_span(ff_sources.get(flag))}</span>'
            for flag in f["feature_flags"]
        )
        ff_body = f'<div class="flag-grid">{ff_items}</div>'
    else:
        ff_body = '<p class="empty-msg">No feature flags detected.</p>'
    sections.append(
        f'<section class="card" data-category="flags">'
        f'<div class="card-head"><h2><span class="sec-idx">05</span> Feature Flags <span class="badge">{_esc(s["feature_flags"])}</span></h2></div>'
        f'<div class="card-body-flush">{ff_body}</div></section>'
    )

    # 6. Infra / CLI / DB Leaks
    infra_items: list[str] = []
    inf_sources = f["infra_leaks"].get("sources", {})
    for label, key in (("SQL/DB", "sql_db"), ("CLI/Ops", "cli_ops"), ("Internal Net", "internal_net")):
        for entry in f["infra_leaks"][key]:
            infra_items.append(
                f'<li class="finding-item"><span class="li-main">'
                f'<span class="badge badge-warn">{_esc(label)}</span> '
                f'<code>{_esc(entry)}</code></span>{_html_sources_span(inf_sources.get(entry))}</li>'
            )
    infra_body = (
        f'<ul class="list-clean">{"".join(infra_items)}</ul>'
        if infra_items
        else '<p class="empty-msg">No internal infrastructure leaks detected.</p>'
    )
    sections.append(
        f'<section class="card" data-category="infra">'
        f'<div class="card-head"><h2><span class="sec-idx">06</span> Internal Infra / CLI / DB Leaks <span class="badge">{_esc(s["infra_leaks"])}</span></h2></div>'
        f'<div class="card-body-flush">{infra_body}</div></section>'
    )

    # 7. Source Maps & Secrets
    sm_sec_items: list[str] = []
    for sm in f["source_maps"]:
        sm_sec_items.append(
            f'<li class="finding-item"><span class="li-main">'
            f'<span class="badge badge-chg">SourceMap:{_esc(sm["kind"])}</span> '
            f'<code>{_esc(sm["file"])}</code> &rarr; <code>{_esc(sm["source_map"])}</code></span></li>'
        )
    for sec in f["secrets"]:
        key_hint = f' <span class="muted">key=</span><code>{_esc(sec["key"])}</code>' if sec.get("key") else ""
        if sec.get("severity") == "info":
            prov = sec.get("provider") or sec["kind"]
            sm_sec_items.append(
                f'<li class="finding-item"><span class="li-main">'
                f'<span class="badge">PublicKey:{_esc(prov)} (info)</span> '
                f'<code>{_esc(sec["preview"])}</code>{key_hint}</span>'
                f'<span class="src-cell">{_esc(sec["file"])} &middot; len={_esc(sec["length"])}</span></li>'
            )
        else:
            sm_sec_items.append(
                f'<li class="finding-item"><span class="li-main">'
                f'<span class="badge badge-warn">Secret:{_esc(sec["kind"])}</span> '
                f'<code>{_esc(sec["preview"])}</code>{key_hint}</span>'
                f'<span class="src-cell">{_esc(sec["file"])} &middot; H={_esc(sec["entropy"])}</span></li>'
            )
    sm_sec_body = (
        f'<ul class="list-clean">{"".join(sm_sec_items)}</ul>'
        if sm_sec_items
        else '<p class="empty-msg">No source maps or high-entropy secrets detected.</p>'
    )
    sec_total_badge = s["source_maps"] + len(f["secrets"])
    sections.append(
        f'<section class="card" data-category="secrets">'
        f'<div class="card-head"><h2><span class="sec-idx">07</span> Source Maps &amp; Secrets <span class="badge">{_esc(sec_total_badge)}</span></h2></div>'
        f'<div class="card-body-flush">{sm_sec_body}</div></section>'
    )

    total_nav_items = (
        s["api_endpoints"]
        + s["files_scanned"]
        + s["routes"]
        + s["roles"]
        + s["feature_flags"]
        + s["infra_leaks"]
        + sec_total_badge
    )
    nav_counts = {
        "all": total_nav_items,
        "api": s["api_endpoints"],
        "chunks": s["files_scanned"],
        "routes": s["routes"],
        "rbac": s["roles"],
        "flags": s["feature_flags"],
        "infra": s["infra_leaks"],
        "secrets": sec_total_badge,
    }

    return _render_html_shell(
        title=f"preauth-lens | OPSEC Scan Report - {result['target']}",
        mode_badge="OPSEC SCAN",
        subtitle=str(result["target"]),
        sidebar_top_html=sidebar_top_html,
        nav_counts=nav_counts,
        top_extra_html=top_extra_html,
        sections_html="".join(sections),
    )


def _render_diff_html(result: dict[str, Any]) -> str:
    r = result["risk"]
    s = result["summary"]
    d = result["diff"]
    delta_sign = "+" if r["score_delta"] > 0 else ""
    new_sev_cls = _risk_css_class(r["new_score"])

    sidebar_top_html = (
        f'<div class="panel">'
        f'<div class="side-title">OPSEC Score Delta</div>'
        f'<div class="score-head">'
        f'<div class="score-num {new_sev_cls}">{_esc(r["old_score"])} &rarr; {_esc(r["new_score"])}</div>'
        f'<span class="score-band {new_sev_cls}">{_esc(delta_sign + str(r["score_delta"]))}</span>'
        f'</div>'
        f'<div class="muted" style="margin-top:4px;">{_esc(r["new_band"])}</div>'
        f'<div class="meta-strip">'
        f'<span>{_esc(s["semantic_change_count"])} semantic diff(s)</span>'
        f'<span>{_esc(result["elapsed_ms"])} ms</span>'
        f'</div>'
        f'</div>'
        f'<div class="panel">'
        f'<div class="side-title">Release Pulse</div>'
        f'<div class="bar-row"><div class="bar-head"><span class="bar-name">Chunks</span>'
        f'<span class="bar-val">+{_esc(s["chunks_added"])} / ~{_esc(s["chunks_changed"])} / -{_esc(s["chunks_removed"])}</span></div></div>'
        f'<div class="bar-row"><div class="bar-head"><span class="bar-name">API Surface</span>'
        f'<span class="bar-val">+{_esc(s["api_added"])} / -{_esc(s["api_removed"])} / ~{_esc(s["api_changed"])}</span></div></div>'
        f'<div class="bar-row"><div class="bar-head"><span class="bar-name">Routes / RBAC</span>'
        f'<span class="bar-val">+{_esc(s["routes_added"] + s["roles_added"])} / -{_esc(s["routes_removed"] + s["roles_removed"])}</span></div></div>'
        f'</div>'
    )

    warn_html = ""
    if result.get("warnings"):
        warn_items = "".join(
            f'<div class="banner-body" style="font-size:0.84rem;font-weight:500;">{_esc(w)}</div>'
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
        m = "".join(_method_badge_html(x) for x in meta["methods"]) if meta["methods"] else '<span class="muted">-</span>'
        q = f" ?{','.join(meta['query_params'])}" if meta["query_params"] else ""
        api_items.append(
            f'<li class="finding-item"><span class="li-main">'
            f'<span class="badge badge-add">ADDED</span> {m} <code>{_esc(ep + q)}</code></span>'
            f'{_html_sources_span(meta.get("sources"))}</li>'
        )
    for ep, meta in api["removed"].items():
        m = "".join(_method_badge_html(x) for x in meta["methods"]) if meta["methods"] else '<span class="muted">-</span>'
        q = f" ?{','.join(meta['query_params'])}" if meta["query_params"] else ""
        api_items.append(
            f'<li class="finding-item"><span class="li-main">'
            f'<span class="badge badge-rem">REMOVED</span> {m} <code>{_esc(ep + q)}</code></span>'
            f'{_html_sources_span(meta.get("sources"))}</li>'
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
            f'<li class="finding-item"><span class="li-main">'
            f'<span class="badge badge-chg">CHANGED</span> <code>{_esc(ep)}</code></span>'
            f'<span class="src-cell">{_esc("; ".join(notes))}</span></li>'
        )
    api_body = (
        f'<ul class="list-clean">{"".join(api_items)}</ul>'
        if api_items
        else '<p class="empty-msg">No API endpoint changes.</p>'
    )
    api_diff_cnt = s["api_added"] + s["api_removed"] + s["api_changed"]
    sections.append(
        f'<section class="card" data-category="api">'
        f'<div class="card-head"><h2><span class="sec-idx">01</span> API Endpoints Diff <span class="badge">+{_esc(s["api_added"])} / -{_esc(s["api_removed"])} / ~{_esc(s["api_changed"])}</span></h2></div>'
        f'<div class="card-body-flush">{api_body}</div></section>'
    )

    # 2. Chunks & File Hashes Diff (fold UNCHANGED and mapDeps ~ into <details>)
    ch = d["chunks"]
    chunk_items: list[str] = []
    for item in ch["added"]:
        chunk_items.append(
            f'<li class="finding-item"><span class="li-main"><span class="badge badge-add">ADDED</span> '
            f'<code>{_esc(item["path"])}</code></span>'
            f'<span class="src-cell">{_esc(item["size_bytes"])} B &middot; sha256:{_esc(item["sha256"][:12])}</span></li>'
        )
    for item in ch["removed"]:
        chunk_items.append(
            f'<li class="finding-item"><span class="li-main"><span class="badge badge-rem">REMOVED</span> '
            f'<code>{_esc(item["path"])}</code></span>'
            f'<span class="src-cell">{_esc(item["size_bytes"])} B</span></li>'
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
            f'<li class="finding-item"><span class="li-main"><span class="badge badge-chg">CHANGED</span> '
            f'<code>{_esc(item["logical"])}</code></span>'
            f'<span class="src-cell">{_esc(h_info)} ({_esc(sd_str)} B)</span></li>'
        )
    md = d["map_deps"]
    for dep in md["added"]:
        chunk_items.append(
            f'<li class="finding-item"><span class="li-main"><span class="badge badge-add">mapDeps +</span> '
            f'<code>{_esc(dep)}</code></span></li>'
        )
    for dep in md["removed"]:
        chunk_items.append(
            f'<li class="finding-item"><span class="li-main"><span class="badge badge-rem">mapDeps -</span> '
            f'<code>{_esc(dep)}</code></span></li>'
        )

    chunks_body_parts: list[str] = []
    if chunk_items:
        chunks_body_parts.append(f'<ul class="list-clean">{"".join(chunk_items)}</ul>')
    elif not ch["unchanged"] and not md["changed"]:
        chunks_body_parts.append('<p class="empty-msg">No chunk changes.</p>')

    if md["changed"]:
        md_chg_items = "".join(
            f'<li class="finding-item"><span class="li-main"><span class="badge badge-chg">mapDeps ~</span> '
            f'<code>{_esc(dep["logical"])}</code></span>'
            f'<span class="src-cell">{_esc(dep["old"])} &rarr; {_esc(dep["new"])}</span></li>'
            for dep in md["changed"]
        )
        chunks_body_parts.append(
            f'<details class="fold-block">'
            f'<summary><span class="grp-left"><span class="grp-caret">&rsaquo;</span>'
            f'<span class="grp-name">mapDeps ~ hash rotations</span></span>'
            f'<span class="grp-right"><span class="badge">{_esc(len(md["changed"]))}</span></span></summary>'
            f'<ul class="list-clean">{md_chg_items}</ul></details>'
        )

    if ch["unchanged"]:
        unch_items = "".join(
            f'<li class="finding-item"><span class="li-main"><span class="badge">UNCHANGED</span> '
            f'<code>{_esc(item["path"])}</code></span></li>'
            for item in ch["unchanged"]
        )
        chunks_body_parts.append(
            f'<details class="fold-block">'
            f'<summary><span class="grp-left"><span class="grp-caret">&rsaquo;</span>'
            f'<span class="grp-name">UNCHANGED files &amp; chunks</span></span>'
            f'<span class="grp-right"><span class="badge">{_esc(len(ch["unchanged"]))}</span></span></summary>'
            f'<ul class="list-clean">{unch_items}</ul></details>'
        )

    chunks_diff_cnt = s["chunks_added"] + s["chunks_removed"] + s["chunks_changed"]
    sections.append(
        f'<section class="card" data-category="chunks">'
        f'<div class="card-head"><h2><span class="sec-idx">02</span> File &amp; Chunk Hashes <span class="badge">+{_esc(s["chunks_added"])} / -{_esc(s["chunks_removed"])} / ~{_esc(s["chunks_changed"])} / ={_esc(s["chunks_unchanged"])}</span></h2></div>'
        f'<div class="card-body-flush">{"".join(chunks_body_parts)}</div></section>'
    )

    # 3. Routes Diff
    rt = d["routes"]
    rt_items: list[str] = []
    int_add = set(rt["internal_added"])
    int_rem = set(rt["internal_removed"])
    for route in rt["added"]:
        tag = '<span class="badge badge-warn">INTERNAL</span>' if route in int_add else ""
        rt_items.append(
            f'<li class="finding-item"><span class="li-main"><span class="badge badge-add">ADDED</span> <code>{_esc(route)}</code>{tag}</span></li>'
        )
    for route in rt["removed"]:
        tag = '<span class="badge badge-warn">INTERNAL</span>' if route in int_rem else ""
        rt_items.append(
            f'<li class="finding-item"><span class="li-main"><span class="badge badge-rem">REMOVED</span> <code>{_esc(route)}</code>{tag}</span></li>'
        )
    rt_body = (
        f'<ul class="list-clean">{"".join(rt_items)}</ul>'
        if rt_items
        else '<p class="empty-msg">No frontend route changes.</p>'
    )
    rt_diff_cnt = s["routes_added"] + s["routes_removed"]
    sections.append(
        f'<section class="card" data-category="routes">'
        f'<div class="card-head"><h2><span class="sec-idx">03</span> Frontend Routes Diff <span class="badge">+{_esc(s["routes_added"])} / -{_esc(s["routes_removed"])}</span></h2></div>'
        f'<div class="card-body-flush">{rt_body}</div></section>'
    )

    # 4. RBAC Diff
    rb = d["rbac"]
    pm = rb["permission_matrix"]
    rb_items: list[str] = []
    for role in rb["roles_added"]:
        rb_items.append(
            f'<li class="finding-item"><span class="li-main"><span class="badge badge-add">ROLE +</span> <strong>{_esc(role)}</strong></span></li>'
        )
    for role in rb["roles_removed"]:
        rb_items.append(
            f'<li class="finding-item"><span class="li-main"><span class="badge badge-rem">ROLE -</span> <strong>{_esc(role)}</strong></span></li>'
        )
    for role, perms in pm["added"].items():
        rb_items.append(
            f'<li class="finding-item"><span class="li-main"><span class="badge badge-add">MATRIX +</span> '
            f'<strong>{_esc(role)}</strong>: <code>{_esc(", ".join(perms))}</code></span></li>'
        )
    for role, perms in pm["removed"].items():
        rb_items.append(
            f'<li class="finding-item"><span class="li-main"><span class="badge badge-rem">MATRIX -</span> '
            f'<strong>{_esc(role)}</strong>: <code>{_esc(", ".join(perms))}</code></span></li>'
        )
    for role, chg in pm["changed"].items():
        parts = []
        if chg["added"]:
            parts.append("+" + ",".join(chg["added"]))
        if chg["removed"]:
            parts.append("-" + ",".join(chg["removed"]))
        rb_items.append(
            f'<li class="finding-item"><span class="li-main"><span class="badge badge-chg">MATRIX ~</span> '
            f'<strong>{_esc(role)}</strong>: <code>{_esc(" ".join(parts))}</code></span></li>'
        )
    rb_body = (
        f'<ul class="list-clean">{"".join(rb_items)}</ul>'
        if rb_items
        else '<p class="empty-msg">No RBAC or role changes.</p>'
    )
    rb_diff_cnt = len(rb_items)
    sections.append(
        f'<section class="card" data-category="rbac">'
        f'<div class="card-head"><h2><span class="sec-idx">04</span> RBAC &amp; Roles Diff <span class="badge">+{_esc(s["roles_added"])} / -{_esc(s["roles_removed"])}</span></h2></div>'
        f'<div class="card-body-flush">{rb_body}</div></section>'
    )

    # 5. Feature Flags Diff
    ff = d["feature_flags"]
    ff_items = [
        f'<li class="finding-item"><span class="li-main"><span class="badge badge-add">ADDED</span> <code>{_esc(flag)}</code></span></li>'
        for flag in ff["added"]
    ] + [
        f'<li class="finding-item"><span class="li-main"><span class="badge badge-rem">REMOVED</span> <code>{_esc(flag)}</code></span></li>'
        for flag in ff["removed"]
    ]
    ff_body = (
        f'<ul class="list-clean">{"".join(ff_items)}</ul>'
        if ff_items
        else '<p class="empty-msg">No feature flag changes.</p>'
    )
    ff_diff_cnt = s["feature_flags_added"] + s["feature_flags_removed"]
    sections.append(
        f'<section class="card" data-category="flags">'
        f'<div class="card-head"><h2><span class="sec-idx">05</span> Feature Flags Diff <span class="badge">+{_esc(s["feature_flags_added"])} / -{_esc(s["feature_flags_removed"])}</span></h2></div>'
        f'<div class="card-body-flush">{ff_body}</div></section>'
    )

    # 6. Infra Leaks Diff
    inf = d["infra_leaks"]
    inf_items: list[str] = []
    for label, key in (("SQL/DB", "sql_db"), ("CLI/Ops", "cli_ops"), ("Internal Net", "internal_net")):
        for entry in inf[key]["added"]:
            inf_items.append(
                f'<li class="finding-item"><span class="li-main"><span class="badge badge-add">ADDED</span> '
                f'<span class="badge">{_esc(label)}</span> <code>{_esc(entry)}</code></span></li>'
            )
        for entry in inf[key]["removed"]:
            inf_items.append(
                f'<li class="finding-item"><span class="li-main"><span class="badge badge-rem">REMOVED</span> '
                f'<span class="badge">{_esc(label)}</span> <code>{_esc(entry)}</code></span></li>'
            )
    inf_body = (
        f'<ul class="list-clean">{"".join(inf_items)}</ul>'
        if inf_items
        else '<p class="empty-msg">No internal infrastructure leak changes.</p>'
    )
    inf_diff_cnt = s["infra_leaks_added"] + s["infra_leaks_removed"]
    sections.append(
        f'<section class="card" data-category="infra">'
        f'<div class="card-head"><h2><span class="sec-idx">06</span> Internal Infra / CLI / DB Diff <span class="badge">+{_esc(s["infra_leaks_added"])} / -{_esc(s["infra_leaks_removed"])}</span></h2></div>'
        f'<div class="card-body-flush">{inf_body}</div></section>'
    )

    # 7. Source Maps & Secrets Diff
    sm = d["source_maps"]
    sec = d["secrets"]
    sec_items: list[str] = []
    for item in sm["added"]:
        sec_items.append(
            f'<li class="finding-item"><span class="li-main"><span class="badge badge-add">SourceMap +</span> '
            f'<code>{_esc(item["file"])}</code> &rarr; <code>{_esc(item["source_map"])}</code></span></li>'
        )
    for item in sm["removed"]:
        sec_items.append(
            f'<li class="finding-item"><span class="li-main"><span class="badge badge-rem">SourceMap -</span> '
            f'<code>{_esc(item["file"])}</code> &rarr; <code>{_esc(item["source_map"])}</code></span></li>'
        )
    for item in sec["added"]:
        lbl = "PublicKey +" if item.get("severity") == "info" else "Secret +"
        sec_items.append(
            f'<li class="finding-item"><span class="li-main"><span class="badge badge-add">{lbl}</span> '
            f'<code>{_esc(item["preview"])}</code></span>'
            f'<span class="src-cell">{_esc(item["file"])} &middot; H={_esc(item["entropy"])}</span></li>'
        )
    for item in sec["removed"]:
        lbl = "PublicKey -" if item.get("severity") == "info" else "Secret -"
        sec_items.append(
            f'<li class="finding-item"><span class="li-main"><span class="badge badge-rem">{lbl}</span> '
            f'<code>{_esc(item["preview"])}</code></span>'
            f'<span class="src-cell">{_esc(item["file"])} &middot; H={_esc(item["entropy"])}</span></li>'
        )
    sec_body = (
        f'<ul class="list-clean">{"".join(sec_items)}</ul>'
        if sec_items
        else '<p class="empty-msg">No source map or secret changes.</p>'
    )
    sec_diff_cnt = len(sec_items)
    sections.append(
        f'<section class="card" data-category="secrets">'
        f'<div class="card-head"><h2><span class="sec-idx">07</span> Source Maps &amp; Secrets Diff <span class="badge">+{_esc(s["source_maps_added"] + s["secrets_added"])} / -{_esc(s["source_maps_removed"] + s["secrets_removed"])}</span></h2></div>'
        f'<div class="card-body-flush">{sec_body}</div></section>'
    )

    nav_counts = {
        "all": s["semantic_change_count"],
        "api": api_diff_cnt,
        "chunks": chunks_diff_cnt,
        "routes": rt_diff_cnt,
        "rbac": rb_diff_cnt,
        "flags": ff_diff_cnt,
        "infra": inf_diff_cnt,
        "secrets": sec_diff_cnt,
    }

    return _render_html_shell(
        title=f"preauth-lens | Semantic JS Diff - {result['old_target']} -> {result['new_target']}",
        mode_badge="SEMANTIC DIFF",
        subtitle=f"{result['old_target']}  ->  {result['new_target']}",
        sidebar_top_html=sidebar_top_html,
        nav_counts=nav_counts,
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
    scan_p.add_argument(
        "--exclude",
        action="append",
        default=[],
        metavar="GLOB",
        help="Exclude files matching GLOB pattern (repeatable, e.g. --exclude '*vendor*')",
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
    diff_p.add_argument(
        "--exclude",
        action="append",
        default=[],
        metavar="GLOB",
        help="Exclude files matching GLOB pattern (repeatable, e.g. --exclude '*vendor*')",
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
            result = scan_target(Path(args.target), exclude=args.exclude)
        except FileNotFoundError as exc:
            print(f"Error: {exc}", file=sys.stderr)
            return 1

        _emit_outputs(result, format_scan_terminal, args.json_out, args.html_out)
        if args.fail_above is not None and result["risk"]["score"] > args.fail_above:
            return 2
        return 0

    if args.command == "diff":
        try:
            result = diff_targets(
                Path(args.old_target), Path(args.new_target), exclude=args.exclude
            )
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
