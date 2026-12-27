"""Constants and compiled zero-backtracking regex patterns for preauth-lens."""

from __future__ import annotations

import re

JS_EXTENSIONS = {".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx"}
CSS_EXTENSIONS = {".css"}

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

RUNTIME_CONFIG_JSON_NAMES = {
    "config.json",
    "runtime-config.json",
    "env.json",
    "app-config.json",
    "settings.json",
}

HIGH_SIGNAL_ROLES = {
    "superadmin",
    "super_admin",
    "admin",
    "sysadmin",
    "tenant_admin",
    "org_admin",
    "moderator",
    "auditor",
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
    "tenant",
}

PRIVILEGED_ROLES = {
    "superadmin",
    "super_admin",
    "root",
    "admin",
    "sysadmin",
    "tenant_admin",
    "org_admin",
    "owner",
    "staff",
}

KNOWN_ROLES = HIGH_SIGNAL_ROLES | AMBIGUOUS_ROLES

INTERNAL_ROUTE_SEGMENTS = {
    "admin",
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

PUBLIC_PREAUTH_ENDPOINT_REGEXES = (
    re.compile(
        r"^/(?:api(?:/v[0-9]+)?/|v[0-9]+/)?(?:auth/)?(?:login|signin|sign-in|logout|signout|register|signup|sign-up|refresh|refresh-token|token/refresh|forgot-password|reset-password|verify-email|csrf|session)(?:/|$)",
        re.IGNORECASE,
    ),
    re.compile(
        r"^/(?:api(?:/v[0-9]+)?/|v[0-9]+/)?(?:health|healthz|readyz|livez|status|ping|version|public(?:/|$))",
        re.IGNORECASE,
    ),
)

# --- Compiled Regex Patterns (Zero-Backtracking Anchors, Backtick-Aware) ---

RE_VITE_ASSET_HASH8 = re.compile(
    r"^(?P<base>.+)-(?P<hash>[A-Za-z0-9_-]{8})\.(?P<ext>js|mjs|css)$"
)

RE_VITE_ASSET_HASH_FALLBACK = re.compile(
    r"^(?P<base>.+)-(?P<hash>[A-Za-z0-9_]{6,16})\.(?P<ext>js|mjs|css)$"
)

RE_WEBPACK_ASSET_HASH = re.compile(
    r"^(?P<base>.+)\.(?P<hash>[0-9a-fA-F]{8,20}|[A-Za-z0-9_-]{8,16})(?:\.chunk)?\.(?P<ext>js|mjs|css)$"
)

RE_VITE_MAP_DEPS_START = re.compile(r"__vite__mapDeps[\s\S]{0,160}?\[")

RE_VITE_MAP_DEPS = re.compile(
    r"__vite__mapDeps[\s\S]{0,160}?\[([^\[\]]{1,4000})\]"
)

RE_ASSET_EXT_QUOTE = re.compile(r"\.(?:js|mjs|css)(?=[\"'`])")

RE_SIMPLE_QUOTED = re.compile(
    r'"([^"\\\n\r]{1,256})"|\'([^\'\\\n\r]{1,256})\'|`([^`\\\n\r]{1,256})`'
)

RE_TEMPLATE_EXPR = re.compile(r"\$\{[^}\n\r]{1,128}\}")

_TPL_INTERP = r"\$\{[^}\n\r]{1,128}\}"
_API_SEG_CH = r"[A-Za-z0-9_./:?&=%~,@+-]"
_API_BODY = (
    rf"(?:https?://[^/?#\s\"'`<>]+|{_TPL_INTERP})?"
    rf"/(?:{_TPL_INTERP}|{_API_SEG_CH}){{1,256}}"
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
    "module",
    "modules",
    "pages",
    "views",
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
    r"""(?:\bfetch|\baxios|\.\s*(?:get|post|put|patch|delete|head|options|request))\s*\(\s*$"""
    r"""|\b(?:apiUrl|baseURL|endpoint)\s*[:=]\s*$"""
    r"""|(?:\baxios|\brequest|\bfetch)\s*\(\s*\{[^;{}\n]{0,160}\b(?:url|uri)\s*:\s*$""",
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

RE_ROUTE_JSX_NAV = re.compile(
    rf"""<(?:Link|NavLink|Navigate|Redirect)\b[^>]{{1,160}}\bto\s*=\s*(?:\{{\s*)?(?:"(?P<dq>{_ROUTE_BODY})"|'(?P<sq>{_ROUTE_BODY})'|`(?P<bq>{_ROUTE_BODY})`)"""
)

RE_ROUTE_CHILDREN_START = re.compile(r"""\bchildren\s*:\s*\[""")

RE_ROUTE_REL_PATH = re.compile(
    r"""\bpath\s*:\s*(?:"(?P<dq>[A-Za-z0-9_:-][A-Za-z0-9_:/.-]{0,96})"|'(?P<sq>[A-Za-z0-9_:-][A-Za-z0-9_:/.-]{0,96})'|`(?P<bq>[A-Za-z0-9_:-][A-Za-z0-9_:/.-]{0,96})`)"""
)

RE_CUSTOM_NAV_ROUTE = re.compile(
    r"""(?P<q>["'`])(?P<route>/(?:modules)/[A-Za-z0-9_:/.\-${}]{1,120})(?P=q)"""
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

ENTERPRISE_PERM_ACTIONS = {
    "read",
    "write",
    "create",
    "update",
    "delete",
    "remove",
    "manage",
    "admin",
    "approve",
    "export",
    "view",
    "edit",
    "list",
    "execute",
    "all",
    "grant",
    "revoke",
}

RE_DOTTED_OR_UPPER_PERM_STR = re.compile(
    r"""(?P<q>["'`])(?:(?P<dres>[a-zA-Z][a-zA-Z0-9_-]{1,24})\.(?P<dact>[a-zA-Z]{2,16})|(?P<uperm>(?:CAN|PERM|ALLOW)_[A-Z0-9_]{3,40}))(?P=q)"""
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
    "mdi",
    "fa",
    "fas",
    "far",
    "fab",
    "lucide",
    "heroicons",
    "tabler",
    "ph",
    "ri",
    "bi",
    "bx",
    "ic",
    "uil",
    "carbon",
    "ion",
    "metric",
    "metrics",
    "stat",
    "stats",
    "i18n",
    "common",
    "nav",
    "menu",
    "label",
    "labels",
    "error",
    "errors",
    "validation",
    "toast",
    "modal",
    "page",
    "pages",
    "title",
    "btn",
    "button",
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

RE_FEATURE_FLAG_BLOCK_START = re.compile(
    r"""\b(?:featureFlags|FEATURE_FLAGS|feature_flags)["'`]?\s*[:=]\s*\{"""
)

RE_FEATURE_FLAG_KEY = re.compile(
    r"""(?:["'`]([A-Za-z0-9_.-]+)["'`]|([A-Za-z_][A-Za-z0-9_]*))\s*:"""
)

RE_FEATURE_FLAG_CALL = re.compile(
    r"""(?:\b(?:isFeatureEnabled|useFeatureFlag|hasFeature|getFeatureFlag|useFlag|getFlag)\s*\(|\.(?:variation|isEnabled)\s*\()\s*["'`]([A-Za-z0-9_.-]+)["'`]"""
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
    "flag",
    "flags",
    "feature",
    "features",
    "capability",
    "capabilities",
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
    "report",
    "reports",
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
    r"""\b(?:"""
    r"""REVOKE\s+(?:ALL|SELECT|INSERT|UPDATE|DELETE|USAGE|EXECUTE|CREATE|PRIVILEGES|[A-Z_, ]{2,40})\s+ON\s+[A-Za-z0-9_.]+(?:\s+FROM\s+[A-Za-z0-9_.]+)?"""
    r"""|GRANT\s+(?:ALL|SELECT|INSERT|UPDATE|DELETE|USAGE|EXECUTE|CREATE|PRIVILEGES|[A-Z_, ]{2,40})\s+ON\s+[A-Za-z0-9_.]+(?:\s+TO\s+[A-Za-z0-9_.]+)?"""
    r"""|DROP\s+TABLE\s+(?:IF\s+EXISTS\s+)?[A-Za-z0-9_.]+"""
    r"""|ALTER\s+ROLE\s+[A-Za-z0-9_.]+"""
    r"""|CREATE\s+USER\s+[A-Za-z0-9_.]+"""
    r"""|(?:(?i:revoke)\s+(?i:all|select|insert|update|delete|usage|execute|privileges)\s+(?i:on)\s+[A-Za-z0-9_.]+\s+(?i:from)\s+[A-Za-z0-9_.]+)"""
    r"""|(?:(?i:grant)\s+(?i:all|select|insert|update|delete|usage|execute|privileges)\s+(?i:on)\s+[A-Za-z0-9_.]+\s+(?i:to)\s+[A-Za-z0-9_.]+)"""
    r"""|(?:(?i:drop\s+table)\s+(?:(?i:if\s+exists)\s+[A-Za-z0-9_.]+|[A-Za-z0-9_.]+\s*;))"""
    r"""|(?:(?i:alter\s+role)\s+[A-Za-z0-9_.]+\s+(?i:with|set|rename)\b)"""
    r"""|(?:(?i:create\s+user)\s+(?:(?i:if\s+not\s+exists)\s+)?[A-Za-z0-9_.]+\s+(?i:with|identified)\b)"""
    r""")"""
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
    r"""|--(?:rotate-keys?|reset-db|force-sync|drop-all|sync-all)\b"""
    r""")"""
)

RE_RFC1918_IP = re.compile(
    r"""(?<![0-9.])(?:10\.(?:\d{1,3}\.){2}\d{1,3}|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3})(?::\d{1,5})?(?![0-9.])"""
)

RE_IPV6_PRIVATE = re.compile(
    r"""(?<![0-9A-Fa-f:])(?P<bracket>\[)?(?P<ip>(?:f[cd][0-9a-f]{2}|fe[89ab][0-9a-f]):[0-9a-f:]{2,35})(?(bracket)\])(?::\d{1,5})?(?![0-9A-Fa-f:])""",
    re.IGNORECASE,
)

NON_HOST_LOCAL_PREFIXES = {
    "chrome.storage",
    "browser.storage",
    "storage",
    "window",
    "navigator",
    "document",
    "self",
    "global",
    "globalthis",
    "session",
    "local",
    "intl",
    "dayjs",
    "moment",
}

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
    r"""(?://#|/\*#)\s*sourceMappingURL\s*=\s*([^\s*"'`]+)"""
)

RE_NAMED_SECRET = re.compile(
    r"""\b(?P<key>api[_-]?key|secret[_-]?key|client[_-]?secret|private[_-]?key|auth[_-]?token|access[_-]?token|signing[_-]?key|bearer[_-]?token|webhook[_-]?secret|supabase[_-]?(?:anon[_-]?)?key|encryption[_-]?key|master[_-]?key|jwt[_-]?secret|session[_-]?secret|sentry[_-]?dsn)\b\s*[:=]\s*(?P<q>["'`])(?P<val>[^"'`\s]{16,512})(?P=q)""",
    re.IGNORECASE,
)

RE_PREFIXED_TOKEN_ANCHOR = re.compile(
    r"""_(?:live|test|prod|secret|tok|key)_[A-Za-z0-9_-]{16,80}\b"""
)

RE_TOKEN_PREFIX_LEFT = re.compile(r"\b([A-Za-z]{2,10})$")

NON_SECRET_TOKEN_PREFIXES = {
    "btn",
    "lbl",
    "div",
    "span",
    "ui",
    "el",
    "id",
    "data",
    "css",
    "icon",
    "nav",
    "tab",
    "row",
    "col",
    "img",
    "svg",
    "form",
    "input",
    "modal",
    "card",
    "item",
    "chk",
    "rad",
    "sel",
    "txt",
    "box",
    "hdr",
    "ftr",
    "sec",
    "cls",
    "dom",
    "ref",
    "test",
    "mock",
    "spec",
    "unit",
    "e2e",
}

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
    r"(?P<val>-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----(?:\\n|\r?\n)+[A-Za-z0-9+/=]{16,64})"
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
