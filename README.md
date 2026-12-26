# preauth-lens

**Offline SPA OPSEC auditor and noise-free semantic JS diff CLI.**

Modern React/Vite/Webpack Single Page Applications (SPAs) often ship the entire application bundle (`dist/`) to unauthenticated visitors before login. `preauth-lens` inspects local build artifacts to surface pre-auth OPSEC exposure—API endpoints, RBAC matrices, internal routes, feature flags, operational/CLI/SQL leaks, source maps, and high-entropy secrets—and computes noise-free semantic diffs between two releases without tripping over minified variable mangling (`e, t, n` -> `a, b, c`).

> **Scope Boundary (Strict — Path A Architecture):**
> - The core `preauth_lens/` package performs **100% offline static analysis** on local files and `dist/` directories only. Every module inside `preauth_lens/` imports zero networking libraries (`urllib`, `http`, `socket`, `ssl` are verified absent across the entire package via AST tests), makes zero remote requests, and has zero third-party dependencies (Python 3.11+ standard library only).
> - Optional companion CLI `preauth_fetch.py` (`preauth-lens-fetch`) lives in a completely separate module to download a read-only same-origin static snapshot (`index.html` + `<script src>`, `<link rel="stylesheet">`, `<link rel="modulepreload">`) with fail-closed SSRF IP pinning and strict file/request/byte caps, then optionally hands off to `preauth_lens`. It never calls `/api/` endpoints or performs brute-force discovery.

---

## Key Capabilities

- **`scan` (Single Bundle or `dist/` Audit):**
  - **Context-Aware API Surface:** Extracts explicit `/api/*`, `/v1/*`, `/graphql` endpoints, HTTP-context full backend URLs (tracking distinct `origins`), template interpolations including function calls (``fetch(`/api/v1/users/${encodeURIComponent(id)}`)``), `axios({ method, url })` config objects, multi-part string concatenations (`"/api/" + "v1/" + "users/export"`), and relative HTTP client calls while rejecting bare non-API string literals (`/en/about-us`, `/legal/privacy-policy`, XPath/regex strings, static files, and MIME types).
  - **Chunk & Runtime Config Awareness:** Catalogs Vite (`__vite__mapDeps`, 8-char `base64url` hashes with `-`/`_`) and Webpack/Next.js dotted chunk hashes (`main.a1b2c3d4.js`), streams SHA-256 hashes for large `.map` files, skips escaping symlinks, and scans known runtime config JSON files (`config.json`, `runtime-config.json`, `env.json`, `app-config.json`, `settings.json`).
  - **Routes, RBAC, Flags, Infra & Secrets:** Detects SPA routes (including JSX `<Link>`, `<NavLink>`, `<Navigate>`, and React Router v6 nested `children`), 2-tier minify-independent RBAC roles & enterprise permission matrices (`resource:action`, `resource.action`, `CAN_*`/`PERM_*`), balanced-brace nested `featureFlags` blocks and SDK calls (`isFeatureEnabled`, `useFlag`, `ldClient.variation`, `.isEnabled`), case-insensitive SQL/CLI/RFC1918/IPv6-ULA/internal-TLD leaks (filtering ASN.1 OIDs, version strings, and `chrome.storage.local`), valid `sourceMappingURL` directives / `.map` files, and secrets (live critical provider secrets enforce a `>= 75 [Critical]` floor; public client keys like Stripe `pk_live_`, Firebase `AIza...`, and Supabase `anon` JWTs—even under `apiKey`—are separated as `info` with 0 risk penalty).
  - **Calibrated Scoring & Custom Rules (`--config`):** Legitimate public/auth/health endpoints (`/api/v1/auth/login`, `/health`, `/public/*`) are inventoried without penalizing a clean login shell. Project- or locale-specific roles, route prefixes, CLI flags, and endpoint allowlists can be layered cleanly via `--config <rules.json>`.
- **`diff` (Noise-Free Semantic JS Diff):**
  - Ignores esbuild/Rollup minified identifier mangling (`e,t,n` -> `a,b,c`) and Vite/Webpack chunk hash rotation (`index-A1B2C3D4.js` -> `index-E5F6G7H8.js`, `Alerts-Cc3G-jA-.js` -> `Alerts-Xy9Z_kB-.js`).
  - Reports only meaningful `added` / `removed` / `changed` sets across APIs, routes, roles, feature flags, infra leaks, source maps, and secrets.
  - Generates an automatic one-line **deploy summary** from chunk hash changes (e.g., `CSS unchanged, JS-only update + 1 new chunk added`).
- **CI/CD & Reporting:**
  - `--json <file_or_->` for machine-readable pipeline output (`-` writes to stdout).
  - `--sarif <report.sarif>` for **SARIF 2.1.0** output ready for GitHub Code Scanning / Security tab upload.
  - `--html <report.html>` for a single-file, zero-CDN, **SHA-256 CSP-hardened** (`script-src 'sha256-...'`, `form-action 'none'`), XSS-safe interactive report (live search, category filters, collapsible `<details>` for unchanged/mapDeps noise, dark/light toggle) supporting both `scan` and `diff`.
  - `--exclude <glob>` (repeatable) to filter vendor or baseline bundles (`--exclude "*vendor*" --exclude "*react-dom*"`).
  - `--config <path.json>` to add custom roles, route segments, feature flag keywords, CLI flags, or public/ignored endpoint patterns.
  - `--fail-above <0-100>` exits with code `2` when the OPSEC risk score exceeds your threshold (`0` otherwise).
  - `--fail-on-regression` (`diff` mode) exits with code `2` when `score_delta > 0` or new secrets, internal infra leaks, or source maps are introduced — ideal for legacy SPAs that cannot yet pass a strict absolute threshold.

---

## Installation

Requires **Python 3.11+** (tested on Python 3.13, zero external dependencies).

```bash
# Recommended: install globally as a standalone CLI (Linux / Kali / macOS / Windows)
pipx install .

# Or editable install inside a virtualenv
pip install -e .

# Or run directly without installation
python3 -m preauth_lens --help
python3 preauth_lens.py --help
```

---

## Quick Start

```bash
# Audit a local Vite/React/Webpack build directory
preauth-lens scan ./tests/fixtures/v1_dist

# Generate JSON + SARIF + self-contained HTML report and enforce a CI risk gate
preauth-lens scan ./tests/fixtures/v1_dist \
  --json report.json \
  --sarif report.sarif \
  --html report.html \
  --fail-above 50

# Apply project-specific ruleset or allowlist
preauth-lens scan ./dist --config .preauth-lens.json --exclude "*vendor*"

# Compare two builds semantically (directories or single .js files)
preauth-lens diff ./tests/fixtures/v1_dist ./tests/fixtures/v2_dist \
  --json diff.json \
  --sarif diff.sarif \
  --html diff.html
```

### Optional `--config` JSON Schema

```json
{
  "extra_roles": ["org_auditor"],
  "extra_privileged_roles": ["org_admin"],
  "extra_internal_route_segments": ["backstage"],
  "extra_nav_prefixes": ["portal"],
  "extra_flag_keywords": ["experiment"],
  "extra_cli_flags": ["--custom-ops-flag"],
  "public_endpoints": ["/api/v1/public/*"],
  "ignore_endpoints": ["/api/v1/telemetry"],
  "exclude": ["*vendor*"]
}
```

---

## Companion Static Asset Fetcher (`preauth-lens-fetch`)

For authorized remote or local staging audits where you do not have direct access to `dist/`, use the separate `preauth-lens-fetch` CLI (`preauth_fetch.py`). It keeps the core `preauth_lens` package 100% offline while safely capturing a read-only same-origin static snapshot + `snapshot-meta.json`.

**Built-in Guardrails:**
- **Same-origin (+ optional `--allow-origin` CDN) static assets & `--follow-chunks`:** fetches `index.html` plus `<script src>`, `<link rel="stylesheet">`, `<link rel="modulepreload">`, `<link rel="preload" as="script|style">` assets (honoring `<base href>`), and inline `<script type="module">` chunk imports. Pass `--allow-origin https://cdn.example.com` (repeatable) for CDN-hosted SPA bundles under the exact same SSRF/IP-pinning and byte caps. Unlisted cross-origin links and root or sub-path `/api/` / `/graphql` paths are skipped and logged in `snapshot-meta.json`.
- **Fail-closed SSRF + DNS IP Pinning + HTTPS Downgrade Block + Zip-Bomb-Safe Gzip:** validates every DNS-resolved IP with `not addr.is_global`, pins TCP sockets directly to validated IPs (preserving `Host`, TLS SNI, and X.509 verification), blocks `https://` -> `http://` downgrade redirects, enforces a total per-request deadline (Slowloris protection), transparently handles `Content-Encoding: gzip` with a hard `max_bytes` decompressed cap, rejects SPA `200 OK text/html` fallbacks, appends `.js`/`.css` to extensionless assets, protects `snapshot-meta.json` & file/dir collisions, and sanitizes Windows reserved device names (`CON`, `NUL`, `COM1`, etc.).
- **Strict resource caps:** `--max-files 20` (defaults to `60` with `--follow-chunks`), `--max-requests` (caps total HTTP requests including 404/failed attempts), `--max-bytes 10485760` (10 MB), `--timeout 10`, and custom `--user-agent`.

```bash
# 1. Snapshot only (writes index.html, static assets, and snapshot-meta.json)
preauth-lens-fetch https://staging.example.com --out ./snapshots/v1

# 2. One-command fetch + lazy chunks + scan + HTML/JSON/SARIF report + CI gate
preauth-lens-fetch https://staging.example.com \
  --out ./snapshots/v1 \
  --follow-chunks \
  --scan --json opsec.json --sarif opsec.sarif --html opsec.html --fail-above 50

# 3. Fetch a new release and run a noise-free semantic diff against a previous snapshot
preauth-lens-fetch https://staging.example.com \
  --out ./snapshots/v2 \
  --follow-chunks \
  --diff ./snapshots/v1 --html diff.html

# 4. Local dev/lab server testing (explicit opt-in to loopback/private IPs)
preauth-lens-fetch http://127.0.0.1:4173 --allow-private --follow-chunks --out ./snapshots/local --scan
```

---

## Real Terminal Output Examples

### `scan` Output

```text
========================================================================
preauth-lens v1.5.1 | SPA OPSEC Audit Report
========================================================================
Target      : tests\fixtures\v1_dist
Scanned     : 4 file(s) (5.9 ms)
OPSEC Score : 91/100  [Critical (Pre-Auth OPSEC)]
------------------------------------------------------------------------
[Score Breakdown]
  - Pre-auth API endpoint density                16/25  (12 unique API endpoint(s) detected (2 public/auth, 10 protected))
  - Privileged roles & RBAC matrix               20/20  (4 role(s) (2 privileged), permission matrix: yes)
  - Feature flags & internal/stub routes         15/15  (5 feature flag(s), 4 internal/privileged route(s))
  - Internal infra / CLI / DB string leaks       15/15  (SQL/DB: 2, CLI: 1, Internal net: 2)
  - Source maps (.map) or high-entropy secrets   25/25  (1 source map indicator(s), 1 secret candidate(s))
```

### `diff` Output (`v1_dist` vs `v2_dist` — All Local Variables Mangled)

```text
========================================================================
preauth-lens v1.5.1 | Semantic JS Diff Report
========================================================================
Old            : tests\fixtures\v1_dist
New            : tests\fixtures\v2_dist
Elapsed        : 11.77 ms
Deploy Summary : CSS unchanged, JS-only update + 1 new chunk added
OPSEC Score    : 91 [Critical (Pre-Auth OPSEC)] -> 91 [Critical (Pre-Auth OPSEC)] (delta: 0)
Semantic Diff  : 3 change(s) (minified variable mangling filtered)
------------------------------------------------------------------------
[1. File & Chunk Hash Diff] (+1 / -0 / ~3 / =1)
  + ADDED     assets/ui-button-55667788.js (134 B, sha256:0bdf876bd44e) [hash:55667788]
  ~ CHANGED   assets/api-client.js (hash:11223344 -> 22334455, size:+99 B)
  ~ CHANGED   assets/index.js (hash:A1B2C3D4 -> E5F6G7H8, size:+91 B)
  ~ CHANGED   index.html (sha256:f9fe1a93813e -> 55e825cbef2b, size:+82 B)
  = UNCHANGED assets/index-99887766.css [hash:99887766]

[2. API Endpoints] (+2 / -1 / ~0)
  + [POST      ] /api/admin/webhooks/{param}/test
  + [GET       ] /api/v1/billing/invoices ?status,year
  - [PUT       ] /api/admin/system/backup
```

---

## Weighted OPSEC Risk Scoring (0-100)

| Category | Max Weight | Trigger Logic |
| :--- | :---: | :--- |
| Pre-auth API endpoint density | 25 | Protected (non-public/non-auth) endpoints: `0`: 0, `1-5`: +8, `6-25`: +16, `26+`: +25 |
| Privileged roles & RBAC matrix | 20 | Basic roles: +8, privileged roles: +14, privileged + matrix/3+ roles: +20 |
| Feature flags & internal/stub routes | 15 | Feature flags: +8, internal/privileged routes: +7 |
| Internal infra / CLI / DB leaks | 15 | 1 subtype: +8, 2 subtypes: +12, 3+ subtypes or 4+ hits: +15 |
| Source maps (`.map`) or high-entropy secrets | 25 | Source map: +12, actionable secrets: 1 (+18), 2-3 (+22), 4+ (+25), capped at 25; `critical` secrets (`AKIA`, `ghp_`, `xox*`, `sk_live_`, PEM private key with base64 body) enforce a `>= 75 [Critical]` total floor; `sk_test_` scores `high` without floor; public client keys (`pk_live_`, Firebase `AIza`, Supabase `anon`) score `0 [info]` |

- **Bands:** `0-24 Low` | `25-49 Medium` | `50-74 High` | `75-100 Critical (Pre-Auth OPSEC)`

---

## GitHub Actions CI/CD Gate + SARIF Example

```yaml
name: SPA Pre-Auth OPSEC Gate
on: [pull_request, push]
permissions:
  security-events: write
jobs:
  preauth-opsec:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-python@v5
        with: { python-version: "3.13" }
      - run: npm ci && npm run build
      - run: python -m preauth_lens scan ./dist --json opsec.json --sarif opsec.sarif --html opsec.html --fail-above 50
      - uses: github/codeql-action/upload-sarif@v3
        if: always()
        with:
          sarif_file: opsec.sarif
      - uses: actions/upload-artifact@v4
        if: always()
        with:
          name: preauth-opsec-report
          path: |
            opsec.json
            opsec.html
```

---

## Blue Team Remediation

When a build scores in the High or Critical band, the structural fix depends on your auth architecture:
- **Cookie / BFF / internal panels:** separate the minimal public login shell from the authenticated SPA bundle and gate authenticated assets at the reverse proxy layer (see [docs/nginx-auth-request.conf](docs/nginx-auth-request.conf) for an `auth_request` + `.map` block reference).
- **Stateless Bearer-JWT SPAs on static CDNs (Vercel, Cloudflare Pages, S3+CloudFront):** split the unauthenticated marketing/login app into a separate build/origin or strip internal admin routes, debug flags, and secrets at build time rather than disabling CDN caching.

---

## Project Layout & Tests

```text
preauth-lens/
├── preauth_lens/                 # 100% offline stdlib package (zero network imports)
│   ├── __init__.py               # Public API re-exports
│   ├── __main__.py               # `python -m preauth_lens` entrypoint
│   ├── _version.py               # Single source of truth for version
│   ├── patterns.py               # Constants & zero-backtracking regex patterns
│   ├── utils.py                  # Hashing, file collection, config & literal helpers
│   ├── scoring.py                # Calibrated 0-100 OPSEC risk scoring
│   ├── scanner.py                # Local build/file scan orchestrator
│   ├── diff.py                   # Noise-free semantic JS diff & deploy summary
│   ├── cli.py                    # CLI argument parser & runner
│   ├── extractors/               # api.py, chunks.py, routes.py, rbac.py, flags.py, infra.py, secrets.py
│   └── reporters/                # terminal.py, html.py (SHA-256 CSP), sarif.py (SARIF 2.1.0)
├── preauth_lens.py               # Thin CLI launcher for direct script execution
├── preauth_fetch.py              # Separate read-only same-origin static fetcher (SSRF-safe)
├── pyproject.toml                # Packaging metadata (dynamic version, CLI entrypoints)
├── LICENSE                       # MIT License
├── .gitignore
├── docs/
│   └── nginx-auth-request.conf   # Reference Nginx pre-auth SPA isolation config
├── tests/
│   ├── test_preauth_lens.py      # Unit, real-world FP calibration, SARIF, XSS, 550KB perf & E2E tests
│   ├── test_preauth_fetch.py     # Mock HTTP server SSRF, same-origin, cap & fetch->scan/diff tests
│   └── fixtures/
│       ├── v1_dist/              # Synthetic React/Vite v1 bundle
│       └── v2_dist/              # Synthetic v2 bundle (mangled vars + API & chunk diffs)
└── README.md
```

Run the full test suite:

```bash
python -m unittest discover -s tests -v
```

---

## License

MIT License — see [LICENSE](LICENSE).
