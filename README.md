# preauth-lens

**Offline SPA OPSEC auditor and noise-free semantic JS diff CLI.**

Modern React/Vite Single Page Applications (SPAs) often ship the entire application bundle (`dist/`) to unauthenticated visitors before login. `preauth-lens` inspects local build artifacts to surface pre-auth OPSEC exposure—API endpoints, RBAC matrices, internal routes, feature flags, operational/CLI/SQL leaks, source maps, and high-entropy secrets—and computes noise-free semantic diffs between two releases without tripping over minified variable mangling (`e, t, n` -> `a, b, c`).

> **Scope Boundary (Strict — Path A Architecture):**
> - Core engine `preauth_lens.py` performs **100% offline static analysis** on local files and `dist/` directories only. It imports zero networking libraries (`urllib`, `http`, `socket`, `ssl` are verified absent via AST test), makes zero remote requests, and has zero third-party dependencies (Python 3.11+ standard library only).
> - Optional companion CLI `preauth_fetch.py` (`preauth-lens-fetch`) lives in a completely separate module to download a read-only same-origin static snapshot (`index.html` + `<script src>`, `<link rel="stylesheet">`, `<link rel="modulepreload">`) with DNS-resolved SSRF protection and strict file/byte caps, then optionally hands off to `preauth_lens`. It never calls `/api/` endpoints or performs brute-force discovery.

---

## Key Capabilities

- **`scan` (Single Bundle or `dist/` Audit):**
  - Extracts explicit `/api/*`, `/v1/*`, `/graphql` endpoints, HTTP-context full backend URLs (`fetch("https://...")`), single-segment HTTP client calls (`api.get("/users")`, ``fetch(`${API}/health`)``), simple string concatenations (`fetch("/api/" + "v1/secret")`), and relative REST paths while filtering static/source files (`.ts`/`.tsx`/`.jsx`), MIME types, and custom-router navigation paths (`/modul/*`, `/uygulamalar/*`).
  - Catalogs Vite chunk manifests (`__vite__mapDeps`), hashed asset bundles (including Vite 5+ 8-char `base64url` hashes with `-`/`_`, e.g. `Alerts-Cc3G-jA-.js`), and SHA-256 content hashes.
  - Detects frontend SPA routes (including custom-router `/modul/*` and `/uygulamalar/*` paths), 2-tier minify-independent RBAC role & dynamic enterprise permission matrices (`{ billing_manager: ["invoices:write"] }`), domain-filtered feature flags (ignoring UI props like MUI/TanStack `enableSorting`), quote/template-validated internal infra/CLI/DB leaks (filtering version numbers like `10.2.3.4`), `sourceMappingURL`/`.map` files, and secrets (critical provider secrets enforce a `>= 75 [Critical]` floor, while public client keys like Stripe `pk_live_`, Firebase `AIza...`, and Supabase `anon` are reported separately as `info`).
  - Records file-level provenance (`sources`) across every finding category, supports repeatable `--exclude <glob>` filtering, and produces a weighted **0-100 OPSEC Risk Score** with Blue Team remediation steps.
- **`diff` (Noise-Free Semantic JS Diff):**
  - Ignores esbuild/Rollup minified identifier mangling (`e,t,n` -> `a,b,c`) and Vite chunk hash rotation (`index-A1B2C3D4.js` -> `index-E5F6G7H8.js`, `Alerts-Cc3G-jA-.js` -> `Alerts-Xy9Z_kB-.js`).
  - Reports only meaningful `added` / `removed` / `changed` sets across APIs, routes, roles, feature flags, infra leaks, source maps, and secrets.
  - Generates an automatic one-line **deploy summary** from chunk hash changes (e.g., `CSS unchanged, JS-only update + 1 new chunk added`).
- **CI/CD & Reporting:**
  - `--json <file_or_->` for machine-readable pipeline output (`-` writes to stdout).
  - `--html <report.html>` for a single-file, zero-CDN, CSP-hardened, XSS-safe interactive report (live search, category filters, collapsible `<details>` for unchanged/mapDeps noise, dark/light toggle) supporting both `scan` and `diff`.
  - `--exclude <glob>` (repeatable) to filter vendor or baseline bundles (`--exclude "*vendor*" --exclude "*react-dom*"`).
  - `--fail-above <0-100>` exits with code `2` when the OPSEC risk score exceeds your threshold (`0` otherwise).

---

## Installation

Requires **Python 3.11+** (tested on Python 3.13, zero external dependencies).

```bash
# Recommended: install globally as a standalone CLI (Linux / Kali / macOS / Windows)
pipx install .

# Or editable install inside a virtualenv
pip install -e .

# Or run directly without installation
python3 preauth_lens.py --help
```

---

## Quick Start

```bash
# Audit a local Vite/React build directory
preauth-lens scan ./tests/fixtures/v1_dist

# Generate JSON + self-contained HTML report and enforce a CI risk gate
preauth-lens scan ./tests/fixtures/v1_dist \
  --json report.json \
  --html report.html \
  --fail-above 50

# Compare two builds semantically (directories or single .js files)
preauth-lens diff ./tests/fixtures/v1_dist ./tests/fixtures/v2_dist
preauth-lens diff ./tests/fixtures/v1_dist ./tests/fixtures/v2_dist \
  --json diff.json \
  --html diff.html
```

---

## Companion Static Asset Fetcher (`preauth-lens-fetch`)

For authorized remote or local staging audits where you do not have direct access to `dist/`, use the separate `preauth-lens-fetch` CLI (`preauth_fetch.py`). It keeps the core `preauth_lens.py` engine 100% offline while safely capturing a read-only same-origin static snapshot + `snapshot-meta.json`.

**Built-in Guardrails:**
- **Same-origin (+ optional `--allow-origin` CDN) static assets & `--follow-chunks`:** fetches `index.html` plus `<script src>`, `<link rel="stylesheet">`, `<link rel="modulepreload">`, and `<link rel="preload" as="script|style">` assets (honoring `<base href>`). Pass `--allow-origin https://cdn.example.com` (repeatable) for CDN-hosted SPA bundles under the exact same SSRF/IP-pinning and byte caps. Pass `--follow-chunks` to traverse lazy-loaded Vite chunks even from slashless sub-paths (`/panel`) or deep SPA routes (`/app/dashboard/overview`). Unlisted cross-origin links and `/api/` / `/graphql` paths are skipped and logged in `snapshot-meta.json`.
- **Fail-closed SSRF + DNS IP Pinning + Zip-Bomb-Safe Gzip:** validates every DNS-resolved IP with `not addr.is_global`, pins TCP sockets directly to validated IPs (preserving `Host`, TLS SNI, and X.509 verification), transparently handles `Content-Encoding: gzip` with a hard `max_bytes` decompressed cap, and sanitizes Windows reserved device names (`CON`, `NUL`, `COM1`, etc.). Pass `--allow-private` only for authorized local/lab servers.
- **Strict resource caps:** `--max-files 20` (defaults to `60` when `--follow-chunks` is enabled), `--max-bytes 10485760` (10 MB), `--timeout 10`, and custom `--user-agent`.

```bash
# 1. Snapshot only (writes index.html, static assets, and snapshot-meta.json)
preauth-lens-fetch https://staging.example.com --out ./snapshots/v1

# 2. One-command fetch + lazy Vite chunks + scan + HTML/JSON report + CI gate
preauth-lens-fetch https://staging.example.com \
  --out ./snapshots/v1 \
  --follow-chunks \
  --scan --json opsec.json --html opsec.html --fail-above 50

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
preauth-lens v1.4.1 | SPA OPSEC Audit Report
========================================================================
Target      : tests\fixtures\v1_dist
Scanned     : 4 file(s) (5.9 ms)
OPSEC Score : 91/100  [Critical (Pre-Auth OPSEC)]
------------------------------------------------------------------------
[Score Breakdown]
  - Pre-auth API endpoint density                16/25  (12 unique API endpoint(s) detected)
  - Privileged roles & RBAC matrix               20/20  (4 role(s) (2 privileged), permission matrix: yes)
  - Feature flags & internal/stub routes         15/15  (5 feature flag(s), 4 internal/privileged route(s))
  - Internal infra / CLI / DB string leaks       15/15  (SQL/DB: 2, CLI: 1, Internal net: 2)
  - Source maps (.map) or high-entropy secrets   25/25  (1 source map indicator(s), 1 high-entropy secret candidate(s))

[1. API Endpoints (12)]
  - [GET       ] /api/admin/audit-logs ?actor,severity
  - [POST      ] /api/admin/keys/{param}/revoke
  - [PUT       ] /api/admin/system/backup
  - [POST      ] /api/v1/auth/login
  - [GET       ] /api/v1/users ?limit,page,status
  - [DELETE,GET] /api/v1/users/{param}
  - [PATCH     ] /api/v1/users/{param}/roles
  - [POST      ] /graphql
  ...

[7. Source Maps (1) & High-Entropy Secrets (1)]
  - [SourceMap:directive] assets/index-A1B2C3D4.js -> index-A1B2C3D4.js.map
  - [Secret:named_secret] assets/api-client-11223344.js key=apiKey preview=plens_...J0dS len=41 H=5.06

[Blue Team Remediation Checklist]
  1. Split the minimal login shell from the main SPA bundle and gate authenticated assets behind Nginx auth_request or a session wall.
  2. Do not embed full RBAC permission matrices or privileged role lists in pre-auth bundles; return only the active user's permissions post-login.
  ...
```

### `diff` Output (`v1_dist` vs `v2_dist` — All Local Variables Mangled)

```text
========================================================================
preauth-lens v1.4.1 | Semantic JS Diff Report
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

[3. Frontend Routes] (+0 / -0)
  (No changes)
```

---

## Weighted OPSEC Risk Scoring (0-100)

| Category | Max Weight | Trigger Logic |
| :--- | :---: | :--- |
| Pre-auth API endpoint density | 25 | `1-10`: +8, `11-50`: +16, `51+`: +25 |
| Privileged roles & RBAC matrix | 20 | Basic roles: +8, privileged roles: +14, privileged + matrix/3+ roles: +20 |
| Feature flags & internal/stub routes | 15 | Feature flags: +8, internal/privileged routes: +7 |
| Internal infra / CLI / DB leaks | 15 | 1 subtype: +8, 2 subtypes: +12, 3+ subtypes or 4+ hits: +15 |
| Source maps (`.map`) or high-entropy secrets | 25 | Source map: +12, actionable secret (`H >= 4.0` or provider token): +18 (capped at 25); critical provider secrets (`AKIA`, `ghp_`, `xox*`, `sk_live_`, PEM private key) enforce a `>= 75 [Critical]` total floor; public client keys (`pk_live_`, Firebase `AIza`, Supabase `anon`) score `0 [info]` |

- **Bands:** `0-24 Low` | `25-49 Medium` | `50-74 High` | `75-100 Critical (Pre-Auth OPSEC)`

---

## GitHub Actions CI/CD Gate Example

Drop this 15-line job into `.github/workflows/spa-opsec.yml` to fail builds whose pre-auth OPSEC score exceeds `50`:

```yaml
name: SPA Pre-Auth OPSEC Gate
on: [pull_request, push]
jobs:
  preauth-opsec:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-python@v5
        with: { python-version: "3.13" }
      - run: npm ci && npm run build
      - run: python preauth_lens.py scan ./dist --json opsec.json --html opsec.html --fail-above 50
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

When a build scores in the High or Critical band, the structural fix is separating the minimal public login shell from the authenticated SPA bundle and enforcing authentication at the reverse proxy layer.

See [docs/nginx-auth-request.conf](docs/nginx-auth-request.conf) for a complete reference Nginx configuration using `auth_request`, `.map` blocking, and `Cache-Control: private, no-store`.

---

## Project Layout & Tests

```text
preauth-lens/
├── preauth_lens.py               # 100% offline stdlib CLI (scan + diff + HTML generator)
├── preauth_fetch.py              # Separate read-only same-origin static fetcher (SSRF-safe)
├── pyproject.toml                # Packaging metadata (preauth-lens + preauth-lens-fetch)
├── LICENSE                       # MIT License
├── .gitignore
├── docs/
│   └── nginx-auth-request.conf   # Reference Nginx pre-auth SPA isolation config
├── tests/
│   ├── test_preauth_lens.py      # Unit, mangling-invariance, XSS-safety, 550KB perf & E2E tests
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
