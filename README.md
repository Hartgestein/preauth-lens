# preauth-lens

**Offline SPA OPSEC auditor and noise-free semantic JS diff CLI.**

Modern React/Vite Single Page Applications (SPAs) often ship the entire application bundle (`dist/`) to unauthenticated visitors before login. `preauth-lens` inspects local build artifacts to surface pre-auth OPSEC exposure—API endpoints, RBAC matrices, internal routes, feature flags, operational/CLI/SQL leaks, source maps, and high-entropy secrets—and computes noise-free semantic diffs between two releases without tripping over minified variable mangling (`e, t, n` -> `a, b, c`).

> **Scope Boundary (Strict):** `preauth-lens` performs **100% offline static analysis** on local files and `dist/` directories only. It imports zero networking libraries (`urllib`, `http`, `socket`, `ssl` are verified absent via AST test), makes zero remote requests, and has zero third-party dependencies (Python 3.11+ standard library only).

---

## Key Capabilities

- **`scan` (Single Bundle or `dist/` Audit):**
  - Extracts explicit `/api/*`, `/v1/*`, `/graphql` endpoints **and** relative/base-URL multi-segment REST paths (filtering static assets and MIME types), inferred HTTP methods (`GET/POST/PUT/PATCH/DELETE`), and query parameter keys across `'...'`, `"..."`, and backtick `` `...` `` literals (normalizing `${var}` to `{param}`).
  - Catalogs Vite chunk manifests (`__vite__mapDeps`), hashed asset bundles (including Vite 5+ 8-char `base64url` hashes with `-`/`_`, e.g. `Alerts-Cc3G-jA-.js`), and SHA-256 content hashes.
  - Detects frontend SPA routes (highlighting internal/privileged paths such as `/admin/*`, `/modules/*`, `/internal/*`), minify-independent structural RBAC role & resource/permission maps (English & Turkish pattern support), feature flags (including minified `new Set([...])` and boolean flag maps), internal SQL/CLI/RFC1918 leaks, `sourceMappingURL`/`.map` files, and high-entropy secret candidates (redacted in reports).
  - Produces a weighted **0-100 OPSEC Risk Score**, actionable Blue Team remediation steps, and explicit `WARNING` banners if a target contains 0 supported build files.
- **`diff` (Noise-Free Semantic JS Diff):**
  - Ignores esbuild/Rollup minified identifier mangling (`e,t,n` -> `a,b,c`) and Vite chunk hash rotation (`index-A1B2C3D4.js` -> `index-E5F6G7H8.js`, `Alerts-Cc3G-jA-.js` -> `Alerts-Xy9Z_kB-.js`).
  - Reports only meaningful `added` / `removed` / `changed` sets across APIs, routes, roles, feature flags, infra leaks, source maps, and secrets.
  - Generates an automatic one-line **deploy summary** from chunk hash changes (e.g., `CSS unchanged, JS-only update + 1 new chunk added`).
- **CI/CD & Reporting:**
  - `--json <file_or_->` for machine-readable pipeline output (`-` writes to stdout).
  - `--html <report.html>` for a single-file, zero-CDN, CSP-hardened, XSS-safe interactive report (live search, category filters, dark/light toggle) supporting both `scan` and `diff`.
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

## Real Terminal Output Examples

### `scan` Output

```text
========================================================================
preauth-lens v1.1.0 | SPA OPSEC Audit Report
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
preauth-lens v1.1.0 | Semantic JS Diff Report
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
| Source maps (`.map`) or high-entropy secrets | 25 | Source map: +12, secret candidate (`H >= 3.5`): +18 (capped at 25) |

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
├── preauth_lens.py               # Single-file stdlib CLI (scan + diff + HTML generator)
├── pyproject.toml                # Packaging metadata (pipx / pip console script)
├── LICENSE                       # MIT License
├── .gitignore
├── docs/
│   └── nginx-auth-request.conf   # Reference Nginx pre-auth SPA isolation config
├── tests/
│   ├── test_preauth_lens.py      # Unit, mangling-invariance, XSS-safety & E2E tests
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
