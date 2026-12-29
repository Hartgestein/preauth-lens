# preauth-lens

**See what your frontend bundle leaks before anyone even logs in.**

[![Python 3.11+](https://img.shields.io/badge/python-3.11+-blue.svg)](https://www.python.org/)
[![Dependencies: Zero](https://img.shields.io/badge/dependencies-stdlib%20only-brightgreen.svg)](#install)
[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)
[![SARIF 2.1.0](https://img.shields.io/badge/CI-SARIF%202.1.0-informational.svg)](#quick-start)

Modern React, Vite, and Webpack SPAs often ship their entire client bundle (`dist/`) to unauthenticated visitors. `preauth-lens` audits local build folders offline to surface exposed API endpoints, RBAC permission matrices, hidden admin routes, feature flags, infra/SQL leaks, source maps, and secrets — and runs **noise-free semantic JS diffs** between releases without tripping over minified variable renaming (`e, t, n` -> `a, b, c`) or chunk hash rotations.

Sister project to [`footprint-lens`](https://github.com/Hartgestein/footprint-lens).

---

```bash
preauth-lens scan ./tests/fixtures/v1_dist --html report.html
```

```text
=== preauth-lens v1.5.2 | SPA OPSEC Audit Report ===
Target      : tests/fixtures/v1_dist
Scanned     : 4 file(s) (5.9 ms)
OPSEC Score : 91/100  [Critical (Pre-Auth OPSEC)]

  - Pre-auth API endpoint density               16/25  (12 endpoints: 2 public/auth, 10 protected)
  - Privileged roles & RBAC matrix              20/20  (4 roles, 2 privileged, permission matrix: yes)
  - Feature flags & internal/stub routes        15/15  (5 feature flags, 4 internal routes)
  - Internal infra / CLI / DB string leaks      15/15  (SQL/DB: 2, CLI: 1, Internal net: 2)
  - Source maps (.map) or high-entropy secrets  25/25  (1 source map, 1 secret candidate)
```

```bash
preauth-lens diff ./tests/fixtures/v1_dist ./tests/fixtures/v2_dist
```

```text
=== preauth-lens v1.5.2 | Semantic JS Diff Report ===
Deploy Summary : CSS unchanged, JS-only update + 1 new chunk added
OPSEC Score    : 91 -> 91 (delta: 0)  |  Semantic Diff: 3 change(s) (minifier mangling filtered)

  + [POST] /api/admin/webhooks/{param}/test
  + [GET ] /api/v1/billing/invoices ?status,year
  - [PUT ] /api/admin/system/backup
```

---

## Why use `preauth-lens`?

- **100% offline, zero-dependency core:** `preauth_lens/` uses only the Python 3.11+ standard library and imports zero networking modules (verified by AST tests across all modules).
- **Noise-free semantic JS diffs:** Ignores esbuild/Rollup variable mangling and Vite/Webpack/CRA chunk hash rotations, reporting only real changes across APIs, origins, routes, roles, flags, and secrets — plus a one-line deploy summary.
- **Calibrated for real-world SPAs:** Does not penalize legitimate public/auth endpoints (`/health`, `/api/v1/auth/login`) or public client keys (Stripe `pk_live_`, Firebase `AIza`, Supabase `anon`, public Sentry DSNs), while enforcing a `>= 75 [Critical]` floor on live leaked secrets.
- **CI/CD & Blue Team native:** Outputs **SARIF 2.1.0** for GitHub Code Scanning, `--fail-above` and `--fail-on-regression` exit gates (`exit 2`), custom `--config` rules, and single-file **SHA-256 CSP-hardened HTML reports**.

---

## Install

Requires **Python 3.11+** (zero third-party packages).

```bash
pipx install .
# or
pip install .
```

Installing registers two commands:
- **`preauth-lens`** — offline static auditor & semantic diff CLI (`preauth_lens/`).
- **`preauth-lens-fetch`** — optional, completely isolated read-only static asset fetcher (`preauth_fetch.py`) for authorized staging/remote snapshots.

---

## Quick Start

```bash
# 1. Audit a local Vite / React / Webpack build directory
preauth-lens scan ./dist

# 2. Generate JSON + SARIF + offline HTML report with a CI risk gate
preauth-lens scan ./dist --json opsec.json --sarif opsec.sarif --html opsec.html --fail-above 50

# 3. Apply project-specific rules and exclude vendor chunks
preauth-lens scan ./dist --config .preauth-lens.json --exclude "*vendor*"

# 4. Semantic diff between two releases (fail CI only if exposure gets worse)
preauth-lens diff ./releases/v1_dist ./releases/v2_dist --html diff.html --fail-on-regression

# 5. Authorized remote snapshot + lazy chunks + instant scan (separate fetcher CLI)
preauth-lens-fetch https://staging.example.com --out ./snapshots/v1 --follow-chunks --scan --html opsec.html

# 6. Fetch a new staging deploy and diff against a previous snapshot
preauth-lens-fetch https://staging.example.com --out ./snapshots/v2 --follow-chunks --diff ./snapshots/v1 --html diff.html
```

---

## What It Detects

| Category | What `preauth-lens` extracts | Calibration & Noise Filtering |
| :--- | :--- | :--- |
| **API Surface & Origins** | `/api/*`, `/v1/*`, `/graphql`, full HTTP backend URLs (`origins`), template literals, `axios({ method, url })`, string concatenations | Rejects static media (`.png`, `.svg`, `.css`), XPath/regex strings, MIME types, and bare nav paths |
| **Chunks & Runtime Config** | Vite (`__vite__mapDeps`, base64url hashes), Webpack/CRA `.chunk.js`, `config.json` / `runtime-config.json` / `env.json` | Streams SHA-256 on large `.map` files; ignores escaping symlinks |
| **Routes & RBAC** | SPA routes (`<Link>`, `<NavLink>`, React Router v6 `children`), roles & permission matrices (`resource:action`, `CAN_*`, `PERM_*`) | 2-tier minify-independent confidence; filters icon prefixes (`mdi:`, `fa:`) and generic UI labels |
| **Feature Flags** | Nested `featureFlags` blocks and SDK calls (`isFeatureEnabled`, `useFlag`, `ldClient.variation`, `.isEnabled`) | Balanced-brace parsing; strict majority threshold on flag `Set` literals |
| **Infra, SQL & CLI Leaks** | Structured SQL statements, internal CLI flags, RFC1918 / IPv6-ULA / `.internal` / `.corp` / `.local` hosts | Filters English UI copy, ASN.1 OIDs, version strings, and `chrome.storage.local` |
| **Source Maps & Secrets** | Valid `sourceMappingURL` directives / `.map` files, AWS, GitHub, Slack, Stripe `sk_live_`, PEM private keys, legacy Sentry DSNs | Live critical secrets enforce a `>= 75 [Critical]` floor; public client keys (`pk_live_`, `AIza`, `anon`, public Sentry DSN) score `0 [info]` |
| **Semantic Diff (`diff`)** | Added / removed / changed sets across every category + automatic deploy summary | Filters minifier identifier mangling and chunk hash rotation; emits file-level SARIF URIs |

---

## Common Flags

| Command / Flag | What it does |
| :--- | :--- |
| `scan <path>` | Audit a local build directory or single `.js` bundle |
| `diff <old> <new>` | Run a noise-free semantic diff between two builds or `.js` files |
| `--json <path\|->` | Write JSON report (`-` prints to stdout) |
| `--sarif <path>` | Write **SARIF 2.1.0** report for GitHub Code Scanning |
| `--html <path>` | Write single-file, zero-CDN, SHA-256 CSP interactive HTML report |
| `--config <file.json>` | Layer custom roles, route prefixes, flags, and `public_endpoints` / `ignore_endpoints` |
| `--exclude <glob>` | Repeatable glob to skip vendor or baseline bundles (`--exclude "*vendor*"`) |
| `--fail-above <0-100>` | Exit with code `2` if the OPSEC score exceeds threshold |
| `--fail-on-regression` | (`diff` only) Exit with code `2` if score rises or new secrets/infra/source maps appear |
| `preauth-lens-fetch <url>` | Fetch read-only same-origin static snapshot (`--follow-chunks`, `--allow-origin`, `--allow-private`, `--max-files`, `--max-bytes`) |

---

## Reference & CI Integration

<details>
<summary><strong>Weighted OPSEC Risk Scoring (0–100)</strong></summary>

| Category | Max | Trigger Logic |
| :--- | :---: | :--- |
| Pre-auth API endpoint density | 25 | Protected (non-public/non-auth) endpoints: `0`: 0, `1–5`: +8, `6–25`: +16, `26+`: +25 |
| Privileged roles & RBAC matrix | 20 | Basic roles: +8, privileged roles: +14, privileged + matrix / 3+ roles: +20 |
| Feature flags & internal routes | 15 | Feature flags: +8, internal/privileged routes: +7 |
| Internal infra / CLI / DB leaks | 15 | 1 subtype: +8, 2 subtypes: +12, 3+ subtypes or 4+ hits: +15 |
| Source maps or secrets | 25 | `.map`: +12, actionable secrets: +18/+22/+25 (cap 25); `critical` secrets enforce a `>= 75 [Critical]` floor; public client keys score `0 [info]` |

**Bands:** `0–24 Low` · `25–49 Medium` · `50–74 High` · `75–100 Critical (Pre-Auth OPSEC)`

</details>

<details>
<summary><strong>Optional <code>--config</code> JSON Schema</strong></summary>

```json
{
  "extra_roles": ["org_auditor"],
  "extra_privileged_roles": ["org_admin"],
  "extra_perm_actions": ["impersonate"],
  "extra_internal_route_segments": ["backstage"],
  "extra_nav_prefixes": ["portal"],
  "extra_flag_keywords": ["experiment"],
  "extra_cli_flags": ["--custom-ops-flag"],
  "public_endpoints": ["/api/v1/public/*"],
  "ignore_endpoints": ["/api/v1/telemetry"],
  "exclude": ["*vendor*"]
}
```

</details>

<details>
<summary><strong>GitHub Actions CI/CD Gate + SARIF Workflow</strong></summary>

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

</details>

---

## Security & Scope Guardrails

- **Strict offline core (`preauth_lens/`):** Zero network imports (`urllib`, `http`, `socket`, `ssl`) across all 21 package modules, enforced by unit AST tests.
- **Hardened separate fetcher (`preauth-lens-fetch`):** Same-origin static assets only (optional explicit `--allow-origin`), fail-closed SSRF protection (`not addr.is_global`) with DNS IP pinning, HTTPS downgrade block, zip-bomb-safe bounded gzip, hard `--max-files` / `--max-requests` / `--max-bytes` caps, and zero `/api/` probing.
- **Safe offline HTML reports:** Zero CDN, strict SHA-256 CSP (`script-src 'sha256-...'`, `form-action 'none'`), and tested Self-XSS escaping.
- **Blue Team remediation:** For cookie/BFF/internal panels, isolate the public login shell behind reverse-proxy auth (see [docs/nginx-auth-request.conf](docs/nginx-auth-request.conf)). For static-CDN Bearer-JWT SPAs, split public/admin builds and strip internal routes/flags/secrets at build time.

---

## Development & Tests

```bash
python -m unittest discover -s tests -v
```

All 69 tests run locally against synthetic bundles and local mock servers (zero live internet required).

---

## License

MIT License — see [LICENSE](LICENSE).
