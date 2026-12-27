import ast
from html.parser import HTMLParser
import json
import subprocess
import sys
import tempfile
import tomllib
import unittest
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT))

import preauth_lens as pl

V1_DIST = PROJECT_ROOT / "tests" / "fixtures" / "v1_dist"
V2_DIST = PROJECT_ROOT / "tests" / "fixtures" / "v2_dist"


class TestExtractorsUnit(unittest.TestCase):
    def test_api_surface_normalizes_template_vars_and_methods(self) -> None:
        js_a = 'const f=(e,t)=>req(`/api/v1/users/${e}/roles?limit=${t}&active=true`,"PATCH");'
        js_b = 'const g=(x,y)=>req(`/api/v1/users/${x}/roles?limit=${y}&active=true`,"PATCH");'

        res_a = pl.extract_api_surface(js_a)
        res_b = pl.extract_api_surface(js_b)

        self.assertEqual(res_a, res_b)
        self.assertIn("/api/v1/users/{param}/roles", res_a)
        self.assertEqual(res_a["/api/v1/users/{param}/roles"]["methods"], ["PATCH"])
        self.assertEqual(
            res_a["/api/v1/users/{param}/roles"]["query_params"], ["active", "limit"]
        )

    def test_vite_chunks_and_asset_name_parsing(self) -> None:
        js = (
            'const __vite__mapDeps=(i,d=["assets/a-1234ABCD.js","assets/b-99887766.css"])=>i;'
            'import"./chunk-AABBCCDD.js";'
        )
        res = pl.extract_vite_chunks(js)
        self.assertEqual(
            res["map_deps"], ["assets/a-1234ABCD.js", "assets/b-99887766.css"]
        )
        self.assertIn("assets/chunk-AABBCCDD.js", res["asset_refs"])

        # Real Vite hashes must parse; plain kebab-case filenames must NOT
        self.assertEqual(
            pl.parse_vite_asset_name("api-client-11223344.js"),
            {"base": "api-client", "build_hash": "11223344", "ext": "js"},
        )
        self.assertIsNone(pl.parse_vite_asset_name("api-client.js"))
        self.assertIsNone(pl.parse_vite_asset_name("ui-button.js"))

    def test_custom_config_routes_rbac_and_cli_patterns(self) -> None:
        # Global core stays clean; domain/locale-specific patterns work cleanly via --config
        js = (
            'const r=[{path:"/login"},{path:"/modules/reports"},{path:"/modul/raporlar"},'
            '{path:"/admin/panel"},{path:"/api/v1/users"},{path:"/assets/app-11223344.js"}];'
            'const m={superadmin:["*"],tenant:["reports:read"],viewer:["dash:view"],'
            'kurum:["rapor:oku"],okuyucu:["ozet:gor"]};'
            'const ops="./cli --rotate-key && ./cli --yenile";'
        )
        custom_cfg = {
            "extra_internal_route_segments": ["modul"],
            "extra_nav_prefixes": ["modul", "uygulamalar"],
            "extra_cli_flags": ["--yenile"],
            "extra_perm_actions": ["oku", "gor"],
        }
        # Without custom config, core does NOT hardcode Turkish project-specific tokens
        default_infra = pl.extract_infra_leaks(js)
        self.assertIn("--rotate-key", default_infra["cli_ops"])
        self.assertNotIn("--yenile", default_infra["cli_ops"])

        # With custom config, locale/project-specific rules are captured
        routes = pl.extract_routes(js, config=custom_cfg)
        self.assertEqual(
            routes["all"],
            ["/admin/panel", "/login", "/modul/raporlar", "/modules/reports"],
        )
        self.assertEqual(
            routes["internal"],
            ["/admin/panel", "/modul/raporlar", "/modules/reports"],
        )

        rbac = pl.extract_rbac(js, config=custom_cfg)
        self.assertEqual(
            rbac["roles"], ["kurum", "okuyucu", "superadmin", "tenant", "viewer"]
        )
        self.assertEqual(rbac["privileged_roles"], ["superadmin"])

        infra = pl.extract_infra_leaks(js, config=custom_cfg)
        self.assertIn("--rotate-key", infra["cli_ops"])
        self.assertIn("--yenile", infra["cli_ops"])

    def test_feature_flags_extractor(self) -> None:
        js = (
            'const cfg={featureFlags:{enableAuditV2:!0,betaExport:!1}};'
            'if(isFeatureEnabled("dark_ops")||x==="ff_canary_mode"){}'
        )
        flags = pl.extract_feature_flags(js)
        self.assertEqual(
            flags, ["betaExport", "dark_ops", "enableAuditV2", "ff_canary_mode"]
        )

    def test_infra_leaks_extractor(self) -> None:
        js = (
            'const s="kubectl rollout restart deploy/web && '
            "REVOKE ALL ON secrets FROM guest; http://192.168.10.25:9000 "
            'https://vault.corp.internal postgres://app:x@db.local:5432/prod";'
        )
        res = pl.extract_infra_leaks(js)
        self.assertTrue(any("REVOKE ALL" in x for x in res["sql_db"]))
        self.assertTrue(any("kubectl rollout" in x for x in res["cli_ops"]))
        self.assertIn("192.168.10.25:9000", res["internal_net"])
        self.assertTrue(any("vault.corp.internal" in x for x in res["internal_net"]))
        self.assertTrue(any(x.startswith("postgres://") for x in res["internal_net"]))

    def test_sourcemaps_and_secrets_redaction_and_entropy(self) -> None:
        js = (
            'const cfg={apiKey:"plens_live_9xK4mQ7vR2nL8pW3zT6yB5cF1hJ0dS",'
            'fakeKey:"aaaaaaaaaaaaaaaaaaaaaaaa"};\n'
            "//# sourceMappingURL=app.js.map\n"
        )
        res = pl.extract_sourcemaps_and_secrets(js, "assets/app.js")
        self.assertEqual(len(res["source_maps"]), 1)
        self.assertEqual(res["source_maps"][0]["source_map"], "app.js.map")
        self.assertEqual(len(res["secrets"]), 1)
        sec = res["secrets"][0]
        self.assertEqual(sec["preview"], "plens_...J0dS")
        self.assertNotIn("9xK4mQ7vR2nL8pW3zT6yB5cF1hJ0dS", sec["preview"])
        self.assertGreaterEqual(sec["entropy"], 3.5)


class TestDeploySummaryUnit(unittest.TestCase):
    def test_deploy_summary_scenarios(self) -> None:
        # 1. No change
        self.assertEqual(
            pl.build_deploy_summary(
                {
                    "added": [],
                    "removed": [],
                    "changed": [],
                    "unchanged": [{"ext": ".js"}, {"ext": ".css"}],
                }
            ),
            "No changes (all file and chunk hashes unchanged)",
        )

        # 2. CSS fixed, JS changed + 1 new chunk
        self.assertEqual(
            pl.build_deploy_summary(
                {
                    "added": [{"ext": ".js"}],
                    "removed": [],
                    "changed": [{"ext": ".js"}, {"ext": ".html"}],
                    "unchanged": [{"ext": ".css"}],
                }
            ),
            "CSS unchanged, JS-only update + 1 new chunk added",
        )

        # 3. Full CSS + JS rebuild
        self.assertEqual(
            pl.build_deploy_summary(
                {
                    "added": [],
                    "removed": [],
                    "changed": [{"ext": ".js"}, {"ext": ".css"}],
                    "unchanged": [],
                }
            ),
            "Full CSS + JS rebuild",
        )

        # 4. JS fixed, CSS only update
        self.assertEqual(
            pl.build_deploy_summary(
                {
                    "added": [],
                    "removed": [],
                    "changed": [{"ext": ".css"}],
                    "unchanged": [{"ext": ".js"}],
                }
            ),
            "JS unchanged, CSS-only update",
        )

        # 5. HTML shell only changed
        self.assertEqual(
            pl.build_deploy_summary(
                {
                    "added": [],
                    "removed": [],
                    "changed": [{"ext": ".html"}],
                    "unchanged": [{"ext": ".js"}, {"ext": ".css"}],
                }
            ),
            "JS and CSS unchanged, HTML/shell file only changed",
        )


class TestScanAndDiffIntegration(unittest.TestCase):
    def test_zero_network_imports_scope_boundary(self) -> None:
        forbidden = {"urllib", "http", "socket", "ssl", "requests", "httpx", "aiohttp"}
        pkg_files = sorted((PROJECT_ROOT / "preauth_lens").rglob("*.py"))
        self.assertGreaterEqual(len(pkg_files), 15)
        for py_file in [PROJECT_ROOT / "preauth_lens.py", *pkg_files]:
            source = py_file.read_text(encoding="utf-8")
            tree = ast.parse(source)
            imported: set[str] = set()
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        imported.add(alias.name.split(".")[0])
                elif isinstance(node, ast.ImportFrom) and node.module:
                    imported.add(node.module.split(".")[0])
            self.assertTrue(
                imported.isdisjoint(forbidden),
                f"Ag modulu import edilmis ({py_file.name}): {imported & forbidden}",
            )

    def test_scan_v1_dist_findings_and_score(self) -> None:
        result = pl.scan_target(V1_DIST)
        s = result["summary"]
        f = result["findings"]
        r = result["risk"]

        self.assertEqual(s["files_scanned"], 4)
        self.assertEqual(s["api_endpoints"], 12)
        self.assertEqual(s["routes"], 6)
        self.assertEqual(s["internal_routes"], 4)
        self.assertEqual(s["roles"], 4)
        self.assertEqual(s["privileged_roles"], 2)
        self.assertEqual(s["feature_flags"], 5)
        self.assertGreaterEqual(s["infra_leaks"], 4)
        self.assertEqual(s["source_maps"], 1)
        self.assertEqual(s["secrets"], 1)

        self.assertEqual(
            f["api_endpoints"]["/api/v1/users/{param}"]["methods"], ["DELETE", "GET"]
        )
        self.assertEqual(
            f["api_endpoints"]["/api/v1/users"]["query_params"],
            ["limit", "page", "status"],
        )
        self.assertIn("/modules/reports", f["routes"]["internal"])
        self.assertEqual(f["rbac"]["roles"], ["admin", "superadmin", "tenant", "viewer"])
        self.assertIn("assets/admin-panel-DEADBEEF.js", f["vite_chunks"]["map_deps"])

        self.assertEqual(r["score"], 91)
        self.assertEqual(r["band"], "Critical (Pre-Auth OPSEC)")
        self.assertGreaterEqual(len(r["recommendations"]), 5)

    def test_scan_clean_bundle_low_risk(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            (tmp_dir / "index.html").write_text(
                "<!doctype html><html><body><h1>Hello</h1></body></html>",
                encoding="utf-8",
            )
            (tmp_dir / "app.js").write_text(
                'export const greeting="Welcome";console.log(greeting);',
                encoding="utf-8",
            )
            result = pl.scan_target(tmp_dir)
            self.assertEqual(result["risk"]["score"], 0)
            self.assertEqual(result["risk"]["band"], "Low")
            self.assertEqual(result["risk"]["recommendations"], [])

    def test_scan_single_file_target(self) -> None:
        single_js = V1_DIST / "assets" / "api-client-11223344.js"
        result = pl.scan_target(single_js)
        self.assertEqual(result["summary"]["files_scanned"], 1)
        self.assertEqual(result["summary"]["api_endpoints"], 12)
        self.assertEqual(result["summary"]["secrets"], 1)

    def test_pure_variable_mangling_produces_zero_semantic_diff(self) -> None:
        """Prove that minified variable renaming + Vite hash rotation yields 0 false positives."""
        with tempfile.TemporaryDirectory() as tmp:
            mangled_dir = Path(tmp) / "mangled_dist"
            assets_dir = mangled_dir / "assets"
            assets_dir.mkdir(parents=True)

            (mangled_dir / "index.html").write_text(
                (V1_DIST / "index.html")
                .read_text(encoding="utf-8")
                .replace("index-A1B2C3D4.js", "index-F0E1D2C3.js")
                .replace("api-client-11223344.js", "api-client-88776655.js"),
                encoding="utf-8",
            )
            (assets_dir / "index-99887766.css").write_bytes(
                (V1_DIST / "assets" / "index-99887766.css").read_bytes()
            )
            # Same logic as v1 index, all local minified variables renamed + rotated hash
            (assets_dir / "index-F0E1D2C3.js").write_text(
                (V2_DIST / "assets" / "index-E5F6G7H8.js")
                .read_text(encoding="utf-8")
                .replace(
                    '"assets/api-client-22334455.js","assets/admin-panel-DEADBEEF.js","assets/ui-button-55667788.js","assets/index-99887766.css"',
                    '"assets/api-client-88776655.js","assets/admin-panel-DEADBEEF.js","assets/index-99887766.css"',
                )
                .replace('import{renderButton as _b}from"./ui-button-55667788.js";\n', "")
                .replace("./api-client-22334455.js", "./api-client-88776655.js")
                .replace(",_b,", ",")
                .replace("index-E5F6G7H8.js.map", "index-F0E1D2C3.js.map"),
                encoding="utf-8",
            )
            # Same 12 APIs as v1, minified vars e,t,n,r,o -> a,b,c,d,f
            (assets_dir / "api-client-88776655.js").write_text(
                'const a={baseUrl:"/api/v1",apiKey:"plens_live_9xK4mQ7vR2nL8pW3zT6yB5cF1hJ0dS",timeout:15e3};\n'
                'async function b(c,d="GET",f){return fetch(c,{method:d,headers:{"X-Client-Key":a.apiKey,"Content-Type":"application/json"},body:f?JSON.stringify(f):void 0})}\n'
                'export const loginUser=(c)=>b("/api/v1/auth/login","POST",c);\n'
                'export const refreshSession=()=>b("/api/v1/auth/refresh","POST");\n'
                'export const fetchUsers=(c,d)=>b(`/api/v1/users?page=${c}&limit=${d}&status=active`,"GET");\n'
                'export const fetchUserById=(c)=>b(`/api/v1/users/${c}`,"GET");\n'
                'export const updateRole=(c,d)=>b(`/api/v1/users/${c}/roles`,"PATCH",d);\n'
                'export const deleteUser=(c)=>b(`/api/v1/users/${c}`,"DELETE");\n'
                'export const listTenants=()=>b("/api/v1/tenants","GET");\n'
                'export const exportReports=(c)=>b(`/api/v1/reports/export?format=${c}&includeDeleted=true`,"GET");\n'
                'export const getAuditLog=(c)=>b(`/api/admin/audit-logs?actor=${c}&severity=high`,"GET");\n'
                'export const revokeApiKeys=(c)=>b(`/api/admin/keys/${c}/revoke`,"POST");\n'
                'export const runSystemBackup=()=>b("/api/admin/system/backup","PUT");\n'
                'export const queryGraph=(c)=>b("/graphql","POST",c);\n',
                encoding="utf-8",
            )

            res = pl.diff_targets(V1_DIST, mangled_dir)
            self.assertEqual(res["summary"]["semantic_change_count"], 0)
            self.assertEqual(res["deploy_summary"], "CSS unchanged, JS-only update")
            self.assertEqual(res["summary"]["chunks_added"], 0)
            self.assertEqual(res["summary"]["chunks_removed"], 0)
            self.assertEqual(res["summary"]["chunks_unchanged"], 1)  # CSS unchanged
            self.assertEqual(res["risk"]["score_delta"], 0)

    def test_diff_v1_vs_v2_dist_exact_changes_and_zero_noise(self) -> None:
        res = pl.diff_targets(V1_DIST, V2_DIST)
        s = res["summary"]
        d = res["diff"]

        self.assertEqual(
            res["deploy_summary"],
            "CSS unchanged, JS-only update + 1 new chunk added",
        )

        # Chunks: CSS unchanged, index.js + api-client.js + index.html changed, ui-button.js added
        self.assertEqual(s["chunks_added"], 1)
        self.assertEqual(s["chunks_removed"], 0)
        self.assertEqual(s["chunks_changed"], 3)
        self.assertEqual(s["chunks_unchanged"], 1)
        self.assertEqual(d["chunks"]["added"][0]["path"], "assets/ui-button-55667788.js")
        self.assertEqual(d["chunks"]["unchanged"][0]["path"], "assets/index-99887766.css")
        self.assertIn("assets/ui-button-55667788.js", d["map_deps"]["added"])

        # Exact API semantic diff: +2 added, -1 removed, 0 changed
        self.assertEqual(
            set(d["api_endpoints"]["added"].keys()),
            {"/api/v1/billing/invoices", "/api/admin/webhooks/{param}/test"},
        )
        self.assertEqual(
            d["api_endpoints"]["added"]["/api/v1/billing/invoices"]["methods"], ["GET"]
        )
        self.assertEqual(
            d["api_endpoints"]["added"]["/api/v1/billing/invoices"]["query_params"],
            ["status", "year"],
        )
        self.assertEqual(
            set(d["api_endpoints"]["removed"].keys()),
            {"/api/admin/system/backup"},
        )
        self.assertEqual(d["api_endpoints"]["changed"], {})

        # Zero false positives on unchanged semantic domains despite variable mangling
        self.assertEqual(s["routes_added"], 0)
        self.assertEqual(s["routes_removed"], 0)
        self.assertEqual(s["roles_added"], 0)
        self.assertEqual(s["roles_removed"], 0)
        self.assertEqual(s["feature_flags_added"], 0)
        self.assertEqual(s["feature_flags_removed"], 0)
        self.assertEqual(s["infra_leaks_added"], 0)
        self.assertEqual(s["infra_leaks_removed"], 0)
        self.assertEqual(s["source_maps_added"], 0)
        self.assertEqual(s["source_maps_removed"], 0)
        self.assertEqual(s["secrets_added"], 0)
        self.assertEqual(s["secrets_removed"], 0)
        self.assertEqual(s["semantic_change_count"], 3)

    def test_diff_single_js_files_direct_pairing(self) -> None:
        old_js = V1_DIST / "assets" / "api-client-11223344.js"
        new_js = V2_DIST / "assets" / "api-client-22334455.js"
        res = pl.diff_targets(old_js, new_js)

        self.assertEqual(res["summary"]["chunks_added"], 0)
        self.assertEqual(res["summary"]["chunks_removed"], 0)
        self.assertEqual(res["summary"]["chunks_changed"], 1)
        self.assertEqual(res["deploy_summary"], "JS bundle changed")
        self.assertEqual(res["summary"]["semantic_change_count"], 3)


class TestCLIEndToEnd(unittest.TestCase):
    def _run_cli(self, *args: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [sys.executable, str(PROJECT_ROOT / "preauth_lens.py"), *args],
            capture_output=True,
            text=True,
            encoding="utf-8",
            check=False,
        )

    def test_cli_scan_terminal_and_json_file(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            json_path = Path(tmp) / "scan-report.json"
            proc = self._run_cli("scan", str(V1_DIST), "--json", str(json_path))
            self.assertEqual(proc.returncode, 0, msg=proc.stderr)
            self.assertIn("OPSEC Score : 91/100  [Critical (Pre-Auth OPSEC)]", proc.stdout)
            self.assertIn("/api/admin/audit-logs", proc.stdout)
            self.assertTrue(json_path.exists())
            payload = json.loads(json_path.read_text(encoding="utf-8"))
            self.assertEqual(payload["mode"], "scan")
            self.assertEqual(payload["risk"]["score"], 91)

    def test_cli_diff_terminal_and_json_stdout_and_file(self) -> None:
        proc_term = self._run_cli("diff", str(V1_DIST), str(V2_DIST))
        self.assertEqual(proc_term.returncode, 0, msg=proc_term.stderr)
        self.assertIn(
            "Deploy Summary : CSS unchanged, JS-only update + 1 new chunk added",
            proc_term.stdout,
        )
        self.assertIn("/api/v1/billing/invoices", proc_term.stdout)
        self.assertIn("/api/admin/webhooks/{param}/test", proc_term.stdout)
        self.assertIn("- [PUT       ] /api/admin/system/backup", proc_term.stdout)
        self.assertIn("Semantic Diff  : 3 change(s)", proc_term.stdout)

        proc_json = self._run_cli("diff", str(V1_DIST), str(V2_DIST), "--json", "-")
        self.assertEqual(proc_json.returncode, 0, msg=proc_json.stderr)
        payload = json.loads(proc_json.stdout)
        self.assertEqual(payload["mode"], "diff")
        self.assertEqual(payload["summary"]["semantic_change_count"], 3)

        with tempfile.TemporaryDirectory() as tmp:
            out_file = Path(tmp) / "diff-report.json"
            proc_file = self._run_cli(
                "diff", str(V1_DIST), str(V2_DIST), "--json", str(out_file)
            )
            self.assertEqual(proc_file.returncode, 0, msg=proc_file.stderr)
            saved = json.loads(out_file.read_text(encoding="utf-8"))
            self.assertEqual(saved["deploy_summary"], payload["deploy_summary"])

    def test_cli_fail_above_ci_gate_scan_and_diff(self) -> None:
        # v1_dist & v2_dist score is 91
        self.assertEqual(
            self._run_cli("scan", str(V1_DIST), "--fail-above", "60").returncode, 2
        )
        self.assertEqual(
            self._run_cli("scan", str(V1_DIST), "--fail-above", "90").returncode, 2
        )
        self.assertEqual(
            self._run_cli("scan", str(V1_DIST), "--fail-above", "91").returncode, 0
        )
        self.assertEqual(
            self._run_cli("scan", str(V1_DIST), "--fail-above", "95").returncode, 0
        )

        # Diff CI gate evaluates new build's OPSEC score
        self.assertEqual(
            self._run_cli(
                "diff", str(V1_DIST), str(V2_DIST), "--fail-above", "60"
            ).returncode,
            2,
        )
        self.assertEqual(
            self._run_cli(
                "diff", str(V1_DIST), str(V2_DIST), "--fail-above", "95"
            ).returncode,
            0,
        )

        # Invalid threshold and missing paths return exit code 1
        self.assertEqual(
            self._run_cli("scan", str(V1_DIST), "--fail-above", "105").returncode, 1
        )
        self.assertEqual(
            self._run_cli("scan", str(V1_DIST / "does-not-exist")).returncode, 1
        )
        self.assertEqual(
            self._run_cli("diff", str(V1_DIST), str(V2_DIST / "missing")).returncode, 1
        )

    def test_cli_html_report_scan_and_diff_zero_cdn_and_interactive_controls(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            scan_html_path = Path(tmp) / "scan-report.html"
            diff_html_path = Path(tmp) / "diff-report.html"

            proc_scan = self._run_cli(
                "scan", str(V1_DIST), "--html", str(scan_html_path)
            )
            self.assertEqual(proc_scan.returncode, 0, msg=proc_scan.stderr)
            self.assertTrue(scan_html_path.exists())
            scan_html = scan_html_path.read_text(encoding="utf-8")

            proc_diff = self._run_cli(
                "diff", str(V1_DIST), str(V2_DIST), "--html", str(diff_html_path)
            )
            self.assertEqual(proc_diff.returncode, 0, msg=proc_diff.stderr)
            self.assertTrue(diff_html_path.exists())
            diff_html = diff_html_path.read_text(encoding="utf-8")

            for html_doc in (scan_html, diff_html):
                # Interactive search, category filter, and dark/light theme toggle present
                self.assertIn('id="search-input"', html_doc)
                self.assertIn('id="filter-group"', html_doc)
                self.assertIn('id="theme-toggle"', html_doc)
                self.assertIn('data-theme="dark"', html_doc)
                self.assertIn("Content-Security-Policy", html_doc)
                # Strict zero external CDN / asset links
                self.assertNotIn("<script src=", html_doc)
                self.assertNotIn("<link rel=", html_doc)
                self.assertNotIn("cdn.jsdelivr", html_doc)
                self.assertNotIn("fonts.googleapis", html_doc)

            self.assertIn("OPSEC SCAN", scan_html)
            self.assertIn("91 / 100", scan_html)
            self.assertIn("/api/admin/audit-logs", scan_html)
            self.assertIn("Blue Team Remediation Checklist", scan_html)

            self.assertIn("SEMANTIC DIFF", diff_html)
            self.assertIn(
                "CSS unchanged, JS-only update + 1 new chunk added", diff_html
            )
            self.assertIn("/api/v1/billing/invoices", diff_html)
            self.assertIn("/api/admin/system/backup", diff_html)

    def test_packaging_metadata_and_shebang(self) -> None:
        pyproject_path = PROJECT_ROOT / "pyproject.toml"
        self.assertTrue(pyproject_path.exists())
        self.assertTrue((PROJECT_ROOT / "LICENSE").exists())
        self.assertTrue((PROJECT_ROOT / ".gitignore").exists())

        meta = tomllib.loads(pyproject_path.read_text(encoding="utf-8"))
        self.assertEqual(meta["project"]["name"], "preauth-lens")
        self.assertEqual(meta["project"]["dynamic"], ["version"])
        self.assertEqual(
            meta["tool"]["setuptools"]["dynamic"]["version"]["attr"],
            "preauth_lens.__version__",
        )
        self.assertEqual(pl.VERSION, pl.__version__)
        self.assertEqual(meta["project"]["dependencies"], [])
        self.assertEqual(
            meta["project"]["scripts"]["preauth-lens"], "preauth_lens.cli:main"
        )
        self.assertEqual(
            meta["project"]["scripts"]["preauth-lens-fetch"], "preauth_fetch:main"
        )
        self.assertEqual(
            meta["tool"]["setuptools"]["py-modules"], ["preauth_fetch"]
        )
        self.assertIn(
            "preauth_lens*", meta["tool"]["setuptools"]["packages"]["find"]["include"]
        )

        for script_name in ("preauth_lens.py", "preauth_fetch.py"):
            first_line = (
                (PROJECT_ROOT / script_name)
                .read_text(encoding="utf-8")
                .splitlines()[0]
            )
            self.assertEqual(first_line, "#!/usr/bin/env python3")


class _SecurityHTMLInspector(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.tags: list[str] = []
        self.event_handlers: list[tuple[str, str]] = []
        self.external_refs: list[tuple[str, str]] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        tag_l = tag.lower()
        self.tags.append(tag_l)
        for name, val in attrs:
            name_l = name.lower()
            val_s = val or ""
            if name_l.startswith("on"):
                self.event_handlers.append((tag_l, name_l))
            if name_l in ("src", "href") and val_s.lower().startswith(
                ("http://", "https://", "//")
            ):
                self.external_refs.append((tag_l, val_s))


class TestHTMLReportSecurity(unittest.TestCase):
    def test_html_report_prevents_xss_in_scan_and_diff(self) -> None:
        """
        Verify malicious strings inside scanned JS (e.g. </script><img src=x onerror=alert(1)>)
        are actually extracted AND strictly escaped in both scan and diff HTML reports.
        """
        xss_payload = "</script><img src=x onerror=alert(1)>"
        xss_map = "</script><img/src=x/onerror=alert(1)>"

        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            v1_dir = tmp_dir / "v1"
            v2_dir = tmp_dir / "v2"
            v1_dir.mkdir()
            v2_dir.mkdir()

            (v1_dir / "clean.js").write_text('export const ok="safe";\n', encoding="utf-8")
            (v2_dir / "evil.js").write_text(
                f'const cmd = "helm upgrade app {xss_payload}";\n'
                f'const flags = {{ featureFlags: {{ "{xss_payload}": true }} }};\n'
                f"//# sourceMappingURL={xss_map}\n",
                encoding="utf-8",
            )

            scan_res = pl.scan_target(v2_dir)
            # Confirm the malicious payload actually entered extracted findings
            self.assertTrue(
                any(xss_payload in x for x in scan_res["findings"]["infra_leaks"]["cli_ops"]),
                "XSS payload CLI extractor tarafindan yakalanmali",
            )
            self.assertTrue(
                any(xss_map in x["source_map"] for x in scan_res["findings"]["source_maps"]),
                "XSS payload sourceMappingURL tarafindan yakalanmali",
            )

            diff_res = pl.diff_targets(v1_dir, v2_dir)

            for report_name, html_doc in (
                ("scan", pl.render_html_report(scan_res)),
                ("diff", pl.render_html_report(diff_res)),
            ):
                with self.subTest(mode=report_name):
                    # Raw unescaped tags must NEVER appear
                    self.assertNotIn(xss_payload, html_doc)
                    self.assertNotIn("<img src=x", html_doc)
                    self.assertNotIn("<img/src=x", html_doc)
                    # Escaped version MUST appear (proves payload was rendered safely, not dropped)
                    self.assertIn(
                        "&lt;/script&gt;&lt;img src=x onerror=alert(1)&gt;", html_doc
                    )

                    inspector = _SecurityHTMLInspector()
                    inspector.feed(html_doc)
                    self.assertNotIn("img", inspector.tags)
                    self.assertEqual(inspector.tags.count("script"), 1)
                    self.assertEqual(inspector.event_handlers, [])
                    self.assertEqual(inspector.external_refs, [])


class TestV110RealWorldUpgrades(unittest.TestCase):
    def test_backtick_strings_across_all_extractors(self) -> None:
        js = (
            "const __vite__mapDeps=(i,d=[`assets/Panel-Ce-S_Yqq.js`])=>i;\n"
            "import`./Alerts-Cc3G-jA-.js`;\n"
            "const api=req(`/alerts/${e}/ack`,`POST`);\n"
            "navigate(`/modules/reports/${n}`);\n"
            "if(e===`admin`||e===`tenant`){}\n"
            "const _r={`settings`:[`superadmin`]};\n"
            "const _f=new Set([`admin-keys`,`bulk-export`]);\n"
            "if(isFeatureEnabled(`dark_audit`)){}\n"
            "const k={apiKey:`plens_live_9xK4mQ7vR2nL8pW3zT6yB5cF1hJ0dS`};\n"
        )
        apis = pl.extract_api_surface(js)
        self.assertIn("/alerts/{param}/ack", apis)
        self.assertEqual(apis["/alerts/{param}/ack"]["methods"], ["POST"])

        chunks = pl.extract_vite_chunks(js)
        self.assertIn("assets/Panel-Ce-S_Yqq.js", chunks["map_deps"])
        self.assertIn("assets/Alerts-Cc3G-jA-.js", chunks["asset_refs"])

        routes = pl.extract_routes(js)
        self.assertIn("/modules/reports/{param}", routes["all"])
        self.assertIn("/modules/reports/{param}", routes["internal"])

        rbac = pl.extract_rbac(js)
        self.assertEqual(rbac["roles"], ["admin", "superadmin", "tenant"])
        self.assertIn("resource:settings", rbac["permission_matrix"]["superadmin"])

        flags = pl.extract_feature_flags(js)
        self.assertIn("admin-keys", flags)
        self.assertIn("bulk-export", flags)
        self.assertIn("dark_audit", flags)

        sm_sec = pl.extract_sourcemaps_and_secrets(js, "assets/app.js")
        self.assertEqual(len(sm_sec["secrets"]), 1)
        self.assertEqual(sm_sec["secrets"][0]["preview"], "plens_...J0dS")

    def test_base_url_and_relative_endpoints_filter_static_and_mime(self) -> None:
        js = (
            'const API="/api";\n'
            'client.get("/alerts/recent?limit=20");\n'
            'client.post(`/alerts/${e}/acknowledge`);\n'
            'fetch(`${API}/billing/invoices?year=${t}`,{method:"GET"});\n'
            'const EP={endpoint:"/keys/rotate"};\n'
            'const NAV={about:"/en/about-us",privacy:"/legal/privacy-policy"};\n'
            'const noise=["/assets/logo.png","/images/hero.svg","/locales/en.json",'
            '"application/json","text/html","http://www.w3.org/2000/svg","/2024/01","//cdn.example/a/b"];\n'
        )
        apis = pl.extract_api_surface(js)
        self.assertIn("/api", apis)
        self.assertIn("/alerts/recent", apis)
        self.assertEqual(apis["/alerts/recent"]["methods"], ["GET"])
        self.assertEqual(apis["/alerts/recent"]["query_params"], ["limit"])
        self.assertIn("/alerts/{param}/acknowledge", apis)
        self.assertEqual(apis["/alerts/{param}/acknowledge"]["methods"], ["POST"])
        self.assertIn("/billing/invoices", apis)
        self.assertEqual(apis["/billing/invoices"]["query_params"], ["year"])
        self.assertIn("/keys/rotate", apis)

        # Static assets, MIME types, W3C namespaces, and dates must NOT leak in
        for bad in (
            "/assets/logo.png",
            "/images/hero.svg",
            "/locales/en.json",
            "/2000/svg",
            "/2024/01",
            "//cdn.example/a/b",
            "/en/about-us",
            "/legal/privacy-policy",
        ):
            self.assertNotIn(bad, apis)

    def test_minify_independent_structural_rbac_and_feature_flags(self) -> None:
        js = (
            'var _r={"settings":["admin"],"audit-logs":["superadmin","admin"]};\n'
            'if(e===\'admin\'||e===\'tenant\'){}\n'
            'switch(t){case"admin":case"viewer":break;}\n'
            'const _s=new Set(["admin-keys","bulk-export","ai-triage"]);\n'
            'const _f={enableShadowMode:!0,"beta-billing":true};\n'
            'const _roles=new Set(["admin","superadmin","operator"]);\n'
            'const _dom=new Set(["div","span","input","textarea"]);\n'
            'const _http=new Set(["GET","POST","PUT","DELETE"]);\n'
        )
        rbac = pl.extract_rbac(js)
        self.assertEqual(
            rbac["roles"], ["admin", "operator", "superadmin", "tenant", "viewer"]
        )
        self.assertIn("resource:settings", rbac["permission_matrix"]["admin"])
        self.assertIn("resource:audit-logs", rbac["permission_matrix"]["superadmin"])

        flags = pl.extract_feature_flags(js)
        for expected in (
            "admin-keys",
            "ai-triage",
            "beta-billing",
            "bulk-export",
            "enableShadowMode",
        ):
            self.assertIn(expected, flags)
        # DOM tags, HTTP methods, and pure RBAC role sets must not pollute feature flags
        for noise in ("div", "span", "GET", "POST", "operator", "superadmin"):
            self.assertNotIn(noise, flags)

    def test_vite_base64url_hyphenated_hashes_parse_and_diff_as_changed(self) -> None:
        self.assertEqual(
            pl.parse_vite_asset_name("Alerts-Cc3G-jA-.js"),
            {"base": "Alerts", "build_hash": "Cc3G-jA-", "ext": "js"},
        )
        self.assertEqual(
            pl.parse_vite_asset_name("Panel-Ce-S_Yqq.js"),
            {"base": "Panel", "build_hash": "Ce-S_Yqq", "ext": "js"},
        )
        self.assertIsNone(pl.parse_vite_asset_name("my-app-settings.js"))

        with tempfile.TemporaryDirectory() as tmp:
            v1 = Path(tmp) / "v1" / "assets"
            v2 = Path(tmp) / "v2" / "assets"
            v1.mkdir(parents=True)
            v2.mkdir(parents=True)

            (v1 / "Alerts-Cc3G-jA-.js").write_text(
                'export const a=()=>fetch("/alerts/list");\n//# sourceMappingURL=Alerts-Cc3G-jA-.js.map\n',
                encoding="utf-8",
            )
            (v1 / "Panel-Ce-S_Yqq.js").write_text(
                'export const p=1;\n', encoding="utf-8"
            )
            (v2 / "Alerts-Xy9Z_kB-.js").write_text(
                'export const b=()=>fetch("/alerts/list");\n//# sourceMappingURL=Alerts-Xy9Z_kB-.js.map\n',
                encoding="utf-8",
            )
            (v2 / "Panel-Ab12-Cd3.js").write_text(
                'export const q=2;\n', encoding="utf-8"
            )

            diff_res = pl.diff_targets(v1.parent, v2.parent)
            self.assertEqual(diff_res["summary"]["chunks_added"], 0)
            self.assertEqual(diff_res["summary"]["chunks_removed"], 0)
            self.assertEqual(diff_res["summary"]["chunks_changed"], 2)
            logicals = [c["logical"] for c in diff_res["diff"]["chunks"]["changed"]]
            self.assertEqual(logicals, ["assets/Alerts.js", "assets/Panel.js"])
            self.assertEqual(diff_res["summary"]["semantic_change_count"], 0)

    def test_large_550kb_single_line_minified_bundle_under_300ms(self) -> None:
        # Build a realistic 560 KB+ single-line minified Vite/Rollup bundle with backtracking traps
        chunk_snippet = (
            'function _fn(e,t,n){var r=Object.prototype.hasOwnProperty.call(e,t);'
            'var a=[1,2,3,"alpha","beta","gamma",e.target.value.trim()];'
            'var d="M10 20L30 40C50 60 70 80 90 100Z";'
            'var h="application/json; charset=utf-8";'
            'var u="http://www.w3.org/2000/svg";'
            'return r?a.concat(n):[d,h,u]}'
        )
        # ~275 bytes * 2100 = ~577 KB single-line JS
        body = (
            chunk_snippet * 1050
            + 'const _r={"settings":["admin"]};'
            + 'const _s=new Set(["admin-keys","beta-audit"]);'
            + 'api.post(`/alerts/${e}/ack`);'
            + 'const _h="https://vault-core.corp.internal";'
            + 'const _k={apiKey:`plens_live_9xK4mQ7vR2nL8pW3zT6yB5cF1hJ0dS`};'
            + chunk_snippet * 1050
        )
        self.assertGreater(len(body.encode("utf-8")), 550_000)

        with tempfile.TemporaryDirectory() as tmp:
            big_js = Path(tmp) / "index-Cc3G-jA-.js"
            big_js.write_text(body, encoding="utf-8")

            res = pl.scan_target(big_js)
            self.assertLess(
                res["elapsed_ms"],
                300.0,
                msg=f"550KB+ scan took too long: {res['elapsed_ms']} ms",
            )
            self.assertIn("/alerts/{param}/ack", res["findings"]["api_endpoints"])
            self.assertIn("admin", res["findings"]["rbac"]["roles"])
            self.assertIn("admin-keys", res["findings"]["feature_flags"])
            self.assertIn(
                "https://vault-core.corp.internal",
                res["findings"]["infra_leaks"]["internal_net"],
            )
            self.assertEqual(len(res["findings"]["secrets"]), 1)

    def test_empty_target_shows_warning_in_terminal_and_html_for_scan_and_diff(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            empty_dir = Path(tmp) / "empty_dir"
            empty_dir.mkdir()
            (empty_dir / "notes.txt").write_text("not a js bundle", encoding="utf-8")

            scan_res = pl.scan_target(empty_dir)
            self.assertEqual(scan_res["summary"]["files_scanned"], 0)
            self.assertEqual(len(scan_res["warnings"]), 1)
            self.assertIn("WARNING:", scan_res["warnings"][0])

            scan_term = pl.format_scan_terminal(scan_res)
            self.assertIn("[WARNING]", scan_term)
            self.assertIn("0/100 does not indicate a verified clean build", scan_term)

            scan_html = pl.render_html_report(scan_res)
            self.assertIn("banner-warn", scan_html)
            self.assertIn("WARNING", scan_html)

            diff_res = pl.diff_targets(empty_dir, V2_DIST)
            self.assertEqual(len(diff_res["warnings"]), 1)
            self.assertIn("Baseline target", diff_res["warnings"][0])

            diff_term = pl.format_diff_terminal(diff_res)
            self.assertIn("[WARNING]", diff_term)

            diff_html = pl.render_html_report(diff_res)
            self.assertIn("banner-warn", diff_html)
            self.assertIn("WARNING", diff_html)


class TestV130PrecisionUpgrades(unittest.TestCase):
    def test_internal_tld_ignores_js_property_access_and_keeps_real_hosts(self) -> None:
        js = (
            "function f(e,t){return e.internal||t.local||this.internal||dayjs.local()||obj.internal.state}\n"
            'const a="https://auth-svc.corp.internal";\n'
            'const b="db-primary.local:5432";\n'
            'const c="Connect to cache-01.internal for metrics";\n'
        )
        infra = pl.extract_infra_leaks(js)
        net = infra["internal_net"]
        self.assertIn("https://auth-svc.corp.internal", net)
        self.assertIn("db-primary.local:5432", net)
        self.assertIn("cache-01.internal", net)
        for fp in ("e.internal", "t.local", "this.internal", "dayjs.local", "obj.internal"):
            self.assertNotIn(fp, net)

    def test_secret_scanner_provider_patterns_and_placeholder_filtering(self) -> None:
        # Assemble synthetic provider tokens at runtime to avoid false triggers in static scanners
        aws_key = "AKIA" + "9XK4MQ7VR2NL8PW3"
        gcp_key = "AIza" + "SyB9xK4mQ7vR2nL8pW3zT6yB5cF1hJ0dS9A"
        gh_tok = "ghp_" + "9xK4mQ7vR2nL8pW3zT6yB5cF1hJ0dS8uN2mZ"
        slack_tok = "xoxb-" + "1234567890-9876543210-AbCdEfGhIjKlMnOp"
        stripe_key = "sk_live_" + "9xK4mQ7vR2nL8pW3zT6yB5cF"
        pem_hdr = "-----BEGIN RSA " + "PRIVATE KEY-----"
        sentry_dsn = "https://9xK4mQ7vR2nL8pW3:7zT6yB5cF1hJ0dS8@o12345.ingest.sentry.io/999"

        js = (
            f'const a="{aws_key}";\n'
            f'const b="{gcp_key}";\n'
            f'const c="{gh_tok}";\n'
            f'const d="{slack_tok}";\n'
            f'const e="{stripe_key}";\n'
            f'const f="{pem_hdr}\\nMIIEvQIBADANBgkqhkiG9w0BAQEF";\n'
            f'const g={{sentry_dsn:"{sentry_dsn}"}};\n'
            'const p1={secret_key:"placeholder_change_me_in_prod"};\n'
            'const p2={apiKey:"your_api_key_here_example"};\n'
            'const p3={apiKey:"my_super_secret_development_value"};\n'
        )
        res = pl.extract_sourcemaps_and_secrets(js, "assets/app.js")
        kinds = {s["kind"] for s in res["secrets"]}
        self.assertEqual(
            kinds,
            {
                "aws_key",
                "public_client_key",
                "github_token",
                "slack_token",
                "stripe_key",
                "pem_private_key",
                "named_secret",
            },
        )
        self.assertEqual(len(res["secrets"]), 7)
        pub_entries = [s for s in res["secrets"] if s["kind"] == "public_client_key"]
        self.assertEqual(len(pub_entries), 1)
        self.assertEqual(pub_entries[0]["severity"], "info")
        self.assertEqual(pub_entries[0]["provider"], "firebase_gcp_api_key")

    def test_rbac_two_tier_confidence_prevents_ui_word_false_positives(self) -> None:
        # Pure UI component words without role context must yield 0 RBAC roles
        ui_js = (
            'function Panel(mode,viewType,slot){'
            'if(mode==="editor"||viewType==="viewer"||slot==="owner"||slot==="staff")return 1;'
            'const tabs=["editor","preview"];return tabs.length}'
        )
        ui_rbac = pl.extract_rbac(ui_js)
        self.assertEqual(ui_rbac["roles"], [])
        self.assertEqual(ui_rbac["privileged_roles"], [])

        # Genuine RBAC contexts MUST still capture ambiguous roles
        real_rbac_js = (
            'function check(user){if(user.role==="viewer"||hasRole("editor"))return!0}\n'
            'const perms={owner:["billing:manage"]};\n'
            'const allow=["admin","staff"];\n'
        )
        real_rbac = pl.extract_rbac(real_rbac_js)
        self.assertEqual(
            real_rbac["roles"], ["admin", "editor", "owner", "staff", "viewer"]
        )
        self.assertEqual(real_rbac["privileged_roles"], ["admin", "owner", "staff"])

    def test_api_context_aware_full_urls_relative_client_calls_and_noise_filter(self) -> None:
        js = (
            'fetch("https://backend.example.com/users/list");\n'
            'client.get("users/profile?expand=roles");\n'
            'api.post(`alerts/${e}/ack`);\n'
            'const nav={link:"/admin/users",guide:"/docs/getting-started"};\n'
            'const ref="https://reactjs.org/docs/hooks";\n'
            'const svg="http://www.w3.org/2000/svg";\n'
        )
        apis = pl.extract_api_surface(js)
        self.assertIn("/users/list", apis)
        self.assertIn("/users/profile", apis)
        self.assertEqual(apis["/users/profile"]["methods"], ["GET"])
        self.assertEqual(apis["/users/profile"]["query_params"], ["expand"])
        self.assertIn("/alerts/{param}/ack", apis)
        self.assertEqual(apis["/alerts/{param}/ack"]["methods"], ["POST"])

        for noise in ("/admin/users", "/docs/getting-started", "/docs/hooks", "/2000/svg"):
            self.assertNotIn(noise, apis)

    def test_v131_rbac_map_entry_ignores_non_permission_ui_arrays(self) -> None:
        js = (
            'const toolbar={editor:["bold","italic"],owner:[],staff:["Alice","Bob"],root:[]};'
        )
        rbac = pl.extract_rbac(js)
        self.assertEqual(rbac["roles"], [])
        self.assertEqual(rbac["privileged_roles"], [])
        self.assertEqual(rbac["permission_matrix"], {})

    def test_v131_single_line_minified_quote_parity_trap_does_not_leak(self) -> None:
        long_prefix = "x" * 160
        js = (
            f'const a="{long_prefix}";var x=config.internal;var y="abc";'
            'const b="it\'s a label",c=cache.local,d="end";'
            'const ok="it\'s host cache-01.internal here";'
        )
        net = pl.extract_infra_leaks(js)["internal_net"]
        self.assertIn("cache-01.internal", net)
        self.assertNotIn("config.internal", net)
        self.assertNotIn("cache.local", net)

    def test_v131_distinct_pem_keys_in_multiple_files_not_deduplicated(self) -> None:
        pem_hdr = "-----BEGIN RSA " + "PRIVATE KEY-----"
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            (tmp_dir / "a.js").write_text(
                f'const k1="{pem_hdr}\\nMIIEKEYONE1111111111111111";\n', encoding="utf-8"
            )
            (tmp_dir / "b.js").write_text(
                f'const k2="{pem_hdr}\\nMIIEKEYTWO2222222222222222";\n', encoding="utf-8"
            )
            res = pl.scan_target(tmp_dir)
            pem_secrets = [
                s for s in res["findings"]["secrets"] if s["kind"] == "pem_private_key"
            ]
            self.assertEqual(len(pem_secrets), 2)
            self.assertEqual({s["file"] for s in pem_secrets}, {"a.js", "b.js"})
            self.assertEqual(len({s["fingerprint"] for s in pem_secrets}), 2)


class TestV140HardeningAndErgonomics(unittest.TestCase):
    def _run_cli(self, *args: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [sys.executable, str(PROJECT_ROOT / "preauth_lens.py"), *args],
            capture_output=True,
            text=True,
            encoding="utf-8",
            check=False,
        )

    def test_critical_secret_floor_and_public_client_key_separation(self) -> None:
        aws_key = "AKIA" + "9XK4MQ7VR2NL8PW3"
        pem_hdr = "-----BEGIN RSA " + "PRIVATE KEY-----"
        pk_live = "pk_live_" + "9xK4mQ7vR2nL8pW3zT6yB5cF"
        pk_test = "pk_test_" + "8yL3nR6wS1mK7qV2aU5zC4dG"
        firebase_key = "AIza" + "SyB9xK4mQ7vR2nL8pW3zT6yB5cF1hJ0dS9A"
        # Minimal synthetic Supabase anon JWT: {"iss":"supabase","role":"anon"}
        supa_anon_jwt = (
            "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9."
            "eyJpc3MiOiJzdXBhYmFzZSIsInJvbGUiOiJhbm9uIn0."
            "SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"
        )

        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            aws_js = tmp_dir / "aws.js"
            aws_js.write_text(f'export const k="{aws_key}";\n', encoding="utf-8")

            pem_js = tmp_dir / "pem.js"
            pem_js.write_text(
                f'export const p="{pem_hdr}\\nMIIEKEYDATA1234567890";\n', encoding="utf-8"
            )

            pub_js = tmp_dir / "public-keys.js"
            pub_js.write_text(
                f'const cfg={{stripe:"{pk_live}",stripeTest:"{pk_test}",'
                f'firebaseApiKey:"{firebase_key}",'
                f'supabase_anon_key:"sb_anon_9xK4mQ7vR2nL8pW3zT6yB5cF1hJ0dS",'
                f'jwt:"{supa_anon_jwt}"}};\n',
                encoding="utf-8",
            )

            # 1. Isolated AWS key -> >= 75 [Critical] & --fail-above 50 exits 2
            aws_res = pl.scan_target(aws_js)
            self.assertGreaterEqual(aws_res["risk"]["score"], 75)
            self.assertEqual(aws_res["risk"]["band"], "Critical (Pre-Auth OPSEC)")
            self.assertTrue(aws_res["risk"]["critical_secret_floor_applied"])
            self.assertEqual(
                self._run_cli("scan", str(aws_js), "--fail-above", "50").returncode, 2
            )

            # 2. Isolated PEM key -> >= 75 [Critical] & --fail-above 50 exits 2
            pem_res = pl.scan_target(pem_js)
            self.assertGreaterEqual(pem_res["risk"]["score"], 75)
            self.assertEqual(pem_res["risk"]["band"], "Critical (Pre-Auth OPSEC)")
            self.assertEqual(
                self._run_cli("scan", str(pem_js), "--fail-above", "50").returncode, 2
            )

            # 3. Public client keys (Stripe pk_live/pk_test, Firebase AIza, Supabase anon)
            #    must NOT trigger critical secret score or +18 secret penalty
            pub_res = pl.scan_target(pub_js)
            self.assertEqual(pub_res["risk"]["score"], 0)
            self.assertEqual(pub_res["risk"]["band"], "Low")
            self.assertEqual(pub_res["summary"]["secrets"], 0)
            self.assertEqual(pub_res["summary"]["public_client_keys"], 5)
            for item in pub_res["findings"]["secrets"]:
                self.assertEqual(item["kind"], "public_client_key")
                self.assertEqual(item["severity"], "info")
            self.assertEqual(
                self._run_cli("scan", str(pub_js), "--fail-above", "50").returncode, 0
            )

    def test_fp_cleanup_root_mui_ts_paths_version_sql_and_quotes(self) -> None:
        js = (
            'function mount(el,mode){if(el.id==="root"||mode==="editor")return 1;'
            'switch(el.tag){case"root":return 2;}}\n'
            'const tableProps={enableSorting:true,disableBackdropClick:!0,enableColumnFilters:!1};\n'
            'const buildPath="/home/runner/work/app/src/index.ts";\n'
            'const tsxPath="/src/components/App.tsx";\n'
            'const jsxPath="/src/components/Btn.jsx";\n'
            'const pkg={version:"10.2.3.4",release:"10.4.5.6",tag:"v 10.7.8.9"};\n'
            'const sql="GRANT ALL ON secrets TO user";\n'
            'const concat="a " + config.internal + "b";\n'
            'const concat2="foo." + cache.local + "bar";\n'
            'const tpl=`Connecting to ${u}@api.corp:8443/v1`;\n'
        )
        self.assertEqual(pl.extract_rbac(js)["roles"], [])
        self.assertEqual(pl.extract_feature_flags(js), [])
        self.assertEqual(pl.extract_api_surface(js), {})

        infra = pl.extract_infra_leaks(js)
        self.assertEqual(infra["sql_db"], ["GRANT ALL ON secrets TO user"])
        self.assertEqual(infra["internal_net"], ["api.corp:8443"])

        # Genuine explicit root role context must still work
        real_root = 'if(user.role==="root")allow();'
        rbac_root = pl.extract_rbac(real_root)
        self.assertEqual(rbac_root["roles"], ["root"])
        self.assertEqual(rbac_root["privileged_roles"], ["root"])

    def test_missing_patterns_single_seg_api_concat_custom_router_and_dynamic_rbac(self) -> None:
        js = (
            'api.get("/users");\n'
            'fetch(`${API_URL}/health`);\n'
            'fetch("/api/" + "v1/secret", {method:"POST"});\n'
            'const CUSTOM_TABS=["/modul/analiz","/uygulamalar/raporlar"];\n'
            'const MATRIX={billing_manager:["invoices:write","invoices:read"],'
            'support_l2:["tickets:all"]};\n'
        )
        apis = pl.extract_api_surface(js)
        self.assertIn("/users", apis)
        self.assertEqual(apis["/users"]["methods"], ["GET"])
        self.assertIn("/health", apis)
        self.assertIn("/api/v1/secret", apis)
        self.assertEqual(apis["/api/v1/secret"]["methods"], ["POST"])
        self.assertNotIn("/modul/analiz", apis)
        self.assertNotIn("/uygulamalar/raporlar", apis)

        custom_cfg = {"extra_nav_prefixes": ["modul", "uygulamalar"]}
        routes = pl.extract_routes(js, config=custom_cfg)
        self.assertIn("/modul/analiz", routes["all"])
        self.assertIn("/uygulamalar/raporlar", routes["all"])

        rbac = pl.extract_rbac(js)
        self.assertIn("billing_manager", rbac["roles"])
        self.assertIn("support_l2", rbac["roles"])
        self.assertEqual(
            rbac["permission_matrix"]["billing_manager"],
            ["invoices:read", "invoices:write"],
        )
        self.assertEqual(rbac["permission_matrix"]["support_l2"], ["tickets:all"])

    def test_provenance_sources_exclude_glob_and_collapsible_html(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            dist = tmp_dir / "dist"
            assets = dist / "assets"
            assets.mkdir(parents=True)

            (assets / "app-11223344.js").write_text(
                'api.get("/users");\n'
                'const r=[{path:"/admin/panel"}];\n'
                'if(user.role==="admin"){}\n'
                'const f={enableAuditV2:!0};\n'
                'const h="https://vault.corp.internal";\n',
                encoding="utf-8",
            )
            (assets / "vendor-react-dom-99887766.js").write_text(
                'api.get("/vendor/noisy-endpoint");\n'
                'const s="kubectl get pods";\n',
                encoding="utf-8",
            )

            # Without --exclude: both files scanned + provenance recorded for every category
            full_res = pl.scan_target(dist)
            f = full_res["findings"]
            self.assertEqual(full_res["summary"]["files_scanned"], 2)
            self.assertEqual(full_res["summary"]["files_excluded"], 0)
            self.assertEqual(
                f["api_endpoints"]["/users"]["sources"], ["assets/app-11223344.js"]
            )
            self.assertEqual(
                f["routes"]["sources"]["/admin/panel"], ["assets/app-11223344.js"]
            )
            self.assertEqual(
                f["rbac"]["sources"]["admin"], ["assets/app-11223344.js"]
            )
            self.assertEqual(
                f["feature_flag_sources"]["enableAuditV2"], ["assets/app-11223344.js"]
            )
            self.assertEqual(
                f["infra_leaks"]["sources"]["https://vault.corp.internal"],
                ["assets/app-11223344.js"],
            )
            for cat in ("api_endpoints", "routes", "rbac", "feature_flags", "infra_leaks"):
                self.assertIn(cat, f["sources"])

            # With --exclude "*vendor*" via CLI: vendor bundle dropped cleanly
            proc = self._run_cli(
                "scan", str(dist), "--exclude", "*vendor*", "--json", "-"
            )
            self.assertEqual(proc.returncode, 0, msg=proc.stderr)
            excl_payload = json.loads(proc.stdout)
            self.assertEqual(excl_payload["summary"]["files_scanned"], 1)
            self.assertEqual(excl_payload["summary"]["files_excluded"], 1)
            self.assertIn("/users", excl_payload["findings"]["api_endpoints"])
            self.assertNotIn(
                "/vendor/noisy-endpoint", excl_payload["findings"]["api_endpoints"]
            )

            # Diff HTML folds UNCHANGED chunks and mapDeps ~ inside <details class="fold-block">
            diff_res = pl.diff_targets(V1_DIST, V2_DIST)
            diff_html = pl.render_html_report(diff_res)
            self.assertIn('<details class="fold-block">', diff_html)
            self.assertIn("UNCHANGED files &amp; chunks", diff_html)
            self.assertIn("mapDeps ~ hash rotations", diff_html)

    def test_dead_constants_removed(self) -> None:
        for dead in (
            "ASSET_EXTENSIONS",
            "RE_RBAC_MAP_ENTRY",
            "RE_ROLE_LITERAL",
            "RE_HOST_PREFIX",
            "ROLE_ALT",
        ):
            self.assertFalse(hasattr(pl, dead), f"Dead constant still present: {dead}")

    def test_v141_real_world_fp_cleanup_and_chunks_table_scroll(self) -> None:
        js = (
            'const avatars=["https://randomuser.me/api/portraits/men/24.jpg",'
            '"/api/assets/logo.png","/api/v1/export.json"];\n'
            'const recharts=new Set(["activeBar","activeDot","allowEscapeViewBox",'
            '"axisLine","background","cursor","dot","label","margin","tickLine"]);\n'
            'const fakerNets=["10.0.0.0","172.16.0.0","192.168.0.0","10.0.0.15"];\n'
        )
        apis = pl.extract_api_surface(js)
        self.assertNotIn("/api/portraits/men/24.jpg", apis)
        self.assertNotIn("/api/assets/logo.png", apis)
        self.assertIn("/api/v1/export.json", apis)

        self.assertEqual(pl.extract_feature_flags(js), [])

        net = pl.extract_infra_leaks(js)["internal_net"]
        self.assertEqual(net, ["10.0.0.15"])

        # >10 scanned files must wrap Chunks table in .table-scroll
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            for idx in range(12):
                (tmp_dir / f"chunk{idx:02d}-11223344.js").write_text(
                    f"export const c{idx}={idx};\n", encoding="utf-8"
                )
            scan_res = pl.scan_target(tmp_dir)
            html_doc = pl.render_html_report(scan_res)
            self.assertIn('<div class="table-scroll"><table><thead><tr><th>File</th>', html_doc)


class TestV150RealWorldCalibrationAndFixes(unittest.TestCase):
    def _run_cli(self, *args: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [sys.executable, str(PROJECT_ROOT / "preauth_lens.py"), *args],
            capture_output=True,
            text=True,
            encoding="utf-8",
            check=False,
        )

    def test_clean_react_login_shell_scores_zero_low_risk(self) -> None:
        """A clean real-world React/Vite login shell must NOT trigger false-positive High/Critical scores."""
        clean_login_js = (
            'const LINKS = { privacy: "/legal/privacy-policy", blog: "/blog/release-notes", '
            'welcome: "/en/welcome", forgot: "/auth/forgot-password", xpath: "/html/body/div", rx: "/foo/bar" };\n'
            'const uiProps = { enableDarkMode: true };\n'
            'function isPem(pem){ return pem.includes("-----BEGIN PRIVATE KEY-----"); }\n'
            'function pickKind(kind){ switch (kind) { case "tenant": case "owner": case "member": return 1; } }\n'
            'const asn1Oid = "1.3.6.1.4.1.10.2.3.4";\n'
            'const extStore = "chrome.storage.local";\n'
            'const sentryComment = "//# sourceMappingURL=" + "";\n'
            'const testBtnId = "btn_test_AbCdEfGhIjKlMnOpQr";\n'
            'export async function login(body){ return fetch("/api/v1/auth/login", { method: "POST", body }); }\n'
        )
        with tempfile.TemporaryDirectory() as tmp:
            dist = Path(tmp) / "login_dist"
            assets = dist / "assets"
            assets.mkdir(parents=True)
            (dist / "index.html").write_text(
                '<!doctype html><html><body><script type="module" src="/assets/login-A1B2C3D4.js"></script></body></html>',
                encoding="utf-8",
            )
            (assets / "login-A1B2C3D4.js").write_text(clean_login_js, encoding="utf-8")

            res = pl.scan_target(dist)
            self.assertEqual(res["risk"]["score"], 0, msg=json.dumps(res["risk"], indent=2))
            self.assertEqual(res["risk"]["band"], "Low")
            self.assertEqual(list(res["findings"]["api_endpoints"].keys()), ["/api/v1/auth/login"])
            self.assertEqual(res["findings"]["rbac"]["roles"], [])
            self.assertEqual(res["findings"]["feature_flags"], [])
            self.assertEqual(res["findings"]["infra_leaks"]["internal_net"], [])
            self.assertEqual(res["findings"]["source_maps"], [])
            self.assertEqual(res["findings"]["secrets"], [])

    def test_api_template_fn_axios_obj_multiconcat_and_origins(self) -> None:
        js = (
            "fetch(`/api/v1/users/${encodeURIComponent(id)}`);\n"
            'axios({ method: "POST", url: "/api/v1/orders" });\n'
            'fetch("/api/" + "v1/" + "users/export");\n'
            'fetch("https://api-a.example.com/v1/items");\n'
            'fetch("https://api-b.example.com/v1/items");\n'
        )
        apis = pl.extract_api_surface(js)
        self.assertIn("/api/v1/users/{param}", apis)
        self.assertIn("/api/v1/orders", apis)
        self.assertEqual(apis["/api/v1/orders"]["methods"], ["POST"])
        self.assertIn("/api/v1/users/export", apis)
        self.assertEqual(
            apis["/v1/items"]["origins"],
            ["https://api-a.example.com", "https://api-b.example.com"],
        )

    def test_supabase_anon_jwt_under_apikey_stripe_test_and_multi_file_secrets(self) -> None:
        supa_anon_jwt = (
            "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9."
            "eyJpc3MiOiJzdXBhYmFzZSIsInJvbGUiOiJhbm9uIn0."
            "SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"
        )
        stripe_test = "sk_test_" + "1234567890abcdef1234"
        shared_secret = "plens_live_9xK4mQ7vR2nL8pW3zT6yB5cF1hJ0dS"

        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            (tmp_dir / "a.js").write_text(
                f'const cfg = {{ apiKey: "{supa_anon_jwt}" }};\n'
                f'const s = "{shared_secret}";\n',
                encoding="utf-8",
            )
            (tmp_dir / "b.js").write_text(
                f'const dup = "{shared_secret}";\n',
                encoding="utf-8",
            )
            (tmp_dir / "stripe_test.js").write_text(
                f'const st = "{stripe_test}";\n',
                encoding="utf-8",
            )

            res = pl.scan_target(tmp_dir)
            by_kind = {s["kind"]: s for s in res["findings"]["secrets"]}
            self.assertEqual(by_kind["public_client_key"]["severity"], "info")
            self.assertEqual(by_kind["public_client_key"]["provider"], "supabase_anon_key")
            self.assertEqual(by_kind["prefixed_token"]["sources"], ["a.js", "b.js"])
            self.assertEqual(by_kind["stripe_key"]["severity"], "high")

            # Isolated sk_test_ should NOT trigger the 75+ Critical floor
            st_res = pl.scan_target(tmp_dir / "stripe_test.js")
            self.assertFalse(st_res["risk"]["critical_secret_floor_applied"])
            self.assertLess(st_res["risk"]["score"], 75)

    def test_routes_jsx_nav_nested_rbac_enterprise_nested_flags_sql_and_ipv6(self) -> None:
        js = (
            '<Link to="/admin/panel" /><Navigate to="/internal/debug" />\n'
            'const router = [{ path: "/app", children: [{ path: "secret-users" }] }];\n'
            'const perms = { loan_officer: ["invoices.write", "CAN_APPROVE_LOANS"] };\n'
            'const featureFlags = { beta: { enabled: true }, secretAdminMode: true };\n'
            'ldClient.variation("new-billing-ui", false);\n'
            'useFlag("canary-search");\n'
            'const sql = "drop table users; grant all on audit_logs to guest";\n'
            'const v6 = "http://[fd12:3456:789a::1]:8080/health";\n'
        )
        routes = pl.extract_routes(js)
        self.assertIn("/admin/panel", routes["internal"])
        self.assertIn("/internal/debug", routes["internal"])
        self.assertIn("/secret-users", routes["all"])

        rbac = pl.extract_rbac(js)
        self.assertIn("loan_officer", rbac["roles"])
        self.assertEqual(
            rbac["permission_matrix"]["loan_officer"],
            ["CAN_APPROVE_LOANS", "invoices.write"],
        )

        flags = pl.extract_feature_flags(js)
        self.assertIn("beta", flags)
        self.assertIn("secretAdminMode", flags)
        self.assertNotIn("enabled", flags)
        self.assertIn("new-billing-ui", flags)
        self.assertIn("canary-search", flags)

        infra = pl.extract_infra_leaks(js)
        self.assertTrue(any("drop table users" in x.lower() for x in infra["sql_db"]))
        self.assertTrue(any("fd12:3456:789a::1" in x for x in infra["internal_net"]))

    def test_webpack_hash_runtime_json_csp_sha256_diff_nav_and_cli_config(self) -> None:
        self.assertEqual(
            pl.parse_vite_asset_name("main.a1b2c3d4.js"),
            {"base": "main", "build_hash": "a1b2c3d4", "ext": "js"},
        )
        self.assertIsNone(pl.parse_vite_asset_name("vendor.chunk.js"))

        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            v1 = tmp_dir / "v1"
            v2 = tmp_dir / "v2"
            v1.mkdir()
            v2.mkdir()
            (v1 / "app-11223344.js").write_text("export const a=1;\n", encoding="utf-8")
            (v2 / "app-99887766.js").write_text("export const b=2;\n", encoding="utf-8")
            (v2 / "config.json").write_text(
                '{"apiUrl": "https://vault.corp.internal", "featureFlags": {"adminBeta": true}}',
                encoding="utf-8",
            )

            scan_v2 = pl.scan_target(v2)
            self.assertIn("https://vault.corp.internal", scan_v2["findings"]["infra_leaks"]["internal_net"])
            self.assertIn("adminBeta", scan_v2["findings"]["feature_flags"])

            # CSP must use script-src 'sha256-...' + form-action 'none' (no script-src 'unsafe-inline')
            scan_html = pl.render_html_report(scan_v2)
            self.assertIn("script-src 'sha256-", scan_html)
            self.assertIn("form-action 'none'", scan_html)
            self.assertNotIn("script-src 'unsafe-inline'", scan_html)

            # Diff with chunk changes but 0 semantic changes: All Findings count must include chunks
            diff_dir_a = tmp_dir / "da"
            diff_dir_b = tmp_dir / "db"
            diff_dir_a.mkdir()
            diff_dir_b.mkdir()
            (diff_dir_a / "a-11223344.js").write_text("export const x=1;\n", encoding="utf-8")
            (diff_dir_b / "a-55667788.js").write_text("export const y=1;\n", encoding="utf-8")
            diff_html = pl.render_html_report(pl.diff_targets(diff_dir_a, diff_dir_b))
            self.assertIn('data-cat="all"><span>All Findings</span><span class="nav-count">1</span>', diff_html)

            # CLI --config integration test
            cfg_file = tmp_dir / "custom.json"
            cfg_file.write_text(
                json.dumps({"extra_cli_flags": ["--yenile"], "public_endpoints": ["/api/v1/custom-public"]}),
                encoding="utf-8",
            )
            sample_js = tmp_dir / "sample.js"
            sample_js.write_text(
                'fetch("/api/v1/custom-public"); const c = "./tool --yenile";\n',
                encoding="utf-8",
            )
            proc = self._run_cli("scan", str(sample_js), "--config", str(cfg_file), "--json", "-")
            self.assertEqual(proc.returncode, 0, msg=proc.stderr)
            payload = json.loads(proc.stdout)
            self.assertIn("--yenile", payload["findings"]["infra_leaks"]["cli_ops"])
            self.assertEqual(payload["risk"]["breakdown"][0]["score"], 0)

    def test_sarif_210_output_for_scan_and_diff(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            scan_sarif = Path(tmp) / "scan.sarif"
            diff_sarif = Path(tmp) / "diff.sarif"

            p_scan = self._run_cli("scan", str(V1_DIST), "--sarif", str(scan_sarif))
            self.assertEqual(p_scan.returncode, 0, msg=p_scan.stderr)
            s_doc = json.loads(scan_sarif.read_text(encoding="utf-8"))
            self.assertEqual(s_doc["version"], "2.1.0")
            self.assertIn("sarif-schema-2.1.0", s_doc["$schema"])
            run = s_doc["runs"][0]
            self.assertEqual(run["tool"]["driver"]["name"], "preauth-lens")
            self.assertEqual(run["tool"]["driver"]["version"], pl.VERSION)
            rule_ids = {r["ruleId"] for r in run["results"]}
            self.assertTrue({"PLENS001", "PLENS002", "PLENS003", "PLENS004", "PLENS005", "PLENS006", "PLENS007"}.issubset(rule_ids))

            p_diff = self._run_cli("diff", str(V1_DIST), str(V2_DIST), "--sarif", str(diff_sarif))
            self.assertEqual(p_diff.returncode, 0, msg=p_diff.stderr)
            d_doc = json.loads(diff_sarif.read_text(encoding="utf-8"))
            self.assertEqual(d_doc["version"], "2.1.0")
            d_msgs = [r["message"]["text"] for r in d_doc["runs"][0]["results"]]
            self.assertTrue(any("/api/v1/billing/invoices" in m for m in d_msgs))
            self.assertTrue(any("/api/admin/webhooks/{param}/test" in m for m in d_msgs))

    def test_diff_fail_on_regression_gate(self) -> None:
        # v1_dist -> v2_dist has score_delta == 0 and no new secret/infra/sourcemap -> exit 0
        p_ok = self._run_cli("diff", str(V1_DIST), str(V2_DIST), "--fail-on-regression")
        self.assertEqual(p_ok.returncode, 0, msg=p_ok.stderr)

        with tempfile.TemporaryDirectory() as tmp:
            v1 = Path(tmp) / "v1"
            v2 = Path(tmp) / "v2"
            v1.mkdir()
            v2.mkdir()
            (v1 / "app.js").write_text('export const a=()=>fetch("/api/v1/auth/login");\n', encoding="utf-8")
            (v2 / "app.js").write_text(
                'export const a=()=>fetch("/api/v1/auth/login");\n'
                'const h="https://vault.corp.internal";\n',
                encoding="utf-8",
            )
            p_reg = self._run_cli("diff", str(v1), str(v2), "--fail-on-regression")
            self.assertEqual(p_reg.returncode, 2, msg=p_reg.stderr)


class TestV152FinalHotfixes(unittest.TestCase):
    def test_js_expr_keywords_no_nameerror_and_no_stale_patterns_version(self) -> None:
        from preauth_lens import patterns

        self.assertFalse(hasattr(patterns, "VERSION"))
        self.assertIn(
            "redis.internal",
            pl.extract_infra_leaks('function f(){return "db@redis.internal"}')["internal_net"],
        )
        self.assertIn(
            "fd12:3456:789a::1",
            pl.extract_infra_leaks('function f(){return "fd12:3456:789a::1"}')["internal_net"],
        )
        self.assertEqual(
            pl.extract_sourcemaps_and_secrets(
                'function f(){return "foo //# sourceMappingURL=x.map"}', "a.js"
            )["source_maps"],
            [],
        )

    def test_sql_ui_fp_rbac_icons_fp_sentry_public_dsn_and_aws_example_filter(self) -> None:
        ui_text = (
            'const a="Click here to create user account";'
            'const b="Drag and drop table columns to reorder";'
            'const c="We will grant access on billing to your manager";'
            'const d="Revoke access on workspace from inactive members";'
            'const e="Please alter role permissions carefully";'
        )
        self.assertEqual(pl.extract_infra_leaks(ui_text)["sql_db"], [])
        real_sql = 'const q="drop table users; grant all on audit_logs to guest";'
        self.assertEqual(len(pl.extract_infra_leaks(real_sql)["sql_db"]), 2)

        icons_metrics = (
            'const icons = { sidebar: ["mdi:home", "mdi:settings", "fa:user"] };'
            'const chart = { series: ["metric:cpu", "metric:mem"] };'
        )
        self.assertEqual(pl.extract_rbac(icons_metrics)["roles"], [])

        pub_sentry_and_aws_ex = (
            'const cfg = { sentry_dsn: "https://a1b2c3d4e5f6g7h8@o12345.ingest.sentry.io/99999" };\n'
            'const docs = "AKIA" + "IOSFODNN7EXAMPLE";\n'
            'const rawEx = "AKIAIOSFODNN7EXAMPLE";\n'
        )
        secs = pl.extract_sourcemaps_and_secrets(pub_sentry_and_aws_ex, "a.js")["secrets"]
        self.assertEqual(len(secs), 1)
        self.assertEqual(secs[0]["kind"], "public_client_key")
        self.assertEqual(secs[0]["severity"], "info")
        self.assertEqual(secs[0]["provider"], "sentry_public_dsn")

    def test_api_special_chars_comma_isolation_multiline_axios_large_mapdeps_and_asset_names(self) -> None:
        js = (
            'fetch("/api/v1/users?fields=id,name");\n'
            'fetch("/api/v1/@me/profile");\n'
            'fetch("/api/v1/search?q=foo+bar");\n'
            'const a = fetch("/api/v1/a"), b = fetch("/api/v1/b", { method: "DELETE" });\n'
            'axios({\n  method: "PUT",\n  url: "/api/v1/profile"\n});\n'
        )
        apis = pl.extract_api_surface(js)
        self.assertIn("/api/v1/users", apis)
        self.assertIn("/api/v1/@me/profile", apis)
        self.assertIn("/api/v1/search", apis)
        self.assertEqual(apis["/api/v1/a"]["methods"], [])
        self.assertEqual(apis["/api/v1/b"]["methods"], ["DELETE"])
        self.assertEqual(apis["/api/v1/profile"]["methods"], ["PUT"])

        # Large Vite __vite__mapDeps (> 4000 chars, 180 chunks)
        deps_entries = [f'"assets/Chunk{i:03d}-A1B2C3{i:02d}.js"' for i in range(180)]
        big_map = f"const __vite__mapDeps=(i,d=[{','.join(deps_entries)}])=>i;"
        self.assertGreater(len(big_map), 5000)
        self.assertEqual(len(pl.extract_vite_chunks(big_map)["map_deps"]), 180)

        # Asset name parsing: reject PascalCase words, accept CRA .chunk.js
        self.assertIsNone(pl.parse_vite_asset_name("Admin-Dashboard.js"))
        self.assertIsNone(pl.parse_vite_asset_name("User-Settings.js"))
        self.assertEqual(
            pl.parse_vite_asset_name("main.a1b2c3d4.chunk.js"),
            {"base": "main", "build_hash": "a1b2c3d4", "ext": "js"},
        )

    def test_sarif_public_config_diff_posix_uri_and_origins_in_diff_and_reporters(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            v1 = tmp_dir / "v1"
            v2 = tmp_dir / "v2"
            (v1 / "assets").mkdir(parents=True)
            (v2 / "assets").mkdir(parents=True)

            (v1 / "assets" / "app-11223344.js").write_text(
                'fetch("https://api.prod.example.com/v1/items");\n', encoding="utf-8"
            )
            (v2 / "assets" / "app-55667788.js").write_text(
                'fetch("https://api.staging.example.com/v1/items");\n'
                'fetch("/api/v1/custom-public");\n'
                'const h = "https://vault.corp.internal";\n',
                encoding="utf-8",
            )

            cfg = {"public_endpoints": ["/api/v1/custom-public"]}
            scan_v2 = pl.scan_target(v2, config=cfg)
            sarif_scan = pl.render_sarif_report(scan_v2)
            scan_msgs = [r["message"]["text"] for r in sarif_scan["runs"][0]["results"]]
            self.assertFalse(any("/api/v1/custom-public" in m for m in scan_msgs))

            # Origins visible in terminal & HTML
            self.assertIn("https://api.staging.example.com", pl.format_scan_terminal(scan_v2))
            self.assertIn("https://api.staging.example.com", pl.render_html_report(scan_v2))

            # Diff tracks origin change + diff SARIF uses real POSIX file URI (not directory or backslash)
            diff_res = pl.diff_targets(v1, v2, config=cfg)
            self.assertIn("/v1/items", diff_res["diff"]["api_endpoints"]["changed"])
            self.assertEqual(
                diff_res["diff"]["api_endpoints"]["changed"]["/v1/items"]["origins_added"],
                ["https://api.staging.example.com"],
            )
            self.assertIn("+origins:https://api.staging.example.com", pl.format_diff_terminal(diff_res))

            sarif_diff = pl.render_sarif_report(diff_res)
            uris = [
                r["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
                for r in sarif_diff["runs"][0]["results"]
            ]
            self.assertIn("assets/app-55667788.js", uris)
            for uri in uris:
                self.assertNotIn("\\", uri)


if __name__ == "__main__":
    unittest.main()
