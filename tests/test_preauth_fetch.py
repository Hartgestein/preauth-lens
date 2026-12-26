from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import gzip
import json
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import threading
import unittest
from unittest import mock

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT))

import preauth_fetch as pf

V1_DIST = PROJECT_ROOT / "tests" / "fixtures" / "v1_dist"
V2_DIST = PROJECT_ROOT / "tests" / "fixtures" / "v2_dist"


class _MockSPAServer:
    """Local ThreadingHTTPServer serving an in-memory route table and recording requests."""

    def __init__(
        self,
        routes: dict[str, tuple[int, str, bytes] | tuple[int, str, bytes, dict[str, str]]],
    ) -> None:
        self.routes = routes
        self.requests_seen: list[tuple[str, str]] = []  # (path, user_agent)
        self.hosts_seen: list[str] = []

        outer = self

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self) -> None:  # noqa: N802
                ua = self.headers.get("User-Agent", "")
                outer.requests_seen.append((self.path, ua))
                outer.hosts_seen.append(self.headers.get("Host", ""))
                clean_path = self.path.split("?", 1)[0]
                entry = outer.routes.get(clean_path)
                if entry is None:
                    self.send_response(404)
                    self.send_header("Content-Type", "text/plain")
                    self.end_headers()
                    self.wfile.write(b"Not Found")
                    return

                if len(entry) == 4:
                    status, ctype, body, extra_headers = entry
                else:
                    status, ctype, body = entry
                    extra_headers = {}

                self.send_response(status)
                if ctype:
                    self.send_header("Content-Type", ctype)
                self.send_header("Content-Length", str(len(body)))
                for hk, hv in extra_headers.items():
                    self.send_header(hk, hv)
                self.end_headers()
                if body:
                    self.wfile.write(body)

            def log_message(self, format: str, *args: object) -> None:  # noqa: A002
                return

        self._server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.port = self._server.server_address[1]
        self.base_url = f"http://127.0.0.1:{self.port}"
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)

    def __enter__(self) -> "_MockSPAServer":
        self._thread.start()
        return self

    def __exit__(self, *exc: object) -> None:
        self._server.shutdown()
        self._server.server_close()
        self._thread.join(timeout=3)


def _routes_from_fixture(fixture_dir: Path, extra_html_snippet: str = "") -> dict[str, tuple[int, str, bytes]]:
    index_html = (fixture_dir / "index.html").read_text(encoding="utf-8")
    if extra_html_snippet:
        index_html = index_html.replace("</head>", f"    {extra_html_snippet}\n  </head>")
    routes: dict[str, tuple[int, str, bytes]] = {
        "/": (200, "text/html; charset=utf-8", index_html.encode("utf-8")),
        "/index.html": (200, "text/html; charset=utf-8", index_html.encode("utf-8")),
    }
    for fpath in sorted((fixture_dir / "assets").glob("*")):
        ctype = (
            "text/css; charset=utf-8"
            if fpath.suffix == ".css"
            else "application/javascript; charset=utf-8"
        )
        routes[f"/assets/{fpath.name}"] = (200, ctype, fpath.read_bytes())
    return routes


class TestSSRFProtection(unittest.TestCase):
    def test_blocks_private_loopback_link_local_cgnat_and_bad_schemes(self) -> None:
        blocked_urls = [
            "http://127.0.0.1:8080/",
            "http://10.0.0.15/",
            "http://172.16.4.1/",
            "http://192.168.1.50/",
            "http://169.254.169.254/latest/meta-data/",
            "http://100.64.0.10/",
            "http://192.0.2.10/",
            "http://224.0.0.1/",
            "http://0.0.0.0/",
            "http://[::1]:8000/",
            "http://[::ffff:127.0.0.1]/",
            "http://[64:ff9b::1]/",
            "http://[2002::1]/",
            "file:///etc/passwd",
            "ftp://example.com/bundle.js",
        ]
        for url in blocked_urls:
            with self.subTest(url=url):
                with self.assertRaises(pf.SSRFBlockedError):
                    pf.validate_url_ssrf(url, allow_private=False)

        # Public IPs must pass fail-closed is_global check
        self.assertFalse(pf._is_non_public_ip("93.184.216.34"))
        self.assertFalse(pf._is_non_public_ip("2606:2800:220:1:248:1893:25c8:1946"))

    def test_dns_rebinding_toctou_prevented_by_ip_pinning(self) -> None:
        """
        Simulate a TTL=0 DNS rebinding attack where 1st DNS lookup returns 127.0.0.1
        and 2nd lookup would return 169.254.169.254. Verify getaddrinfo is called ONLY
        once, socket.create_connection dials the pinned IP directly, and Host header
        preserves the original domain name.
        """
        routes = {"/": (200, "text/html", b"<!doctype html><html><body>ok</body></html>")}
        with _MockSPAServer(routes) as srv:
            dns_calls = 0
            dialed_targets: list[tuple[str, int]] = []
            real_connect_pinned = pf._connect_pinned_ip

            def fake_getaddrinfo(host: str, port: int, *args: object, **kwargs: object) -> list[object]:
                nonlocal dns_calls
                dns_calls += 1
                ip = "127.0.0.1" if dns_calls == 1 else "169.254.169.254"
                return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (ip, port))]

            def spy_connect_pinned(pinned_ip: str, port: int, timeout: float) -> socket.socket:
                dialed_targets.append((pinned_ip, port))
                return real_connect_pinned(pinned_ip, port, timeout)

            with (
                mock.patch("preauth_fetch.socket.getaddrinfo", side_effect=fake_getaddrinfo),
                mock.patch("preauth_fetch._connect_pinned_ip", side_effect=spy_connect_pinned),
                tempfile.TemporaryDirectory() as tmp,
            ):
                meta = pf.fetch_snapshot(
                    f"http://rebind.example:{srv.port}/",
                    Path(tmp) / "pinned_snap",
                    allow_private=True,
                )
                self.assertEqual(meta["total_files"], 1)
                self.assertEqual(dns_calls, 1)
                self.assertEqual(dialed_targets, [("127.0.0.1", srv.port)])
                self.assertEqual(srv.hosts_seen, [f"rebind.example:{srv.port}"])

    def test_pinned_https_connection_preserves_sni_hostname(self) -> None:
        fake_raw = mock.MagicMock()
        fake_ctx = mock.MagicMock()
        fake_ctx.wrap_socket.return_value = mock.MagicMock()

        with mock.patch("preauth_fetch._connect_pinned_ip", return_value=fake_raw) as m_conn:
            conn = pf._PinnedHTTPSConnection(
                host="secure.example.com",
                port=443,
                pinned_ip="93.184.216.34",
                timeout=5.0,
                context=fake_ctx,
            )
            conn.connect()
            m_conn.assert_called_once_with("93.184.216.34", 443, 5.0)
            fake_ctx.wrap_socket.assert_called_once_with(
                fake_raw, server_hostname="secure.example.com"
            )

    def test_loopback_mock_server_blocked_by_default_zero_requests_sent(self) -> None:
        routes = _routes_from_fixture(V1_DIST)
        with _MockSPAServer(routes) as srv:
            with tempfile.TemporaryDirectory() as tmp:
                with self.assertRaises(pf.SSRFBlockedError):
                    pf.fetch_snapshot(
                        f"{srv.base_url}/", Path(tmp) / "snap", allow_private=False
                    )
            # Server must not have been contacted at all
            self.assertEqual(srv.requests_seen, [])


class TestFetchLimitsAndSameOrigin(unittest.TestCase):
    def test_same_origin_static_only_no_api_calls_and_custom_ua(self) -> None:
        extra_tags = (
            '<script src="https://cdn.external.example/tracker.js"></script>\n'
            '    <script src="/api/v1/bootstrap"></script>\n'
            '    <script src="/assets/cross-redir.js"></script>'
        )
        routes = _routes_from_fixture(V1_DIST, extra_html_snippet=extra_tags)
        routes["/assets/cross-redir.js"] = (
            302,
            "text/plain",
            b"",
            {"Location": "https://evil.external.example/stolen.js"},
        )
        custom_ua = "CustomBlueTeamAudit/1.2"

        with _MockSPAServer(routes) as srv:
            with tempfile.TemporaryDirectory() as tmp:
                out_dir = Path(tmp) / "snap_v1"
                meta = pf.fetch_snapshot(
                    f"{srv.base_url}/",
                    out_dir,
                    allow_private=True,
                    user_agent=custom_ua,
                )

                # index.html + 3 v1_dist assets = 4 files
                self.assertEqual(meta["total_files"], 4)
                self.assertTrue((out_dir / "snapshot-meta.json").exists())
                self.assertTrue((out_dir / "index.html").exists())
                self.assertTrue((out_dir / "assets" / "index-A1B2C3D4.js").exists())
                self.assertTrue((out_dir / "assets" / "api-client-11223344.js").exists())
                self.assertTrue((out_dir / "assets" / "index-99887766.css").exists())

                # Verify custom User-Agent on every request & ZERO /api/ requests sent
                self.assertTrue(len(srv.requests_seen) >= 4)
                for req_path, req_ua in srv.requests_seen:
                    self.assertEqual(req_ua, custom_ua)
                    self.assertFalse(
                        req_path.startswith("/api"),
                        f"Unexpected /api/ request made: {req_path}",
                    )

                # Verify skipped reasons for cross-origin, /api/, and cross-origin redirect
                reasons = {item["url"]: item["reason"] for item in meta["skipped"]}
                self.assertEqual(
                    reasons["https://cdn.external.example/tracker.js"], "cross_origin"
                )
                self.assertEqual(
                    reasons[f"{srv.base_url}/api/v1/bootstrap"], "api_path_blocked"
                )
                self.assertTrue(
                    reasons[f"{srv.base_url}/assets/cross-redir.js"].startswith(
                        "ssrf_blocked:"
                    )
                )

    def test_max_files_limit_enforced(self) -> None:
        routes = _routes_from_fixture(V1_DIST)
        with _MockSPAServer(routes) as srv:
            with tempfile.TemporaryDirectory() as tmp:
                out_dir = Path(tmp) / "snap_limited"
                meta = pf.fetch_snapshot(
                    f"{srv.base_url}/",
                    out_dir,
                    allow_private=True,
                    max_files=2,
                )
                self.assertEqual(meta["total_files"], 2)
                skipped_reasons = [item["reason"] for item in meta["skipped"]]
                self.assertEqual(skipped_reasons.count("max_files_reached"), 2)
                self.assertTrue(any("--max-files" in w for w in meta["warnings"]))

    def test_max_bytes_limit_enforced(self) -> None:
        routes = _routes_from_fixture(V1_DIST)
        # Add a 5 KB asset that should exceed our 2200-byte cumulative budget
        routes["/assets/huge-12345678.js"] = (
            200,
            "application/javascript",
            b"a" * 5000,
        )
        idx_text = routes["/"][2].decode("utf-8").replace(
            "</head>",
            '    <script src="/assets/huge-12345678.js"></script>\n  </head>',
        )
        routes["/"] = (200, "text/html; charset=utf-8", idx_text.encode("utf-8"))

        with _MockSPAServer(routes) as srv:
            with tempfile.TemporaryDirectory() as tmp:
                out_dir = Path(tmp) / "snap_bytes"
                meta = pf.fetch_snapshot(
                    f"{srv.base_url}/",
                    out_dir,
                    allow_private=True,
                    max_bytes=2200,
                )
                self.assertLessEqual(meta["total_bytes"], 2200)
                self.assertFalse((out_dir / "assets" / "huge-12345678.js").exists())
                self.assertTrue(
                    any(item["reason"] == "max_bytes_exceeded" for item in meta["skipped"])
                )


class TestFetchCLIEndToEnd(unittest.TestCase):
    def _run_fetch_cli(self, *args: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [sys.executable, str(PROJECT_ROOT / "preauth_fetch.py"), *args],
            capture_output=True,
            text=True,
            encoding="utf-8",
            check=False,
        )

    def test_cli_ssrf_block_returns_exit_1(self) -> None:
        routes = _routes_from_fixture(V1_DIST)
        with _MockSPAServer(routes) as srv:
            with tempfile.TemporaryDirectory() as tmp:
                proc = self._run_fetch_cli(
                    f"{srv.base_url}/", "--out", str(Path(tmp) / "blocked")
                )
                self.assertEqual(proc.returncode, 1)
                self.assertIn("SSRF protection blocked", proc.stderr)
                self.assertEqual(srv.requests_seen, [])

    def test_cli_fetch_scan_and_diff_e2e_with_html_json_and_fail_above(self) -> None:
        routes_v1 = _routes_from_fixture(V1_DIST)
        routes_v2 = _routes_from_fixture(V2_DIST)

        with _MockSPAServer(routes_v1) as srv1, _MockSPAServer(routes_v2) as srv2:
            with tempfile.TemporaryDirectory() as tmp:
                tmp_dir = Path(tmp)
                snap1 = tmp_dir / "snap_v1"
                snap2 = tmp_dir / "snap_v2"
                scan_json = tmp_dir / "scan.json"
                scan_html = tmp_dir / "scan.html"
                diff_json = tmp_dir / "diff.json"
                diff_html = tmp_dir / "diff.html"

                # 1. Fetch v1 + immediate --scan + --json + --html + --fail-above 60 -> exit 2
                p1 = self._run_fetch_cli(
                    f"{srv1.base_url}/",
                    "--allow-private",
                    "--out",
                    str(snap1),
                    "--scan",
                    "--json",
                    str(scan_json),
                    "--html",
                    str(scan_html),
                    "--fail-above",
                    "60",
                )
                self.assertEqual(p1.returncode, 2, msg=p1.stderr)
                self.assertIn("OPSEC Score : 91/100  [Critical (Pre-Auth OPSEC)]", p1.stdout)
                self.assertTrue((snap1 / "snapshot-meta.json").exists())
                self.assertTrue(scan_json.exists())
                self.assertTrue(scan_html.exists())
                scan_payload = json.loads(scan_json.read_text(encoding="utf-8"))
                self.assertEqual(scan_payload["risk"]["score"], 91)
                self.assertEqual(scan_payload["summary"]["files_scanned"], 4)
                self.assertIn("OPSEC SCAN", scan_html.read_text(encoding="utf-8"))

                # 2. Fetch v2 + immediate --diff <snap1> + --json + --html + --fail-above 95 -> exit 0
                p2 = self._run_fetch_cli(
                    f"{srv2.base_url}/",
                    "--allow-private",
                    "--out",
                    str(snap2),
                    "--diff",
                    str(snap1),
                    "--json",
                    str(diff_json),
                    "--html",
                    str(diff_html),
                    "--fail-above",
                    "95",
                )
                self.assertEqual(p2.returncode, 0, msg=p2.stderr)
                self.assertIn(
                    "Deploy Summary : CSS unchanged, JS-only update + 1 new chunk added",
                    p2.stdout,
                )
                self.assertTrue((snap2 / "snapshot-meta.json").exists())
                self.assertTrue(diff_json.exists())
                self.assertTrue(diff_html.exists())
                diff_payload = json.loads(diff_json.read_text(encoding="utf-8"))
                self.assertEqual(diff_payload["summary"]["semantic_change_count"], 3)
                self.assertEqual(
                    set(diff_payload["diff"]["api_endpoints"]["added"].keys()),
                    {"/api/v1/billing/invoices", "/api/admin/webhooks/{param}/test"},
                )
                self.assertEqual(
                    set(diff_payload["diff"]["api_endpoints"]["removed"].keys()),
                    {"/api/admin/system/backup"},
                )
                self.assertIn("SEMANTIC DIFF", diff_html.read_text(encoding="utf-8"))

    def test_follow_chunks_downloads_lazy_vite_map_deps_and_scans_them(self) -> None:
        routes = _routes_from_fixture(V1_DIST)
        # Add lazy chunks referenced ONLY inside index-A1B2C3D4.js (__vite__mapDeps), NOT in index.html
        routes["/assets/admin-panel-DEADBEEF.js"] = (
            200,
            "application/javascript; charset=utf-8",
            (
                'import"./deep-vault-CAFEBABE.js";'
                'export const x=()=>fetch("/api/admin/super-secret-export","POST");'
            ).encode("utf-8"),
        )
        routes["/assets/deep-vault-CAFEBABE.js"] = (
            200,
            "application/javascript; charset=utf-8",
            b'export const y=()=>fetch("/api/admin/vault-rotate","DELETE");',
        )

        with _MockSPAServer(routes) as srv:
            with tempfile.TemporaryDirectory() as tmp:
                tmp_dir = Path(tmp)
                snap_no_chunks = tmp_dir / "no_chunks"
                snap_with_chunks = tmp_dir / "with_chunks"
                scan_json = tmp_dir / "chunks_scan.json"

                # 1. Default (without --follow-chunks): only index.html + 3 direct HTML assets = 4 files
                meta_default = pf.fetch_snapshot(
                    f"{srv.base_url}/", snap_no_chunks, allow_private=True, follow_chunks=False
                )
                self.assertEqual(meta_default["total_files"], 4)
                self.assertFalse((snap_no_chunks / "assets" / "admin-panel-DEADBEEF.js").exists())

                # 2. With --follow-chunks via CLI + --scan: discovers both 1st-hop and 2nd-hop lazy chunks
                proc = self._run_fetch_cli(
                    f"{srv.base_url}/",
                    "--allow-private",
                    "--follow-chunks",
                    "--out",
                    str(snap_with_chunks),
                    "--scan",
                    "--json",
                    str(scan_json),
                )
                self.assertEqual(proc.returncode, 0, msg=proc.stderr)
                self.assertTrue((snap_with_chunks / "assets" / "admin-panel-DEADBEEF.js").exists())
                self.assertTrue((snap_with_chunks / "assets" / "deep-vault-CAFEBABE.js").exists())

                meta_chunks = json.loads(
                    (snap_with_chunks / "snapshot-meta.json").read_text(encoding="utf-8")
                )
                self.assertTrue(meta_chunks["follow_chunks"])
                self.assertEqual(meta_chunks["total_files"], 6)

                scan_payload = json.loads(scan_json.read_text(encoding="utf-8"))
                self.assertIn(
                    "/api/admin/super-secret-export",
                    scan_payload["findings"]["api_endpoints"],
                )
                self.assertIn(
                    "/api/admin/vault-rotate",
                    scan_payload["findings"]["api_endpoints"],
                )

    def test_v131_follow_chunks_subpath_custom_assets_dir_and_full_cdn_url(self) -> None:
        self.assertEqual(pf.VERSION, pf.pl.VERSION)
        routes: dict[str, tuple[int, str, bytes]] = {
            "/panel/": (
                200,
                "text/html; charset=utf-8",
                (
                    '<!doctype html><html><head>'
                    '<script type="module" src="./static/index-A1B2C3D4.js"></script>'
                    '</head><body></body></html>'
                ).encode("utf-8"),
            ),
            "/panel/static/index-A1B2C3D4.js": (
                200,
                "application/javascript; charset=utf-8",
                (
                    'const __vite__mapDeps=(i,d=["static/Admin-12345678.js"])=>i.map(x=>d[x]);'
                    'const cdn="https://cdn.external.example/assets/lib-99887766.js";'
                ).encode("utf-8"),
            ),
            "/panel/static/Admin-12345678.js": (
                200,
                "application/javascript; charset=utf-8",
                b'import"./Deep-87654321.js";export const a=()=>fetch("/api/admin/panel");',
            ),
            "/panel/static/Deep-87654321.js": (
                200,
                "application/javascript; charset=utf-8",
                b'export const b=1;',
            ),
        }

        with _MockSPAServer(routes) as srv:
            with tempfile.TemporaryDirectory() as tmp:
                out_dir = Path(tmp) / "subpath_snap"
                meta = pf.fetch_snapshot(
                    f"{srv.base_url}/panel/",
                    out_dir,
                    allow_private=True,
                    follow_chunks=True,
                )
                self.assertEqual(meta["total_files"], 4)
                self.assertTrue((out_dir / "panel" / "static" / "index-A1B2C3D4.js").exists())
                self.assertTrue((out_dir / "panel" / "static" / "Admin-12345678.js").exists())
                self.assertTrue((out_dir / "panel" / "static" / "Deep-87654321.js").exists())

                # Full CDN URL must be cleanly skipped as cross_origin without hitting /https://...
                reasons = {item["url"]: item["reason"] for item in meta["skipped"]}
                self.assertEqual(
                    reasons["https://cdn.external.example/assets/lib-99887766.js"],
                    "cross_origin",
                )
                for req_path, _ua in srv.requests_seen:
                    self.assertTrue(
                        req_path.startswith("/panel/"),
                        f"Unexpected request outside /panel/: {req_path}",
                    )
                    self.assertNotIn("https://", req_path)


class TestV140FetcherHardening(unittest.TestCase):
    def _run_fetch_cli(self, *args: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [sys.executable, str(PROJECT_ROOT / "preauth_fetch.py"), *args],
            capture_output=True,
            text=True,
            encoding="utf-8",
            check=False,
        )

    def test_allow_origin_fetches_cdn_assets_and_blocks_unlisted_origins(self) -> None:
        cdn_routes = {
            "/assets/app-11223344.js": (
                200,
                "application/javascript; charset=utf-8",
                b'import"./lazy-55667788.js";export const a=()=>fetch("/api/v1/cdn-ep");',
            ),
            "/assets/lazy-55667788.js": (
                200,
                "application/javascript; charset=utf-8",
                b'export const b=()=>fetch("/api/v1/cdn-lazy");',
            ),
        }
        with _MockSPAServer(cdn_routes) as cdn_srv:
            app_routes = {
                "/": (
                    200,
                    "text/html; charset=utf-8",
                    (
                        '<!doctype html><html><head>'
                        f'<script type="module" src="{cdn_srv.base_url}/assets/app-11223344.js"></script>'
                        '<script src="https://evil.unlisted.example/tracker.js"></script>'
                        '</head><body></body></html>'
                    ).encode("utf-8"),
                ),
            }
            with _MockSPAServer(app_routes) as app_srv:
                with tempfile.TemporaryDirectory() as tmp:
                    tmp_dir = Path(tmp)
                    snap_no_cdn = tmp_dir / "no_cdn"
                    meta_no_cdn = pf.fetch_snapshot(
                        f"{app_srv.base_url}/", snap_no_cdn, allow_private=True
                    )
                    self.assertEqual(meta_no_cdn["total_files"], 1)

                    snap_cdn = tmp_dir / "with_cdn"
                    proc = self._run_fetch_cli(
                        f"{app_srv.base_url}/",
                        "--allow-private",
                        "--allow-origin",
                        cdn_srv.base_url,
                        "--follow-chunks",
                        "--out",
                        str(snap_cdn),
                        "--scan",
                        "--json",
                        str(tmp_dir / "cdn-scan.json"),
                    )
                    self.assertEqual(proc.returncode, 0, msg=proc.stderr)
                    meta_cdn = json.loads(
                        (snap_cdn / "snapshot-meta.json").read_text(encoding="utf-8")
                    )
                    self.assertEqual(meta_cdn["total_files"], 3)
                    self.assertIn(cdn_srv.base_url, meta_cdn["allowed_origins"])
                    reasons = {item["url"]: item["reason"] for item in meta_cdn["skipped"]}
                    self.assertEqual(
                        reasons["https://evil.unlisted.example/tracker.js"], "cross_origin"
                    )
                    scan_data = json.loads(
                        (tmp_dir / "cdn-scan.json").read_text(encoding="utf-8")
                    )
                    self.assertIn("/api/v1/cdn-ep", scan_data["findings"]["api_endpoints"])
                    self.assertIn("/api/v1/cdn-lazy", scan_data["findings"]["api_endpoints"])

    def test_gzip_decompression_and_zip_bomb_protection(self) -> None:
        legit_js = b'export const ok=()=>fetch("/api/v1/gzip-ok");'
        gz_legit = gzip.compress(legit_js)
        # Zip bomb: 120 KB of zeros compresses to < 300 bytes
        gz_bomb = gzip.compress(b"A" * 120_000)
        self.assertLess(len(gz_bomb), 1000)

        routes = {
            "/": (
                200,
                "text/html; charset=utf-8",
                (
                    '<!doctype html><html><head>'
                    '<script src="/assets/legit-11223344.js"></script>'
                    '<script src="/assets/bomb-99887766.js"></script>'
                    '</head><body></body></html>'
                ).encode("utf-8"),
            ),
            "/assets/legit-11223344.js": (
                200,
                "application/javascript",
                gz_legit,
                {"Content-Encoding": "gzip"},
            ),
            "/assets/bomb-99887766.js": (
                200,
                "application/javascript",
                gz_bomb,
                {"Content-Encoding": "gzip"},
            ),
        }

        with _MockSPAServer(routes) as srv:
            with tempfile.TemporaryDirectory() as tmp:
                out_dir = Path(tmp) / "gz_snap"
                meta = pf.fetch_snapshot(
                    f"{srv.base_url}/",
                    out_dir,
                    allow_private=True,
                    max_bytes=4096,
                )
                # Legit gzip asset must be transparently decompressed & saved
                legit_path = out_dir / "assets" / "legit-11223344.js"
                self.assertTrue(legit_path.exists())
                self.assertEqual(legit_path.read_bytes(), legit_js)
                # Zip bomb must be blocked cleanly without exceeding max_bytes
                self.assertFalse((out_dir / "assets" / "bomb-99887766.js").exists())
                reasons = {item["url"]: item["reason"] for item in meta["skipped"]}
                self.assertEqual(
                    reasons[f"{srv.base_url}/assets/bomb-99887766.js"],
                    "max_bytes_exceeded",
                )

    def test_base_href_preload_script_slashless_subpath_and_deep_spa_route(self) -> None:
        # Scenario A: <base href="/portal/"> + <link rel="preload" as="script">
        routes_base = {
            "/start": (
                200,
                "text/html; charset=utf-8",
                (
                    '<!doctype html><html><head>'
                    '<base href="/portal/">'
                    '<link rel="preload" as="script" href="assets/pre-11223344.js">'
                    '</head><body></body></html>'
                ).encode("utf-8"),
            ),
            "/portal/assets/pre-11223344.js": (
                200,
                "application/javascript",
                b'export const pre=1;',
            ),
        }
        with _MockSPAServer(routes_base) as srv:
            with tempfile.TemporaryDirectory() as tmp:
                out_dir = Path(tmp) / "base_snap"
                meta = pf.fetch_snapshot(
                    f"{srv.base_url}/start", out_dir, allow_private=True
                )
                self.assertEqual(meta["total_files"], 2)
                self.assertTrue((out_dir / "portal" / "assets" / "pre-11223344.js").exists())

        # Scenario B: Deep SPA route (/app/dashboard/overview) + slashless sub-path (/panel)
        routes_deep = {
            "/app/dashboard/overview": (
                200,
                "text/html; charset=utf-8",
                (
                    '<!doctype html><html><head>'
                    '<script type="module" src="/app/assets/index-12345678.js"></script>'
                    '</head><body></body></html>'
                ).encode("utf-8"),
            ),
            "/app/assets/index-12345678.js": (
                200,
                "application/javascript",
                b'const __vite__mapDeps=(i,d=["assets/Admin-87654321.js"])=>i.map(x=>d[x]);',
            ),
            "/app/assets/Admin-87654321.js": (
                200,
                "application/javascript",
                b'export const a=()=>fetch("/api/admin/deep-ok");',
            ),
            "/panel": (
                200,
                "text/html; charset=utf-8",
                (
                    '<!doctype html><html><head>'
                    '<script type="module" src="/panel/static/index-A1B2C3D4.js"></script>'
                    '</head><body></body></html>'
                ).encode("utf-8"),
            ),
            "/panel/static/index-A1B2C3D4.js": (
                200,
                "application/javascript",
                b'const __vite__mapDeps=(i,d=["static/Lazy-55667788.js"])=>i.map(x=>d[x]);',
            ),
            "/panel/static/Lazy-55667788.js": (
                200,
                "application/javascript",
                b'export const ok=1;',
            ),
        }
        with _MockSPAServer(routes_deep) as srv:
            with tempfile.TemporaryDirectory() as tmp:
                deep_dir = Path(tmp) / "deep_snap"
                meta_deep = pf.fetch_snapshot(
                    f"{srv.base_url}/app/dashboard/overview",
                    deep_dir,
                    allow_private=True,
                    follow_chunks=True,
                )
                self.assertEqual(meta_deep["total_files"], 3)
                self.assertTrue((deep_dir / "app" / "assets" / "Admin-87654321.js").exists())

                panel_dir = Path(tmp) / "panel_snap"
                meta_panel = pf.fetch_snapshot(
                    f"{srv.base_url}/panel",
                    panel_dir,
                    allow_private=True,
                    follow_chunks=True,
                )
                self.assertEqual(meta_panel["total_files"], 3)
                self.assertTrue((panel_dir / "panel" / "static" / "Lazy-55667788.js").exists())

    def test_follow_chunks_default_max_files_60_and_windows_reserved_names(self) -> None:
        routes = {
            "/": (
                200,
                "text/html; charset=utf-8",
                (
                    '<!doctype html><html><head>'
                    '<script src="/assets/CON.js"></script>'
                    '<script src="/assets/NUL.js"></script>'
                    '<script src="/assets/COM1.chunk.js"></script>'
                    '</head><body></body></html>'
                ).encode("utf-8"),
            ),
            "/assets/CON.js": (200, "application/javascript", b"export const c=1;"),
            "/assets/NUL.js": (200, "application/javascript", b"export const n=2;"),
            "/assets/COM1.chunk.js": (200, "application/javascript", b"export const m=3;"),
        }
        with _MockSPAServer(routes) as srv:
            with tempfile.TemporaryDirectory() as tmp:
                snap_no_follow = Path(tmp) / "no_follow"
                meta_no_follow = pf.fetch_snapshot(
                    f"{srv.base_url}/",
                    snap_no_follow,
                    allow_private=True,
                    follow_chunks=False,
                )
                self.assertEqual(meta_no_follow["limits"]["max_files"], 20)
                self.assertTrue((snap_no_follow / "assets" / "_CON.js").exists())
                self.assertTrue((snap_no_follow / "assets" / "_NUL.js").exists())
                self.assertTrue((snap_no_follow / "assets" / "_COM1.chunk.js").exists())

                snap_follow = Path(tmp) / "with_follow"
                meta_follow = pf.fetch_snapshot(
                    f"{srv.base_url}/",
                    snap_follow,
                    allow_private=True,
                    follow_chunks=True,
                )
                self.assertEqual(meta_follow["limits"]["max_files"], 60)


class TestV150FetcherSecurityAndEdgeCases(unittest.TestCase):
    def test_max_requests_blocks_404_storm_bypass(self) -> None:
        scripts = "".join(
            f'<script src="/assets/missing-{i}.js"></script>' for i in range(40)
        )
        routes = {
            "/": (
                200,
                "text/html; charset=utf-8",
                f"<!doctype html><html><head>{scripts}</head><body></body></html>".encode("utf-8"),
            ),
        }
        with _MockSPAServer(routes) as srv:
            with tempfile.TemporaryDirectory() as tmp:
                out_dir = Path(tmp) / "storm_snap"
                meta = pf.fetch_snapshot(
                    f"{srv.base_url}/",
                    out_dir,
                    allow_private=True,
                    max_files=5,
                    max_requests=8,
                )
                self.assertEqual(meta["requests_made"], 8)
                self.assertLessEqual(len(srv.requests_seen), 8)
                reasons = [s["reason"] for s in meta["skipped"]]
                self.assertIn("max_requests_reached", reasons)

    def test_spa_html_fallback_extensionless_asset_collision_and_meta_reservation(self) -> None:
        routes = {
            "/": (
                200,
                "text/html; charset=utf-8",
                (
                    '<!doctype html><html><head>'
                    '<script src="/assets/missing-chunk.js"></script>'
                    '<script src="/bundle?v=123"></script>'
                    '<script src="/assets.js"></script>'
                    '<script src="/assets.js/nested.js"></script>'
                    '<script src="/assets/app.js"></script>'
                    '<script src="/snapshot-meta.json"></script>'
                    '<script src="/app/api/v1/users"></script>'
                    '<script type="module">import("./assets/lazy-A1B2C3D4.js");</script>'
                    '</head><body></body></html>'
                ).encode("utf-8"),
            ),
            # Nginx SPA fallback returning 200 OK text/html for missing JS
            "/assets/missing-chunk.js": (
                200,
                "text/html; charset=utf-8",
                b"<!doctype html><html><body>Fallback SPA</body></html>",
            ),
            # Extensionless JS asset (MockServer matches clean_path without query)
            "/bundle": (
                200,
                "application/javascript",
                b'export const secretCall=()=>fetch("/api/v1/super-secret");',
            ),
            # Exact file/dir collision: /assets.js file AND /assets.js/nested.js child
            "/assets.js": (
                200,
                "application/javascript",
                b"export const rootAsset=1;",
            ),
            "/assets.js/nested.js": (
                200,
                "application/javascript",
                b"export const nestedCollision=4;",
            ),
            "/assets/app.js": (
                200,
                "application/javascript",
                b"export const nestedAsset=2;",
            ),
            # Attempting to collide with snapshot-meta.json
            "/snapshot-meta.json": (
                200,
                "application/javascript",
                b"export const tricked=3;",
            ),
            # Lazy chunk referenced from inline <script type="module">
            "/assets/lazy-A1B2C3D4.js": (
                200,
                "application/javascript",
                b'export const lazy=()=>fetch("/api/v1/from-inline");',
            ),
        }
        with _MockSPAServer(routes) as srv:
            with tempfile.TemporaryDirectory() as tmp:
                out_dir = Path(tmp) / "edge_snap"
                out_dir.mkdir()
                (out_dir / "stale.js").write_text("export const stale=1;", encoding="utf-8")

                meta = pf.fetch_snapshot(
                    f"{srv.base_url}/",
                    out_dir,
                    allow_private=True,
                    follow_chunks=True,
                )
                # Non-empty output dir warning
                self.assertTrue(any("not empty" in w for w in meta["warnings"]))

                # SPA HTML fallback skipped & not saved
                reasons = {s["url"]: s["reason"] for s in meta["skipped"]}
                self.assertEqual(
                    reasons[f"{srv.base_url}/assets/missing-chunk.js"],
                    "spa_html_fallback",
                )
                self.assertFalse((out_dir / "assets" / "missing-chunk.js").exists())

                # Sub-path /app/api/v1/users blocked
                self.assertEqual(
                    reasons[f"{srv.base_url}/app/api/v1/users"],
                    "api_path_blocked",
                )

                # Extensionless /bundle?v=123 saved with .js and scanned cleanly
                local_paths = {d["local_path"] for d in meta["downloaded"]}
                self.assertIn("bundle.js", local_paths)
                self.assertIn("assets/app.js", local_paths)
                self.assertIn("assets/lazy-A1B2C3D4.js", local_paths)
                # /snapshot-meta.json asset must be saved under a non-colliding path, preserving real metadata JSON
                self.assertTrue(
                    any(p.startswith("snapshot-meta-") and p.endswith(".json") for p in local_paths)
                )
                meta_disk = json.loads((out_dir / "snapshot-meta.json").read_text(encoding="utf-8"))
                self.assertEqual(meta_disk["tool"], "preauth-lens-fetch")

                # Scanning the snapshot catches endpoints from both extensionless bundle and inline module chunk
                scan_res = pf.pl.scan_target(out_dir)
                self.assertIn("/api/v1/super-secret", scan_res["findings"]["api_endpoints"])
                self.assertIn("/api/v1/from-inline", scan_res["findings"]["api_endpoints"])

    def test_https_to_http_downgrade_redirect_is_blocked(self) -> None:
        class _FakeResp:
            status = 302
            reason = "Found"
            def getheader(self, name: str, default: str | None = None) -> str | None:
                if name.lower() == "location":
                    return "http://example.com/downgraded"
                return default

        class _FakeConn:
            def close(self) -> None:
                pass

        with mock.patch.object(pf, "validate_url_ssrf", return_value=["93.184.216.34"]), mock.patch.object(
            pf, "_open_pinned_request", return_value=(_FakeConn(), _FakeResp())
        ):
            with self.assertRaises(pf.SSRFBlockedError) as ctx:
                pf._download_single_url(
                    "https://example.com/",
                    allow_private=False,
                    max_bytes=1024,
                    timeout=5.0,
                    user_agent="test",
                )
            self.assertIn("downgrade", str(ctx.exception).lower())

    def test_v151_bugfixes_bad_port_base_dot_api_chunk_case_collision_and_interleave(self) -> None:
        # 1. Dual-stack IP family interleave
        interleaved = pf._interleave_ip_families(["2001:db8::1", "2001:db8::2", "2001:db8::3", "93.184.216.34"])
        self.assertEqual(interleaved[0], "93.184.216.34")
        self.assertEqual(interleaved[1], "2001:db8::1")

        # 2. _resolve_vite_chunk_base distinguishes map_deps (base:'./') vs relative JS import
        base_map = pf._resolve_vite_chunk_base(
            "https://site.com/assets/index-1234.js", "./assets/Admin-5678.js", "https://site.com/", is_map_dep=True
        )
        self.assertEqual(base_map, "https://site.com/")

        # 3. --allow-origin rejects path components
        with self.assertRaises(ValueError):
            pf._parse_origin_arg("https://cdn.jsdelivr.net/npm/org")

        # 4. Static JS under /assets/api/ is allowed; non-static /app/api/v1/users is blocked
        self.assertFalse(pf._is_blocked_api_path("/assets/api/client-a1b2c3d4.js"))
        self.assertTrue(pf._is_blocked_api_path("/app/api/v1/users"))

        # 5. Bad port link does not crash snapshot; App.js vs app.js case-collision handled cleanly;
        #    redirect to /api/ is blocked
        routes = {
            "/": (
                200,
                "text/html; charset=utf-8",
                (
                    '<!doctype html><html><head>'
                    '<script src="https://example.com:99999/bad.js"></script>'
                    '<script src="/assets/api/client-A1B2C3D4.js"></script>'
                    '<script src="/assets/App.js"></script>'
                    '<script src="/assets/app.js"></script>'
                    '<script src="/assets/redir.js"></script>'
                    '</head><body></body></html>'
                ).encode("utf-8"),
            ),
            "/assets/api/client-A1B2C3D4.js": (200, "application/javascript", b"export const c=1;"),
            "/assets/App.js": (200, "application/javascript", b"export const big=1;"),
            "/assets/app.js": (200, "application/javascript", b"export const small=2;"),
            "/assets/redir.js": (302, "text/plain", b"", {"Location": "/api/internal"}),
            "/api/internal": (200, "application/json", b'{"secret":true}'),
        }
        with _MockSPAServer(routes) as srv:
            with tempfile.TemporaryDirectory() as tmp:
                out_dir = Path(tmp) / "v151_snap"
                meta = pf.fetch_snapshot(f"{srv.base_url}/", out_dir, allow_private=True)
                local_paths = {d["local_path"] for d in meta["downloaded"]}
                self.assertIn("assets/api/client-A1B2C3D4.js", local_paths)
                # Case-insensitive collision must produce two distinct filenames
                app_files = [p for p in local_paths if p.lower().startswith("assets/app")]
                self.assertEqual(len(app_files), 2)
                # Redirect to /api/internal must be blocked and never requested
                self.assertNotIn("/api/internal", [p for p, _ in srv.requests_seen])
                reasons = {s["url"]: s["reason"] for s in meta["skipped"]}
                self.assertEqual(reasons["https://example.com:99999/bad.js"], "invalid_url")
                self.assertIn("ssrf_blocked", reasons[f"{srv.base_url}/assets/redir.js"])

        # 6. CLI invalid target URL returns exit code 1 cleanly (no traceback)
        proc = subprocess.run(
            [sys.executable, str(PROJECT_ROOT / "preauth_fetch.py"), "http://[invalid"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            check=False,
        )
        self.assertEqual(proc.returncode, 1)
        self.assertIn("Error:", proc.stderr)


if __name__ == "__main__":
    unittest.main()
