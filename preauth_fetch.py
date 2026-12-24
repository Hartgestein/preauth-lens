#!/usr/bin/env python3
"""
preauth-lens-fetch: Companion same-origin static SPA asset fetcher for preauth-lens.

Scope & Safety Model ("Path A"):
- Keeps `preauth_lens.py` 100% offline with zero network imports.
- Fetches ONLY the target `index.html` and its same-origin `<script src>`,
  `<link rel="stylesheet">`, and `<link rel="modulepreload">` static assets,
  plus optional `--follow-chunks` lazy-loaded Vite chunks from `__vite__mapDeps`.
- Never performs `/api/` calls, route fuzzing, or brute-force discovery.
- Fail-closed SSRF protection (`not addr.is_global`) with DNS IP pinning
  (eliminates DNS rebinding / TOCTOU across both HTTP and HTTPS/SNI connections).
- Enforces strict `--max-files`, `--max-bytes`, and `--timeout` caps.
"""

from __future__ import annotations

import argparse
from collections import deque
from datetime import datetime, timezone
import hashlib
import http.client
from html.parser import HTMLParser
import ipaddress
import json
from pathlib import Path
import re
import socket
import ssl
import sys
import time
from typing import Any
import urllib.parse

import preauth_lens as pl

VERSION = "1.3.1"

DEFAULT_MAX_FILES = 20
DEFAULT_MAX_BYTES = 10 * 1024 * 1024  # 10 MB
DEFAULT_TIMEOUT = 10.0
DEFAULT_USER_AGENT = f"preauth-lens-fetch/{VERSION} (static-spa-snapshot; read-only)"

MAX_REDIRECTS = 5
READ_CHUNK_SIZE = 65_536
MAX_PINNED_IP_ATTEMPTS = 3

CGNAT_NETWORK = ipaddress.ip_network("100.64.0.0/10")
JS_CHUNK_EXTENSIONS = {".js", ".mjs", ".cjs"}

RE_API_BLOCKED_PATH = re.compile(r"^/(?:api(?:/|$)|graphql(?:/|$))", re.IGNORECASE)
RE_UNSAFE_FILENAME_CHARS = re.compile(r'[<>:"|?*\x00-\x1f]')


class FetchError(Exception):
    """Base error for static snapshot fetching failures."""


class SSRFBlockedError(FetchError):
    """Raised when a URL resolves to a blocked IP, scheme, or disallowed redirect."""


class LimitExceededError(FetchError):
    """Raised when a download exceeds configured byte limits."""


def _connect_pinned_ip(pinned_ip: str, port: int, timeout: float) -> socket.socket:
    """Open a TCP socket directly to a validated IP literal (zero getaddrinfo calls)."""
    addr = ipaddress.ip_address(pinned_ip.split("%", 1)[0])
    family = socket.AF_INET6 if addr.version == 6 else socket.AF_INET
    sock = socket.socket(family, socket.SOCK_STREAM)
    sock.settimeout(timeout)
    try:
        sock.connect((str(addr), port))
        return sock
    except Exception:
        sock.close()
        raise


class _PinnedHTTPConnection(http.client.HTTPConnection):
    """HTTPConnection that dials a pre-validated pinned IP (zero second DNS lookup)."""

    def __init__(
        self,
        host: str,
        port: int,
        pinned_ip: str,
        timeout: float,
    ) -> None:
        super().__init__(host=host, port=port, timeout=timeout)
        self.pinned_ip = pinned_ip

    def connect(self) -> None:
        self.sock = _connect_pinned_ip(self.pinned_ip, self.port, self.timeout)


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    """
    HTTPSConnection that dials a pre-validated pinned IP while preserving the original
    hostname for the HTTP Host header, TLS SNI, and X.509 certificate verification.
    """

    def __init__(
        self,
        host: str,
        port: int,
        pinned_ip: str,
        timeout: float,
        context: ssl.SSLContext | None = None,
    ) -> None:
        ctx = context or ssl.create_default_context()
        super().__init__(host=host, port=port, timeout=timeout, context=ctx)
        self.pinned_ip = pinned_ip

    def connect(self) -> None:
        raw_sock = _connect_pinned_ip(self.pinned_ip, self.port, self.timeout)
        try:
            self.sock = self._context.wrap_socket(raw_sock, server_hostname=self.host)
        except Exception:
            raw_sock.close()
            raise


class _StaticAssetHTMLParser(HTMLParser):
    """Extract static JS/CSS asset URLs from index.html."""

    def __init__(self) -> None:
        super().__init__()
        self.assets: list[tuple[str, str]] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        tag_l = tag.lower()
        attr_map = {k.lower(): (v or "").strip() for k, v in attrs}

        if tag_l == "script":
            src = attr_map.get("src", "")
            if src:
                self.assets.append((src, "script"))
        elif tag_l == "link":
            rel_tokens = {tok.lower() for tok in attr_map.get("rel", "").split() if tok}
            href = attr_map.get("href", "")
            if not href:
                return
            if "stylesheet" in rel_tokens:
                self.assets.append((href, "stylesheet"))
            elif "modulepreload" in rel_tokens:
                self.assets.append((href, "modulepreload"))


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _effective_port(parsed: urllib.parse.SplitResult) -> int:
    if parsed.port is not None:
        return parsed.port
    return 443 if parsed.scheme.lower() == "https" else 80


def _origin_of(url: str) -> tuple[str, str, int]:
    parsed = urllib.parse.urlsplit(url)
    scheme = parsed.scheme.lower()
    host = (parsed.hostname or "").lower()
    return (scheme, host, _effective_port(parsed))


def _format_origin(origin: tuple[str, str, int]) -> str:
    scheme, host, port = origin
    default_port = 443 if scheme == "https" else 80
    host_disp = f"[{host}]" if ":" in host else host
    if port == default_port:
        return f"{scheme}://{host_disp}"
    return f"{scheme}://{host_disp}:{port}"


def _is_non_public_ip(ip_str: str) -> bool:
    """
    Fail-closed non-public IP check using `not addr.is_global` plus explicit guards.
    Blocks private, loopback, link-local/IMDS, CGNAT, NAT64, 6to4, TEST-NET,
    multicast, reserved, unspecified, and IPv4-mapped IPv6 addresses.
    """
    clean = ip_str.split("%", 1)[0]
    addr = ipaddress.ip_address(clean)
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        addr = addr.ipv4_mapped

    if not addr.is_global:
        return True
    if (
        addr.is_private
        or addr.is_loopback
        or addr.is_link_local
        or addr.is_multicast
        or addr.is_reserved
        or addr.is_unspecified
    ):
        return True
    if isinstance(addr, ipaddress.IPv4Address) and addr in CGNAT_NETWORK:
        return True
    return False


def validate_url_ssrf(url: str, allow_private: bool = False) -> list[str]:
    """
    Validate URL scheme and DNS-resolved IPs against fail-closed SSRF rules.
    Returns ordered, deduplicated list of validated IP strings for connection pinning.
    """
    parsed = urllib.parse.urlsplit(url)
    scheme = parsed.scheme.lower()
    if scheme not in ("http", "https"):
        raise SSRFBlockedError(
            f"Unsupported URL scheme '{scheme or '<empty>'}': only http:// and https:// are allowed."
        )

    host = parsed.hostname
    if not host:
        raise FetchError(f"Invalid URL (missing hostname): {url}")

    try:
        port = _effective_port(parsed)
    except ValueError as exc:
        raise FetchError(f"Invalid port in URL '{url}': {exc}") from exc

    resolved_ips: list[str] = []
    seen_ips: set[str] = set()
    try:
        addr = ipaddress.ip_address(host.split("%", 1)[0])
        resolved_ips.append(str(addr))
    except ValueError:
        try:
            infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
        except socket.gaierror as exc:
            raise FetchError(f"DNS resolution failed for host '{host}': {exc}") from exc
        for info in infos:
            sockaddr = info[4]
            if sockaddr:
                ip_val = str(sockaddr[0])
                if ip_val not in seen_ips:
                    seen_ips.add(ip_val)
                    resolved_ips.append(ip_val)

    if not resolved_ips:
        raise FetchError(f"No IP addresses resolved for host '{host}'.")

    # Fail-closed: if ANY resolved IP is non-public, block the entire host
    if not allow_private:
        for ip_str in resolved_ips:
            if _is_non_public_ip(ip_str):
                raise SSRFBlockedError(
                    f"SSRF protection blocked non-public IP {ip_str} for host '{host}'. "
                    "Use --allow-private only for authorized local/lab targets."
                )

    return resolved_ips


def _open_pinned_request(
    parsed: urllib.parse.SplitResult,
    pinned_ips: list[str],
    *,
    timeout: float,
    headers: dict[str, str],
) -> tuple[http.client.HTTPConnection, http.client.HTTPResponse]:
    """Open an HTTP/HTTPS request directly to a pre-validated pinned IP (zero TOCTOU)."""
    scheme = parsed.scheme.lower()
    host = parsed.hostname or ""
    port = _effective_port(parsed)
    req_target = parsed.path or "/"
    if parsed.query:
        req_target = f"{req_target}?{parsed.query}"

    last_exc: Exception | None = None
    for pinned_ip in pinned_ips[:MAX_PINNED_IP_ATTEMPTS]:
        conn: http.client.HTTPConnection
        if scheme == "https":
            conn = _PinnedHTTPSConnection(
                host=host, port=port, pinned_ip=pinned_ip, timeout=timeout
            )
        else:
            conn = _PinnedHTTPConnection(
                host=host, port=port, pinned_ip=pinned_ip, timeout=timeout
            )
        try:
            conn.request("GET", req_target, headers=headers)
            resp = conn.getresponse()
            return conn, resp
        except (TimeoutError, socket.timeout) as exc:
            conn.close()
            last_exc = exc
        except (OSError, http.client.HTTPException, ssl.SSLError) as exc:
            conn.close()
            last_exc = exc

    if isinstance(last_exc, (TimeoutError, socket.timeout)):
        raise FetchError(f"Request timed out after {timeout}s for {parsed.geturl()}") from last_exc
    raise FetchError(f"Connection error fetching {parsed.geturl()}: {last_exc}") from last_exc


def _download_single_url(
    url: str,
    *,
    allow_private: bool,
    max_bytes: int,
    timeout: float,
    user_agent: str,
    expected_origin: tuple[str, str, int] | None = None,
    accept: str = "*/*",
) -> tuple[str, int, str, bytes]:
    """
    Download one URL with per-hop same-origin + SSRF + IP-pinned connections
    (no DNS rebinding TOCTOU, no HTTP_PROXY bypass, strict byte limit).
    Returns (final_url, status_code, content_type, body_bytes).
    """
    current_url = url

    for _hop in range(MAX_REDIRECTS + 1):
        # Enforce same-origin BEFORE DNS resolution to prevent DNS leaks on cross-origin redirects
        if expected_origin is not None and _origin_of(current_url) != expected_origin:
            raise SSRFBlockedError(
                f"Cross-origin redirect blocked for static asset: {current_url}"
            )

        pinned_ips = validate_url_ssrf(current_url, allow_private=allow_private)
        parsed = urllib.parse.urlsplit(current_url)
        headers = {
            "User-Agent": user_agent,
            "Accept": accept,
            "Accept-Encoding": "identity",
            "Connection": "close",
        }

        conn, resp = _open_pinned_request(
            parsed, pinned_ips, timeout=timeout, headers=headers
        )
        try:
            status = int(resp.status)
            if status in (301, 302, 303, 307, 308):
                location = resp.getheader("Location")
                if not location:
                    raise FetchError(
                        f"HTTP {status} redirect without Location header at {current_url}"
                    )
                next_url = urllib.parse.urljoin(current_url, location.strip())
                current_url = urllib.parse.urldefrag(next_url).url
                continue

            if status >= 400:
                raise FetchError(f"HTTP {status} ({resp.reason}) for {current_url}")

            content_type = resp.getheader("Content-Type", "") or ""
            content_length_hdr = resp.getheader("Content-Length")
            if content_length_hdr and content_length_hdr.strip().isdigit():
                declared_len = int(content_length_hdr.strip())
                if declared_len > max_bytes:
                    raise LimitExceededError(
                        f"Content-Length ({declared_len} B) exceeds remaining byte budget "
                        f"({max_bytes} B) for {current_url}"
                    )

            chunks: list[bytes] = []
            received = 0
            while True:
                chunk = resp.read(READ_CHUNK_SIZE)
                if not chunk:
                    break
                received += len(chunk)
                if received > max_bytes:
                    raise LimitExceededError(
                        f"Downloaded bytes exceeded remaining byte budget ({max_bytes} B) "
                        f"for {current_url}"
                    )
                chunks.append(chunk)

            return current_url, status, content_type, b"".join(chunks)
        finally:
            conn.close()

    raise FetchError(f"Exceeded maximum redirects ({MAX_REDIRECTS}) starting at {url}")


def _safe_local_relpath(
    asset_url: str,
    tag_kind: str,
    out_dir: Path,
    used_paths: set[str],
) -> Path:
    """Map an asset URL path safely to a relative path inside out_dir (no path traversal)."""
    parsed = urllib.parse.urlsplit(asset_url)
    decoded = urllib.parse.unquote(parsed.path)
    raw_segments = [seg for seg in decoded.split("/") if seg]

    safe_segments: list[str] = []
    for seg in raw_segments:
        if seg in (".", ".."):
            continue
        cleaned = RE_UNSAFE_FILENAME_CHARS.sub("_", seg).replace("\\", "_")
        cleaned = cleaned.strip(". ")
        if cleaned:
            safe_segments.append(cleaned)

    default_ext = ".css" if tag_kind == "stylesheet" else ".js"
    if not safe_segments:
        url_hash = _sha256_bytes(asset_url.encode("utf-8"))[:10]
        safe_segments = ["assets", f"asset-{url_hash}{default_ext}"]
    elif safe_segments == ["index.html"]:
        url_hash = _sha256_bytes(asset_url.encode("utf-8"))[:10]
        safe_segments = ["assets", f"index-{url_hash}{default_ext}"]

    rel_path = Path(*safe_segments)
    rel_posix = rel_path.as_posix()
    if rel_posix in used_paths:
        url_hash = _sha256_bytes(asset_url.encode("utf-8"))[:8]
        stem = rel_path.stem or "asset"
        suffix = rel_path.suffix or default_ext
        rel_path = rel_path.with_name(f"{stem}-{url_hash}{suffix}")
        rel_posix = rel_path.as_posix()

    resolved_root = out_dir.resolve()
    resolved_dest = (resolved_root / rel_path).resolve()
    if not resolved_dest.is_relative_to(resolved_root):
        raise FetchError(f"Refusing to write outside snapshot directory: {rel_path}")

    used_paths.add(rel_posix)
    return rel_path


def fetch_snapshot(
    url: str,
    out_dir: Path,
    *,
    allow_private: bool = False,
    follow_chunks: bool = False,
    max_files: int = DEFAULT_MAX_FILES,
    max_bytes: int = DEFAULT_MAX_BYTES,
    timeout: float = DEFAULT_TIMEOUT,
    user_agent: str = DEFAULT_USER_AGENT,
) -> dict[str, Any]:
    """
    Download a read-only static snapshot of index.html + same-origin JS/CSS assets
    (and optional lazy Vite chunks via --follow-chunks) into out_dir + snapshot-meta.json.
    """
    if max_files < 1:
        raise ValueError("--max-files must be >= 1")
    if max_bytes < 1:
        raise ValueError("--max-bytes must be >= 1")
    if timeout <= 0:
        raise ValueError("--timeout must be > 0")

    started = time.perf_counter()
    clean_url = urllib.parse.urldefrag(url.strip()).url

    # 1. Fetch index.html (with per-hop SSRF + IP-pinned connections)
    final_url, index_status, index_ct, index_bytes = _download_single_url(
        clean_url,
        allow_private=allow_private,
        max_bytes=max_bytes,
        timeout=timeout,
        user_agent=user_agent,
        expected_origin=None,
        accept="text/html,application/xhtml+xml;q=0.9,*/*;q=0.1",
    )

    origin_tuple = _origin_of(final_url)
    origin_str = _format_origin(origin_tuple)

    out_dir.mkdir(parents=True, exist_ok=True)
    index_path = out_dir / "index.html"
    index_path.write_bytes(index_bytes)

    downloaded: list[dict[str, Any]] = [
        {
            "url": final_url,
            "local_path": "index.html",
            "tag": "document",
            "status": index_status,
            "content_type": index_ct,
            "size_bytes": len(index_bytes),
            "sha256": _sha256_bytes(index_bytes),
        }
    ]
    skipped: list[dict[str, str]] = []
    warnings: list[str] = []
    used_paths: set[str] = {"index.html"}
    total_bytes = len(index_bytes)

    # 2. Seed BFS queue with static asset references from index.html
    parser = _StaticAssetHTMLParser()
    parser.feed(index_bytes.decode("utf-8", errors="replace"))

    queue: deque[tuple[str, str, str]] = deque(
        (raw_ref, tag_kind, final_url) for raw_ref, tag_kind in parser.assets
    )
    seen_asset_urls: set[str] = {final_url}
    warned_max_files = False
    warned_max_bytes = False

    while queue:
        raw_ref, tag_kind, base_url = queue.popleft()
        resolved = urllib.parse.urldefrag(urllib.parse.urljoin(base_url, raw_ref)).url
        if not resolved or resolved in seen_asset_urls:
            continue
        seen_asset_urls.add(resolved)

        parsed_asset = urllib.parse.urlsplit(resolved)
        if parsed_asset.scheme.lower() not in ("http", "https"):
            skipped.append({"url": resolved, "tag": tag_kind, "reason": "unsupported_scheme"})
            continue

        if _origin_of(resolved) != origin_tuple:
            skipped.append({"url": resolved, "tag": tag_kind, "reason": "cross_origin"})
            continue

        if RE_API_BLOCKED_PATH.match(parsed_asset.path or "/"):
            skipped.append({"url": resolved, "tag": tag_kind, "reason": "api_path_blocked"})
            continue

        if len(downloaded) >= max_files:
            skipped.append({"url": resolved, "tag": tag_kind, "reason": "max_files_reached"})
            if not warned_max_files:
                warnings.append(
                    f"Reached --max-files limit ({max_files}); remaining static assets were skipped."
                )
                warned_max_files = True
            continue

        remaining_bytes = max_bytes - total_bytes
        if remaining_bytes <= 0:
            skipped.append({"url": resolved, "tag": tag_kind, "reason": "max_bytes_exceeded"})
            if not warned_max_bytes:
                warnings.append(
                    f"Reached --max-bytes limit ({max_bytes} B); remaining static assets were skipped."
                )
                warned_max_bytes = True
            continue

        try:
            asset_final_url, status, ct, body = _download_single_url(
                resolved,
                allow_private=allow_private,
                max_bytes=remaining_bytes,
                timeout=timeout,
                user_agent=user_agent,
                expected_origin=origin_tuple,
            )
        except LimitExceededError:
            skipped.append({"url": resolved, "tag": tag_kind, "reason": "max_bytes_exceeded"})
            if not warned_max_bytes:
                warnings.append(
                    f"Reached --max-bytes limit ({max_bytes} B); asset skipped: {resolved}"
                )
                warned_max_bytes = True
            continue
        except SSRFBlockedError as exc:
            skipped.append({"url": resolved, "tag": tag_kind, "reason": f"ssrf_blocked: {exc}"})
            warnings.append(f"Blocked asset redirect/SSRF for {resolved}: {exc}")
            continue
        except FetchError as exc:
            skipped.append({"url": resolved, "tag": tag_kind, "reason": f"fetch_error: {exc}"})
            warnings.append(f"Failed to download static asset {resolved}: {exc}")
            continue

        rel_path = _safe_local_relpath(asset_final_url, tag_kind, out_dir, used_paths)
        dest_path = out_dir / rel_path
        dest_path.parent.mkdir(parents=True, exist_ok=True)
        dest_path.write_bytes(body)

        total_bytes += len(body)
        downloaded.append(
            {
                "url": asset_final_url,
                "local_path": rel_path.as_posix(),
                "tag": tag_kind,
                "status": status,
                "content_type": ct,
                "size_bytes": len(body),
                "sha256": _sha256_bytes(body),
            }
        )

        # 3. Optional lazy-loaded Vite chunk discovery (__vite__mapDeps + hashed asset refs)
        #    Preserves sub-path base URLs (e.g. /panel/), custom build.assetsDir (e.g. static/),
        #    and full external URLs (routed cleanly to cross_origin skip without bogus 404s).
        if follow_chunks and rel_path.suffix.lower() in JS_CHUNK_EXTENSIONS:
            js_text = body.decode("utf-8", errors="replace")
            chunk_info = pl.extract_vite_chunk_refs_raw(js_text)
            for dep in chunk_info["map_deps"]:
                queue.append((dep, "vite_map_dep", final_url))
            for ref in chunk_info["raw_refs"]:
                if ref.startswith(("http://", "https://", "//", "/", "./", "../")):
                    queue.append((ref, "vite_chunk_ref", asset_final_url))
                else:
                    queue.append((ref, "vite_chunk_ref", final_url))

    elapsed_ms = round((time.perf_counter() - started) * 1000, 2)
    meta: dict[str, Any] = {
        "tool": "preauth-lens-fetch",
        "version": VERSION,
        "fetched_at_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "requested_url": clean_url,
        "final_url": final_url,
        "origin": origin_str,
        "output_dir": str(out_dir),
        "elapsed_ms": elapsed_ms,
        "user_agent": user_agent,
        "allow_private": allow_private,
        "follow_chunks": follow_chunks,
        "limits": {
            "max_files": max_files,
            "max_bytes": max_bytes,
            "timeout": timeout,
        },
        "total_files": len(downloaded),
        "total_bytes": total_bytes,
        "downloaded": downloaded,
        "skipped": skipped,
        "warnings": warnings,
    }

    meta_path = out_dir / "snapshot-meta.json"
    meta_path.write_text(
        json.dumps(meta, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )
    return meta


def format_fetch_terminal(meta: dict[str, Any]) -> str:
    """Format a concise terminal summary of the downloaded static snapshot."""
    chunk_mode = " + lazy Vite chunks" if meta.get("follow_chunks") else ""
    lines = [
        "=" * 72,
        f"preauth-lens-fetch v{meta['version']} | Static SPA Snapshot Summary",
        "=" * 72,
        f"URL        : {meta['final_url']}",
        f"Origin     : {meta['origin']} (same-origin static assets{chunk_mode})",
        f"Output Dir : {meta['output_dir']}",
        f"Downloaded : {meta['total_files']} file(s), {meta['total_bytes']} B ({meta['elapsed_ms']} ms)",
        f"Metadata   : {Path(meta['output_dir']) / 'snapshot-meta.json'}",
    ]
    if meta["warnings"]:
        lines.append("-" * 72)
        lines.append("[WARNING]")
        for warn in meta["warnings"]:
            lines.append(f"  ! {warn}")
    lines.append("-" * 72)
    lines.append(f"[Downloaded Files ({len(meta['downloaded'])})]")
    for item in meta["downloaded"]:
        lines.append(
            f"  + [{item['tag']:<14}] {item['local_path']} "
            f"({item['size_bytes']} B, HTTP {item['status']}, sha256:{item['sha256'][:12]})"
        )
    if meta["skipped"]:
        lines.append("")
        lines.append(f"[Skipped References ({len(meta['skipped'])})]")
        for item in meta["skipped"]:
            lines.append(f"  - [{item['reason']}] {item['url']}")
    lines.append("=" * 72)
    return "\n".join(lines)


def _default_out_dir(url: str) -> Path:
    parsed = urllib.parse.urlsplit(url)
    host = re.sub(r"[^A-Za-z0-9._-]+", "_", parsed.hostname or "snapshot").strip("_")
    stamp = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")
    return Path("snapshots") / f"{host or 'snapshot'}-{stamp}"


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="preauth-lens-fetch",
        description=(
            "Fetch a read-only same-origin static snapshot (index.html + JS/CSS assets) "
            "with fail-closed SSRF IP pinning and optionally hand off directly to preauth-lens."
        ),
    )
    parser.add_argument(
        "--version", action="version", version=f"%(prog)s {VERSION}"
    )
    parser.add_argument("url", help="Target http:// or https:// URL to snapshot")
    parser.add_argument(
        "--out",
        dest="out_dir",
        metavar="DIR",
        help="Destination directory for snapshot files and snapshot-meta.json",
    )
    parser.add_argument(
        "--allow-private",
        action="store_true",
        help="Allow private, loopback, and link-local IPs (for local dev/lab testing only)",
    )
    parser.add_argument(
        "--follow-chunks",
        action="store_true",
        help="Also fetch same-origin lazy Vite chunks listed in __vite__mapDeps / JS chunk refs",
    )
    parser.add_argument(
        "--max-files",
        type=int,
        default=DEFAULT_MAX_FILES,
        metavar="N",
        help=f"Maximum total files to download including index.html (default: {DEFAULT_MAX_FILES})",
    )
    parser.add_argument(
        "--max-bytes",
        type=int,
        default=DEFAULT_MAX_BYTES,
        metavar="BYTES",
        help=f"Maximum cumulative bytes to download (default: {DEFAULT_MAX_BYTES})",
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=DEFAULT_TIMEOUT,
        metavar="SECONDS",
        help=f"Per-request network timeout in seconds (default: {DEFAULT_TIMEOUT})",
    )
    parser.add_argument(
        "--user-agent",
        default=DEFAULT_USER_AGENT,
        metavar="UA",
        help="Custom HTTP User-Agent header",
    )

    action_group = parser.add_mutually_exclusive_group()
    action_group.add_argument(
        "--scan",
        action="store_true",
        help="Run preauth-lens scan immediately on the downloaded snapshot",
    )
    action_group.add_argument(
        "--diff",
        dest="diff_old",
        metavar="OLD_SNAPSHOT",
        help="Run preauth-lens diff comparing OLD_SNAPSHOT against the downloaded snapshot",
    )

    parser.add_argument(
        "--json",
        dest="json_out",
        metavar="PATH",
        help="Write JSON report to PATH (use '-' for stdout)",
    )
    parser.add_argument(
        "--html",
        dest="html_out",
        metavar="PATH",
        help="Write self-contained HTML report to PATH (requires --scan or --diff)",
    )
    parser.add_argument(
        "--fail-above",
        type=int,
        metavar="SCORE",
        help="Exit with code 2 if OPSEC risk score exceeds SCORE (0-100; requires --scan or --diff)",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    if hasattr(sys.stdout, "reconfigure"):
        try:
            sys.stdout.reconfigure(encoding="utf-8", errors="replace")
        except Exception:
            pass

    parser = build_arg_parser()
    args = parser.parse_args(argv)

    if args.fail_above is not None:
        if not (0 <= args.fail_above <= 100):
            print("Error: --fail-above must be between 0 and 100.", file=sys.stderr)
            return 1
        if not (args.scan or args.diff_old):
            print("Error: --fail-above requires --scan or --diff.", file=sys.stderr)
            return 1

    if args.html_out and not (args.scan or args.diff_old):
        print("Error: --html requires --scan or --diff.", file=sys.stderr)
        return 1

    out_dir = Path(args.out_dir) if args.out_dir else _default_out_dir(args.url)

    try:
        meta = fetch_snapshot(
            args.url,
            out_dir,
            allow_private=args.allow_private,
            follow_chunks=args.follow_chunks,
            max_files=args.max_files,
            max_bytes=args.max_bytes,
            timeout=args.timeout,
            user_agent=args.user_agent,
        )
    except (FetchError, ValueError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1

    if args.scan:
        result = pl.scan_target(out_dir)
        if args.json_out != "-":
            print(format_fetch_terminal(meta))
        pl._emit_outputs(result, pl.format_scan_terminal, args.json_out, args.html_out)
        if args.fail_above is not None and result["risk"]["score"] > args.fail_above:
            return 2
        return 0

    if args.diff_old:
        try:
            result = pl.diff_targets(Path(args.diff_old), out_dir)
        except FileNotFoundError as exc:
            print(f"Error: {exc}", file=sys.stderr)
            return 1
        if args.json_out != "-":
            print(format_fetch_terminal(meta))
        pl._emit_outputs(result, pl.format_diff_terminal, args.json_out, args.html_out)
        if (
            args.fail_above is not None
            and result["risk"]["new_score"] > args.fail_above
        ):
            return 2
        return 0

    # Standalone fetch mode
    if args.json_out == "-":
        print(json.dumps(meta, ensure_ascii=False, indent=2))
    else:
        print(format_fetch_terminal(meta))
        if args.json_out:
            out_path = Path(args.json_out)
            out_path.parent.mkdir(parents=True, exist_ok=True)
            out_path.write_text(
                json.dumps(meta, ensure_ascii=False, indent=2) + "\n",
                encoding="utf-8",
            )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
