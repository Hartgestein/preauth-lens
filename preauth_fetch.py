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
import zlib

import preauth_lens as pl

VERSION = pl.VERSION

DEFAULT_MAX_FILES = 20
DEFAULT_MAX_FILES_CHUNKS = 60
DEFAULT_MAX_BYTES = 10 * 1024 * 1024  # 10 MB
DEFAULT_TIMEOUT = 10.0
DEFAULT_USER_AGENT = f"preauth-lens-fetch/{VERSION} (static-spa-snapshot; read-only)"

MAX_REDIRECTS = 5
READ_CHUNK_SIZE = 65_536
MAX_PINNED_IP_ATTEMPTS = 3

CGNAT_NETWORK = ipaddress.ip_network("100.64.0.0/10")
JS_CHUNK_EXTENSIONS = {".js", ".mjs", ".cjs"}
WINDOWS_RESERVED_NAMES = {
    "con",
    "prn",
    "aux",
    "nul",
    *(f"com{i}" for i in range(1, 10)),
    *(f"lpt{i}" for i in range(1, 10)),
}

RE_API_BLOCKED_PATH = re.compile(r"(?:^|/)(?:api|graphql)(?:/|$)", re.IGNORECASE)
STATIC_ASSET_PATH_EXTENSIONS = {".js", ".mjs", ".cjs", ".css", ".map"}
RE_UNSAFE_FILENAME_CHARS = re.compile(r'[<>:"|?*\x00-\x1f]')


def _is_blocked_api_path(path: str) -> bool:
    """Block /api/ and /graphql paths unless the path explicitly points to a static JS/CSS/map asset."""
    clean = path or "/"
    if Path(clean).suffix.lower() in STATIC_ASSET_PATH_EXTENSIONS:
        return False
    return bool(RE_API_BLOCKED_PATH.search(clean))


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
    """Extract <base href>, static JS/CSS asset URLs, and inline <script> blocks from index.html."""

    def __init__(self) -> None:
        super().__init__()
        self.base_href: str | None = None
        self.assets: list[tuple[str, str]] = []
        self.inline_scripts: list[str] = []
        self._in_inline_script = False
        self._script_buf: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        tag_l = tag.lower()
        attr_map = {k.lower(): (v or "").strip() for k, v in attrs}

        if tag_l == "base":
            href = attr_map.get("href", "")
            if href and self.base_href is None:
                self.base_href = href
        elif tag_l == "script":
            src = attr_map.get("src", "")
            if src:
                self.assets.append((src, "script"))
            else:
                self._in_inline_script = True
                self._script_buf = []
        elif tag_l == "link":
            rel_tokens = {tok.lower() for tok in attr_map.get("rel", "").split() if tok}
            href = attr_map.get("href", "")
            if not href:
                return
            if "stylesheet" in rel_tokens:
                self.assets.append((href, "stylesheet"))
            elif "modulepreload" in rel_tokens:
                self.assets.append((href, "modulepreload"))
            elif "preload" in rel_tokens:
                as_val = attr_map.get("as", "").lower()
                if as_val == "script":
                    self.assets.append((href, "preload_script"))
                elif as_val == "style":
                    self.assets.append((href, "preload_style"))

    def handle_data(self, data: str) -> None:
        if self._in_inline_script:
            self._script_buf.append(data)

    def handle_endtag(self, tag: str) -> None:
        if tag.lower() == "script" and self._in_inline_script:
            body = "".join(self._script_buf).strip()
            if body:
                self.inline_scripts.append(body)
            self._in_inline_script = False
            self._script_buf = []


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _effective_port(parsed: urllib.parse.SplitResult) -> int:
    if parsed.port is not None:
        return parsed.port
    return 443 if parsed.scheme.lower() == "https" else 80


def _origin_of(url: str) -> tuple[str, str, int]:
    try:
        parsed = urllib.parse.urlsplit(url)
        port = _effective_port(parsed)
    except ValueError as exc:
        raise FetchError(f"Invalid URL '{url}': {exc}") from exc
    scheme = parsed.scheme.lower()
    host = (parsed.hostname or "").lower()
    return (scheme, host, port)


def _format_origin(origin: tuple[str, str, int]) -> str:
    scheme, host, port = origin
    default_port = 443 if scheme == "https" else 80
    host_disp = f"[{host}]" if ":" in host else host
    if port == default_port:
        return f"{scheme}://{host_disp}"
    return f"{scheme}://{host_disp}:{port}"


def _parse_origin_arg(raw_origin: str) -> tuple[str, str, int]:
    """Validate and normalize a CLI --allow-origin value (e.g. https://cdn.example.com)."""
    cleaned = raw_origin.strip()
    try:
        parsed = urllib.parse.urlsplit(cleaned)
    except ValueError as exc:
        raise ValueError(f"Invalid --allow-origin '{raw_origin}': {exc}") from exc
    scheme = parsed.scheme.lower()
    if scheme not in ("http", "https"):
        raise ValueError(
            f"Invalid --allow-origin '{raw_origin}': must start with http:// or https://"
        )
    if not parsed.hostname:
        raise ValueError(
            f"Invalid --allow-origin '{raw_origin}': missing hostname"
        )
    if (parsed.path and parsed.path != "/") or parsed.query or parsed.fragment:
        raise ValueError(
            f"Invalid --allow-origin '{raw_origin}': specify only scheme://host[:port] without a path or query"
        )
    try:
        port = _effective_port(parsed)
    except ValueError as exc:
        raise ValueError(f"Invalid port in --allow-origin '{raw_origin}': {exc}") from exc
    return (scheme, parsed.hostname.lower(), port)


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


def _interleave_ip_families(ips: list[str]) -> list[str]:
    """Interleave IPv6 and IPv4 addresses so dual-stack CDNs fall back across families cleanly."""
    v4: list[str] = []
    v6: list[str] = []
    for ip_str in ips:
        try:
            ver = ipaddress.ip_address(ip_str.split("%", 1)[0]).version
        except ValueError:
            v4.append(ip_str)
            continue
        if ver == 6:
            v6.append(ip_str)
        else:
            v4.append(ip_str)
    out: list[str] = []
    for idx in range(max(len(v4), len(v6))):
        if idx < len(v4):
            out.append(v4[idx])
        if idx < len(v6):
            out.append(v6[idx])
    return out


def _open_pinned_request(
    parsed: urllib.parse.SplitResult,
    pinned_ips: list[str],
    *,
    timeout: float,
    headers: dict[str, str],
    deadline: float | None = None,
) -> tuple[http.client.HTTPConnection, http.client.HTTPResponse]:
    """Open an HTTP/HTTPS request directly to a pre-validated pinned IP (zero TOCTOU)."""
    scheme = parsed.scheme.lower()
    host = parsed.hostname or ""
    port = _effective_port(parsed)
    req_target = parsed.path or "/"
    if parsed.query:
        req_target = f"{req_target}?{parsed.query}"

    ordered_ips = _interleave_ip_families(pinned_ips)
    last_exc: Exception | None = None
    for pinned_ip in ordered_ips[:MAX_PINNED_IP_ATTEMPTS]:
        attempt_timeout = timeout
        if deadline is not None:
            attempt_timeout = deadline - time.monotonic()
            if attempt_timeout <= 0:
                raise FetchError(f"Request timed out after {timeout}s for {parsed.geturl()}")
        conn: http.client.HTTPConnection
        if scheme == "https":
            conn = _PinnedHTTPSConnection(
                host=host, port=port, pinned_ip=pinned_ip, timeout=attempt_timeout
            )
        else:
            conn = _PinnedHTTPConnection(
                host=host, port=port, pinned_ip=pinned_ip, timeout=attempt_timeout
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


def _read_bounded_body(
    resp: http.client.HTTPResponse,
    *,
    max_bytes: int,
    url: str,
    conn: http.client.HTTPConnection | None = None,
    deadline: float | None = None,
) -> bytes:
    """
    Read an HTTP response body under a strict max_bytes budget and total request deadline.
    If the server ignores `Accept-Encoding: identity` and returns gzip, stream-decompress
    with a hard max_bytes output cap to prevent zip-bomb memory/disk exhaustion.
    """
    def _enforce_deadline() -> None:
        if deadline is None:
            return
        remaining_t = deadline - time.monotonic()
        if remaining_t <= 0:
            raise FetchError(f"Request exceeded total timeout deadline for {url}")
        if conn is not None and conn.sock is not None:
            try:
                conn.sock.settimeout(remaining_t)
            except OSError:
                pass

    encoding_hdr = (resp.getheader("Content-Encoding") or "").strip().lower()
    encodings = [e.strip() for e in encoding_hdr.split(",") if e.strip()]
    is_gzip = len(encodings) == 1 and encodings[0] in ("gzip", "x-gzip")
    if encodings and not is_gzip and encodings != ["identity"]:
        raise FetchError(
            f"Unsupported Content-Encoding '{encoding_hdr}' for {url}"
        )

    content_length_hdr = resp.getheader("Content-Length")
    if content_length_hdr and content_length_hdr.strip().isdigit():
        declared_len = int(content_length_hdr.strip())
        if declared_len > max_bytes:
            raise LimitExceededError(
                f"Content-Length ({declared_len} B) exceeds remaining byte budget "
                f"({max_bytes} B) for {url}"
            )

    if not is_gzip:
        chunks: list[bytes] = []
        received = 0
        while True:
            _enforce_deadline()
            try:
                chunk = resp.read(READ_CHUNK_SIZE)
            except (TimeoutError, socket.timeout) as exc:
                raise FetchError(f"Request timed out while reading body for {url}") from exc
            if not chunk:
                break
            received += len(chunk)
            if received > max_bytes:
                raise LimitExceededError(
                    f"Downloaded bytes exceeded remaining byte budget ({max_bytes} B) "
                    f"for {url}"
                )
            chunks.append(chunk)
        return b"".join(chunks)

    # Zip-bomb-safe streaming gzip decompression capped strictly at max_bytes
    decomp = zlib.decompressobj(16 + zlib.MAX_WBITS)
    out_chunks: list[bytes] = []
    compressed_received = 0
    decompressed_total = 0
    try:
        while True:
            _enforce_deadline()
            try:
                chunk = resp.read(READ_CHUNK_SIZE)
            except (TimeoutError, socket.timeout) as exc:
                raise FetchError(f"Request timed out while reading body for {url}") from exc
            if not chunk:
                break
            compressed_received += len(chunk)
            if compressed_received > max_bytes:
                raise LimitExceededError(
                    f"Compressed gzip response exceeded remaining byte budget ({max_bytes} B) "
                    f"for {url}"
                )
            remaining = max_bytes - decompressed_total
            # Request at most remaining + 1 bytes so zip bombs trip immediately without OOM
            piece = decomp.decompress(chunk, remaining + 1)
            decompressed_total += len(piece)
            if decompressed_total > max_bytes or decomp.unconsumed_tail:
                raise LimitExceededError(
                    f"Decompressed gzip response exceeded remaining byte budget ({max_bytes} B) "
                    f"for {url}"
                )
            if piece:
                out_chunks.append(piece)

        tail = decomp.flush()
        decompressed_total += len(tail)
        if decompressed_total > max_bytes:
            raise LimitExceededError(
                f"Decompressed gzip response exceeded remaining byte budget ({max_bytes} B) "
                f"for {url}"
            )
        if tail:
            out_chunks.append(tail)
    except zlib.error as exc:
        raise FetchError(f"Invalid gzip response body for {url}: {exc}") from exc

    return b"".join(out_chunks)


def _download_single_url(
    url: str,
    *,
    allow_private: bool,
    max_bytes: int,
    timeout: float,
    user_agent: str,
    expected_origin: tuple[str, str, int] | None = None,
    allowed_origins: set[tuple[str, str, int]] | None = None,
    accept: str = "*/*",
    block_api_paths: bool = False,
) -> tuple[str, int, str, bytes]:
    """
    Download one URL with per-hop origin allowlist + SSRF + IP-pinned connections + HTTPS downgrade block
    + total request deadline (no DNS rebinding TOCTOU, no HTTP_PROXY bypass, strict byte & gzip zip-bomb limit).
    Returns (final_url, status_code, content_type, body_bytes).
    """
    current_url = url
    try:
        initial_scheme = urllib.parse.urlsplit(url).scheme.lower()
    except ValueError as exc:
        raise FetchError(f"Invalid URL '{url}': {exc}") from exc
    deadline = time.monotonic() + timeout
    effective_allowed: set[tuple[str, str, int]] | None = allowed_origins
    if effective_allowed is None and expected_origin is not None:
        effective_allowed = {expected_origin}

    for _hop in range(MAX_REDIRECTS + 1):
        remaining_timeout = deadline - time.monotonic()
        if remaining_timeout <= 0:
            raise FetchError(f"Request timed out after {timeout}s for {current_url}")

        try:
            parsed = urllib.parse.urlsplit(current_url)
        except ValueError as exc:
            raise FetchError(f"Invalid URL '{current_url}': {exc}") from exc

        # Block HTTPS -> HTTP protocol downgrade redirects
        current_scheme = parsed.scheme.lower()
        if initial_scheme == "https" and current_scheme == "http":
            raise SSRFBlockedError(
                f"HTTPS-to-HTTP downgrade redirect blocked: {current_url}"
            )

        # Block redirects targeting /api/ or /graphql paths for static asset fetches
        if block_api_paths and _is_blocked_api_path(parsed.path or "/"):
            raise SSRFBlockedError(
                f"Redirect to blocked API path refused: {current_url}"
            )

        # Enforce allowed origin BEFORE DNS resolution to prevent DNS leaks on disallowed redirects
        if effective_allowed is not None and _origin_of(current_url) not in effective_allowed:
            raise SSRFBlockedError(
                f"Cross-origin redirect blocked for static asset: {current_url}"
            )

        pinned_ips = validate_url_ssrf(current_url, allow_private=allow_private)
        headers = {
            "User-Agent": user_agent,
            "Accept": accept,
            "Accept-Encoding": "identity",
            "Connection": "close",
        }

        conn, resp = _open_pinned_request(
            parsed,
            pinned_ips,
            timeout=remaining_timeout,
            headers=headers,
            deadline=deadline,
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
            body = _read_bounded_body(
                resp,
                max_bytes=max_bytes,
                url=current_url,
                conn=conn,
                deadline=deadline,
            )
            return current_url, status, content_type, body
        finally:
            conn.close()

    raise FetchError(f"Exceeded maximum redirects ({MAX_REDIRECTS}) starting at {url}")


def _is_spa_html_fallback(content_type: str, body: bytes) -> bool:
    """Detect Nginx/Vercel/CloudFront SPA fallback returning index.html (200 OK) for missing JS/CSS."""
    ct_media = content_type.split(";", 1)[0].strip().lower()
    if ct_media in ("text/html", "application/xhtml+xml"):
        return True
    if not ct_media or ct_media == "application/octet-stream":
        head = body[:256].lstrip().lower()
        if head.startswith((b"<!doctype html", b"<html")):
            return True
    return False


def _infer_asset_ext(tag_kind: str, content_type: str) -> str:
    ct_media = content_type.split(";", 1)[0].strip().lower()
    if ct_media == "text/css" or tag_kind in ("stylesheet", "preload_style"):
        return ".css"
    if ct_media in ("application/json", "text/json"):
        return ".json"
    return ".js"


def _has_file_dir_collision(rel_posix: str, used_paths_ci: set[str]) -> bool:
    """Case-insensitive check whether rel_posix equals, is a parent dir of, or sits under an existing file."""
    low = rel_posix.lower()
    if low in used_paths_ci:
        return True
    prefix = low + "/"
    for existing in used_paths_ci:
        if existing.startswith(prefix) or low.startswith(existing + "/"):
            return True
    return False


def _sanitize_windows_reserved_segment(seg: str) -> str:
    """Prefix Windows reserved device names (CON, PRN, AUX, NUL, COM1-9, LPT1-9)."""
    stem = seg.split(".", 1)[0].lower()
    if stem in WINDOWS_RESERVED_NAMES:
        return f"_{seg}"
    return seg


def _safe_local_relpath(
    asset_url: str,
    tag_kind: str,
    out_dir: Path,
    used_paths: set[str],
    *,
    origin_subdir: str | None = None,
    content_type: str = "",
) -> Path:
    """Map an asset URL path safely to a relative path inside out_dir (no traversal, collision, or missing ext)."""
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
            if len(cleaned) > 120:
                ext = Path(cleaned).suffix[:16]
                h = _sha256_bytes(cleaned.encode("utf-8"))[:10]
                cleaned = f"{cleaned[:80]}-{h}{ext}"
            safe_segments.append(_sanitize_windows_reserved_segment(cleaned))

    default_ext = _infer_asset_ext(tag_kind, content_type)
    if not safe_segments:
        url_hash = _sha256_bytes(asset_url.encode("utf-8"))[:10]
        safe_segments = ["assets", f"asset-{url_hash}{default_ext}"]
    elif safe_segments == ["index.html"] and not origin_subdir:
        url_hash = _sha256_bytes(asset_url.encode("utf-8"))[:10]
        safe_segments = ["assets", f"index-{url_hash}{default_ext}"]

    # Ensure extensionless assets (e.g. /bundle?v=123) get a scannable .js/.css extension
    if not Path(safe_segments[-1]).suffix:
        safe_segments[-1] = f"{safe_segments[-1]}{default_ext}"

    if origin_subdir:
        safe_origin_dir = _sanitize_windows_reserved_segment(
            RE_UNSAFE_FILENAME_CHARS.sub("_", origin_subdir).strip(". ") or "cdn"
        )
        safe_segments = ["cdn", safe_origin_dir, *safe_segments]

    rel_path = Path(*safe_segments)
    rel_posix = rel_path.as_posix()
    if _has_file_dir_collision(rel_posix, used_paths):
        url_hash = _sha256_bytes(asset_url.encode("utf-8"))[:8]
        stem = rel_path.stem or "asset"
        suffix = rel_path.suffix or default_ext
        # If a parent path segment collides with an existing file (e.g. "assets" vs "assets/app.js"),
        # relocate cleanly under a disambiguated parent directory.
        candidate = rel_path.with_name(f"{stem}-{url_hash}{suffix}")
        if _has_file_dir_collision(candidate.as_posix(), used_paths):
            candidate = Path("_assets", f"{stem}-{url_hash}{suffix}")
        seq = 1
        while _has_file_dir_collision(candidate.as_posix(), used_paths):
            candidate = Path("_assets", f"{stem}-{url_hash}-{seq}{suffix}")
            seq += 1
        rel_path = candidate
        rel_posix = rel_path.as_posix()

    resolved_root = out_dir.resolve()
    resolved_dest = (resolved_root / rel_path).resolve()
    if not resolved_dest.is_relative_to(resolved_root):
        raise FetchError(f"Refusing to write outside snapshot directory: {rel_path}")

    used_paths.add(rel_posix.lower())
    return rel_path


def _resolve_vite_chunk_base(
    asset_final_url: str,
    raw_ref: str,
    html_base_url: str,
    *,
    is_map_dep: bool = False,
) -> str:
    """
    Derive the true Vite base URL for lazy chunk references even when the snapshot started
    on a slashless sub-path (/panel), deep SPA route (/app/dashboard/overview), or base:'./'.
    - `is_map_dep=True` (`__vite__mapDeps`): paths like `./assets/Admin.js` or `assets/Admin.js`
      are relative to the Vite app base, NOT the JS chunk's own directory.
    - `is_map_dep=False` (JS `import("./Chunk.js")`): relative `./` or `../` is relative to `asset_final_url`.
    """
    if raw_ref.startswith(("http://", "https://", "//", "/")):
        return asset_final_url
    if not is_map_dep and raw_ref.startswith(("./", "../")):
        return asset_final_url

    ref_clean = raw_ref[2:] if raw_ref.startswith("./") else raw_ref
    if "/" not in ref_clean:
        return asset_final_url

    first_dir = ref_clean.split("/", 1)[0]
    parsed_asset = urllib.parse.urlsplit(asset_final_url)
    asset_dir_segs = [s for s in parsed_asset.path.split("/")[:-1] if s]
    for idx in range(len(asset_dir_segs) - 1, -1, -1):
        if asset_dir_segs[idx] == first_dir:
            base_segs = asset_dir_segs[:idx]
            base_path = "/" + "/".join(base_segs) + ("/" if base_segs else "")
            return urllib.parse.urlunsplit(
                (parsed_asset.scheme, parsed_asset.netloc, base_path, "", "")
            )

    return html_base_url


def fetch_snapshot(
    url: str,
    out_dir: Path,
    *,
    allow_private: bool = False,
    allow_origins: list[str] | None = None,
    follow_chunks: bool = False,
    max_files: int | None = None,
    max_requests: int | None = None,
    max_bytes: int = DEFAULT_MAX_BYTES,
    timeout: float = DEFAULT_TIMEOUT,
    user_agent: str = DEFAULT_USER_AGENT,
) -> dict[str, Any]:
    """
    Download a read-only static snapshot of index.html + same-origin (and optional
    --allow-origin CDN) JS/CSS assets and optional lazy Vite chunks into out_dir + snapshot-meta.json.
    """
    effective_max_files = (
        max_files
        if max_files is not None
        else (DEFAULT_MAX_FILES_CHUNKS if follow_chunks else DEFAULT_MAX_FILES)
    )
    if effective_max_files < 1:
        raise ValueError("--max-files must be >= 1")
    effective_max_requests = (
        max_requests
        if max_requests is not None
        else max(effective_max_files * 2, effective_max_files + 10)
    )
    if effective_max_requests < 1:
        raise ValueError("--max-requests must be >= 1")
    if max_bytes < 1:
        raise ValueError("--max-bytes must be >= 1")
    if timeout <= 0:
        raise ValueError("--timeout must be > 0")

    extra_allowed_origins = {_parse_origin_arg(o) for o in (allow_origins or []) if o}

    started = time.perf_counter()
    clean_url = urllib.parse.urldefrag(url.strip()).url
    requests_made = 1

    # 1. Fetch index.html (with per-hop SSRF + IP-pinned connections + zip-bomb-safe gzip)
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
    allowed_origins_set: set[tuple[str, str, int]] = {origin_tuple} | extra_allowed_origins

    warnings: list[str] = []
    if out_dir.exists() and any(out_dir.iterdir()):
        warnings.append(
            f"Output directory '{out_dir}' is not empty; pre-existing files may mix with this snapshot."
        )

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
    used_paths: set[str] = {"index.html", "snapshot-meta.json"}
    total_bytes = len(index_bytes)

    # 2. Seed BFS queue with static asset references from index.html (respecting <base href>)
    parser = _StaticAssetHTMLParser()
    parser.feed(index_bytes.decode("utf-8", errors="replace"))
    html_base_url = (
        urllib.parse.urljoin(final_url, parser.base_href)
        if parser.base_href
        else final_url
    )

    queue: deque[tuple[str, str, str]] = deque(
        (raw_ref, tag_kind, html_base_url) for raw_ref, tag_kind in parser.assets
    )
    if follow_chunks:
        for inline_js in parser.inline_scripts:
            chunk_info = pl.extract_vite_chunk_refs_raw(inline_js)
            for dep in chunk_info["map_deps"]:
                queue.append((dep, "inline_map_dep", html_base_url))
            for ref in chunk_info["raw_refs"]:
                queue.append((ref, "inline_chunk_ref", html_base_url))

    seen_asset_urls: set[str] = {final_url}
    warned_max_files = False
    warned_max_requests = False
    warned_max_bytes = False

    while queue:
        raw_ref, tag_kind, base_url = queue.popleft()
        try:
            resolved = urllib.parse.urldefrag(urllib.parse.urljoin(base_url, raw_ref)).url
            parsed_asset = urllib.parse.urlsplit(resolved)
        except ValueError:
            skipped.append({"url": raw_ref, "tag": tag_kind, "reason": "invalid_url"})
            continue
        if not resolved or resolved in seen_asset_urls:
            continue
        seen_asset_urls.add(resolved)

        if parsed_asset.scheme.lower() not in ("http", "https"):
            skipped.append({"url": resolved, "tag": tag_kind, "reason": "unsupported_scheme"})
            continue

        try:
            asset_req_origin = _origin_of(resolved)
        except FetchError:
            skipped.append({"url": resolved, "tag": tag_kind, "reason": "invalid_url"})
            continue

        if asset_req_origin not in allowed_origins_set:
            skipped.append({"url": resolved, "tag": tag_kind, "reason": "cross_origin"})
            continue

        if _is_blocked_api_path(parsed_asset.path or "/"):
            skipped.append({"url": resolved, "tag": tag_kind, "reason": "api_path_blocked"})
            continue

        if len(downloaded) >= effective_max_files:
            skipped.append({"url": resolved, "tag": tag_kind, "reason": "max_files_reached"})
            if not warned_max_files:
                warnings.append(
                    f"Reached --max-files limit ({effective_max_files}); remaining static assets were skipped."
                )
                warned_max_files = True
            continue

        if requests_made >= effective_max_requests:
            skipped.append({"url": resolved, "tag": tag_kind, "reason": "max_requests_reached"})
            if not warned_max_requests:
                warnings.append(
                    f"Reached --max-requests limit ({effective_max_requests}); remaining requests were skipped."
                )
                warned_max_requests = True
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

        requests_made += 1
        try:
            asset_final_url, status, ct, body = _download_single_url(
                resolved,
                allow_private=allow_private,
                max_bytes=remaining_bytes,
                timeout=timeout,
                user_agent=user_agent,
                allowed_origins=allowed_origins_set,
                block_api_paths=True,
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

        # Dedup redirect targets that resolve to an already-fetched URL
        if asset_final_url != resolved and asset_final_url in seen_asset_urls:
            skipped.append({"url": resolved, "tag": tag_kind, "reason": "duplicate_redirect_target"})
            continue
        seen_asset_urls.add(asset_final_url)

        if _is_spa_html_fallback(ct, body):
            skipped.append({"url": resolved, "tag": tag_kind, "reason": "spa_html_fallback"})
            warnings.append(
                f"Skipped SPA HTML fallback (Content-Type: {ct or 'unknown'}) for asset {resolved}"
            )
            continue

        asset_origin = _origin_of(asset_final_url)
        origin_subdir = None
        if asset_origin != origin_tuple:
            _sc, _host, _port = asset_origin
            origin_subdir = f"{_host}_{_port}"

        rel_path = _safe_local_relpath(
            asset_final_url,
            tag_kind,
            out_dir,
            used_paths,
            origin_subdir=origin_subdir,
            content_type=ct,
        )
        dest_path = out_dir / rel_path
        try:
            dest_path.parent.mkdir(parents=True, exist_ok=True)
            dest_path.write_bytes(body)
        except OSError as exc:
            skipped.append({"url": resolved, "tag": tag_kind, "reason": f"write_error: {exc}"})
            warnings.append(f"Failed to write static asset {rel_path}: {exc}")
            continue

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
        #    Derives true Vite base from asset_final_url to handle slashless sub-paths (/panel),
        #    deep SPA routes (/app/dashboard/overview), base:'./', custom assetsDir, <base href>, and CDNs.
        if follow_chunks and rel_path.suffix.lower() in JS_CHUNK_EXTENSIONS:
            js_text = body.decode("utf-8", errors="replace")
            chunk_info = pl.extract_vite_chunk_refs_raw(js_text)
            for dep in chunk_info["map_deps"]:
                dep_base = _resolve_vite_chunk_base(
                    asset_final_url, dep, html_base_url, is_map_dep=True
                )
                queue.append((dep, "vite_map_dep", dep_base))
            for ref in chunk_info["raw_refs"]:
                ref_base = _resolve_vite_chunk_base(
                    asset_final_url, ref, html_base_url, is_map_dep=False
                )
                queue.append((ref, "vite_chunk_ref", ref_base))

    elapsed_ms = round((time.perf_counter() - started) * 1000, 2)
    meta: dict[str, Any] = {
        "tool": "preauth-lens-fetch",
        "version": VERSION,
        "fetched_at_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "requested_url": clean_url,
        "final_url": final_url,
        "origin": origin_str,
        "allowed_origins": sorted(_format_origin(o) for o in allowed_origins_set),
        "output_dir": str(out_dir),
        "elapsed_ms": elapsed_ms,
        "user_agent": user_agent,
        "allow_private": allow_private,
        "follow_chunks": follow_chunks,
        "limits": {
            "max_files": effective_max_files,
            "max_requests": effective_max_requests,
            "max_bytes": max_bytes,
            "timeout": timeout,
        },
        "requests_made": requests_made,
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
    try:
        parsed = urllib.parse.urlsplit(url)
        raw_host = parsed.hostname or "snapshot"
    except ValueError as exc:
        raise ValueError(f"Invalid target URL '{url}': {exc}") from exc
    host = re.sub(r"[^A-Za-z0-9._-]+", "_", raw_host).strip("_")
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
        "--allow-origin",
        action="append",
        default=[],
        metavar="ORIGIN",
        help="Allow fetching static assets from an additional CDN origin (repeatable, e.g. https://cdn.example.com)",
    )
    parser.add_argument(
        "--follow-chunks",
        action="store_true",
        help="Also fetch allowed-origin lazy Vite chunks listed in __vite__mapDeps / JS chunk refs",
    )
    parser.add_argument(
        "--max-files",
        type=int,
        default=None,
        metavar="N",
        help=(
            f"Maximum total files to download including index.html "
            f"(default: {DEFAULT_MAX_FILES}, or {DEFAULT_MAX_FILES_CHUNKS} with --follow-chunks)"
        ),
    )
    parser.add_argument(
        "--max-requests",
        type=int,
        default=None,
        metavar="N",
        help="Maximum total HTTP requests including 404/failed attempts (default: max(2*max_files, max_files+10))",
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
        "--sarif",
        dest="sarif_out",
        metavar="PATH",
        help="Write SARIF 2.1.0 report to PATH (requires --scan or --diff)",
    )
    parser.add_argument(
        "--fail-above",
        type=int,
        metavar="SCORE",
        help="Exit with code 2 if OPSEC risk score exceeds SCORE (0-100; requires --scan or --diff)",
    )
    parser.add_argument(
        "--fail-on-regression",
        action="store_true",
        help="Exit with code 2 if risk score increased or new secrets/infra/source-map leaks appeared (requires --diff)",
    )
    parser.add_argument(
        "--exclude",
        action="append",
        default=[],
        metavar="GLOB",
        help="Exclude files matching GLOB during --scan or --diff (repeatable)",
    )
    parser.add_argument(
        "--config",
        dest="config_path",
        metavar="PATH",
        help="Optional JSON config file for --scan or --diff",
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

    if args.fail_on_regression and not args.diff_old:
        print("Error: --fail-on-regression requires --diff.", file=sys.stderr)
        return 1

    if args.html_out and not (args.scan or args.diff_old):
        print("Error: --html requires --scan or --diff.", file=sys.stderr)
        return 1

    if args.sarif_out and not (args.scan or args.diff_old):
        print("Error: --sarif requires --scan or --diff.", file=sys.stderr)
        return 1

    if (args.exclude or getattr(args, "config_path", None)) and not (args.scan or args.diff_old):
        print("Error: --exclude and --config require --scan or --diff.", file=sys.stderr)
        return 1

    cfg: dict[str, Any] = {}
    if getattr(args, "config_path", None):
        try:
            cfg = pl.load_config(Path(args.config_path))
        except (FileNotFoundError, ValueError, json.JSONDecodeError) as exc:
            print(f"Error: {exc}", file=sys.stderr)
            return 1

    try:
        out_dir = Path(args.out_dir) if args.out_dir else _default_out_dir(args.url)
        meta = fetch_snapshot(
            args.url,
            out_dir,
            allow_private=args.allow_private,
            allow_origins=args.allow_origin,
            follow_chunks=args.follow_chunks,
            max_files=args.max_files,
            max_requests=args.max_requests,
            max_bytes=args.max_bytes,
            timeout=args.timeout,
            user_agent=args.user_agent,
        )
    except (FetchError, ValueError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1

    if args.scan:
        result = pl.scan_target(out_dir, exclude=args.exclude, config=cfg)
        if args.json_out != "-":
            print(format_fetch_terminal(meta))
        pl.emit_outputs(
            result, pl.format_scan_terminal, args.json_out, args.html_out, args.sarif_out
        )
        if args.fail_above is not None and result["risk"]["score"] > args.fail_above:
            return 2
        return 0

    if args.diff_old:
        try:
            result = pl.diff_targets(
                Path(args.diff_old), out_dir, exclude=args.exclude, config=cfg
            )
        except FileNotFoundError as exc:
            print(f"Error: {exc}", file=sys.stderr)
            return 1
        if args.json_out != "-":
            print(format_fetch_terminal(meta))
        pl.emit_outputs(
            result, pl.format_diff_terminal, args.json_out, args.html_out, args.sarif_out
        )
        if (
            args.fail_above is not None
            and result["risk"]["new_score"] > args.fail_above
        ):
            return 2
        if args.fail_on_regression and pl.has_diff_regression(result):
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
