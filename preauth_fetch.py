#!/usr/bin/env python3
"""
preauth-lens-fetch: Companion same-origin static SPA asset fetcher for preauth-lens.

Scope & Safety Model ("Path A"):
- Keeps `preauth_lens.py` 100% offline with zero network imports.
- Fetches ONLY the target `index.html` and its same-origin `<script src>`,
  `<link rel="stylesheet">`, and `<link rel="modulepreload">` static assets.
- Never performs `/api/` calls, route fuzzing, or brute-force discovery.
- Enforces DNS-resolved SSRF protection (blocks private/loopback/link-local/CGNAT IPs
  across initial requests and all redirect hops unless `--allow-private` is explicitly passed).
- Enforces strict `--max-files`, `--max-bytes`, and `--timeout` caps.
"""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import hashlib
from html.parser import HTMLParser
import ipaddress
import json
from pathlib import Path
import re
import socket
import sys
import time
from typing import Any
import urllib.error
import urllib.parse
import urllib.request

import preauth_lens as pl

VERSION = "1.2.0"

DEFAULT_MAX_FILES = 20
DEFAULT_MAX_BYTES = 10 * 1024 * 1024  # 10 MB
DEFAULT_TIMEOUT = 10.0
DEFAULT_USER_AGENT = f"preauth-lens-fetch/{VERSION} (static-spa-snapshot; read-only)"

MAX_REDIRECTS = 5
READ_CHUNK_SIZE = 65_536

CGNAT_NETWORK = ipaddress.ip_network("100.64.0.0/10")

RE_API_BLOCKED_PATH = re.compile(r"^/(?:api(?:/|$)|graphql(?:/|$))", re.IGNORECASE)
RE_UNSAFE_FILENAME_CHARS = re.compile(r'[<>:"|?*\x00-\x1f]')


class FetchError(Exception):
    """Base error for static snapshot fetching failures."""


class SSRFBlockedError(FetchError):
    """Raised when a URL resolves to a blocked IP, scheme, or disallowed redirect."""


class LimitExceededError(FetchError):
    """Raised when a download exceeds configured byte limits."""


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Disable urllib auto-redirects so every hop is SSRF- and origin-validated."""

    def redirect_request(
        self,
        req: urllib.request.Request,
        fp: Any,
        code: int,
        msg: str,
        headers: Any,
        newurl: str,
    ) -> None:
        return None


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
    """Return True for private, loopback, link-local, CGNAT, multicast, reserved, or unspecified IPs."""
    clean = ip_str.split("%", 1)[0]
    addr = ipaddress.ip_address(clean)
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        addr = addr.ipv4_mapped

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
    Validate URL scheme and DNS-resolved IPs against SSRF rules.
    Returns sorted list of resolved IP strings.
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

    resolved_ips: set[str] = set()
    try:
        # Handle raw IP literals directly first, then fall back to DNS resolution
        addr = ipaddress.ip_address(host.split("%", 1)[0])
        resolved_ips.add(str(addr))
    except ValueError:
        try:
            infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
        except socket.gaierror as exc:
            raise FetchError(f"DNS resolution failed for host '{host}': {exc}") from exc
        for info in infos:
            sockaddr = info[4]
            if sockaddr:
                resolved_ips.add(str(sockaddr[0]))

    if not resolved_ips:
        raise FetchError(f"No IP addresses resolved for host '{host}'.")

    if not allow_private:
        for ip_str in sorted(resolved_ips):
            if _is_non_public_ip(ip_str):
                raise SSRFBlockedError(
                    f"SSRF protection blocked non-public IP {ip_str} for host '{host}'. "
                    "Use --allow-private only for authorized local/lab targets."
                )

    return sorted(resolved_ips)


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
    Download one URL with per-hop SSRF + optional same-origin checks and strict byte limit.
    Returns (final_url, status_code, content_type, body_bytes).
    """
    opener = urllib.request.build_opener(
        urllib.request.ProxyHandler({}),
        _NoRedirectHandler(),
    )
    current_url = url

    for _hop in range(MAX_REDIRECTS + 1):
        # Enforce same-origin BEFORE DNS resolution to prevent DNS leaks on cross-origin redirects
        if expected_origin is not None and _origin_of(current_url) != expected_origin:
            raise SSRFBlockedError(
                f"Cross-origin redirect blocked for static asset: {current_url}"
            )
        validate_url_ssrf(current_url, allow_private=allow_private)

        req = urllib.request.Request(
            current_url,
            headers={
                "User-Agent": user_agent,
                "Accept": accept,
                "Accept-Encoding": "identity",
            },
            method="GET",
        )

        try:
            resp = opener.open(req, timeout=timeout)
        except urllib.error.HTTPError as exc:
            if exc.code in (301, 302, 303, 307, 308):
                location = exc.headers.get("Location") if exc.headers else None
                exc.close()
                if not location:
                    raise FetchError(
                        f"HTTP {exc.code} redirect without Location header at {current_url}"
                    ) from exc
                next_url = urllib.parse.urljoin(current_url, location.strip())
                current_url = urllib.parse.urldefrag(next_url).url
                continue
            status_code = exc.code
            reason = exc.reason
            exc.close()
            raise FetchError(f"HTTP {status_code} ({reason}) for {current_url}") from exc
        except urllib.error.URLError as exc:
            raise FetchError(f"Network error fetching {current_url}: {exc.reason}") from exc
        except TimeoutError as exc:
            raise FetchError(f"Request timed out after {timeout}s for {current_url}") from exc
        except OSError as exc:
            raise FetchError(f"Connection error fetching {current_url}: {exc}") from exc

        with resp:
            status = getattr(resp, "status", 200)
            content_type = resp.headers.get("Content-Type", "")
            content_length_hdr = resp.headers.get("Content-Length")
            if content_length_hdr and content_length_hdr.strip().isdigit():
                declared_len = int(content_length_hdr.strip())
                if declared_len > max_bytes:
                    raise LimitExceededError(
                        f"Content-Length ({declared_len} B) exceeds remaining byte budget ({max_bytes} B) for {current_url}"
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
                        f"Downloaded bytes exceeded remaining byte budget ({max_bytes} B) for {current_url}"
                    )
                chunks.append(chunk)

            return current_url, int(status), content_type, b"".join(chunks)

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
    max_files: int = DEFAULT_MAX_FILES,
    max_bytes: int = DEFAULT_MAX_BYTES,
    timeout: float = DEFAULT_TIMEOUT,
    user_agent: str = DEFAULT_USER_AGENT,
) -> dict[str, Any]:
    """
    Download a read-only static snapshot of index.html + same-origin JS/CSS assets
    into out_dir and write snapshot-meta.json.
    """
    if max_files < 1:
        raise ValueError("--max-files must be >= 1")
    if max_bytes < 1:
        raise ValueError("--max-bytes must be >= 1")
    if timeout <= 0:
        raise ValueError("--timeout must be > 0")

    started = time.perf_counter()
    clean_url = urllib.parse.urldefrag(url.strip()).url

    # 1. Fetch index.html (with per-hop SSRF validation)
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

    # 2. Parse static asset references from index.html
    parser = _StaticAssetHTMLParser()
    parser.feed(index_bytes.decode("utf-8", errors="replace"))

    seen_asset_urls: set[str] = set()
    warned_max_files = False
    warned_max_bytes = False

    for raw_ref, tag_kind in parser.assets:
        resolved = urllib.parse.urldefrag(urllib.parse.urljoin(final_url, raw_ref)).url
        if not resolved or resolved in seen_asset_urls or resolved == final_url:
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
    lines = [
        "=" * 72,
        f"preauth-lens-fetch v{meta['version']} | Static SPA Snapshot Summary",
        "=" * 72,
        f"URL        : {meta['final_url']}",
        f"Origin     : {meta['origin']} (same-origin static assets only)",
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
            f"  + [{item['tag']:<13}] {item['local_path']} "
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
            "with SSRF protection and optionally hand off directly to preauth-lens."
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
