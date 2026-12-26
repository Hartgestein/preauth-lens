"""Extractor 6: SQL/DB, CLI/ops, RFC1918, IPv6 private, and internal hostname leak extraction."""

from __future__ import annotations

import ipaddress
import re
from typing import Any

from ..patterns import (
    NON_HOST_LOCAL_PREFIXES,
    RE_CLI_LEAK,
    RE_INTERNAL_TLD,
    RE_INTERNAL_URI,
    RE_IPV6_PRIVATE,
    RE_LOCALHOST_PORT,
    RE_RFC1918_IP,
    RE_SQL_LEAK,
    RE_VERSION_CONTEXT_BEFORE,
)
from ..utils import _is_inside_quoted_literal, is_valid_ipv4

def extract_infra_leaks(
    text: str, *, config: dict[str, Any] | None = None
) -> dict[str, list[str]]:
    """Extractor 6: Internal SQL/DB commands, CLI/ops commands, and RFC1918/IPv6/internal hosts."""
    sql_db: set[str] = set()
    cli_ops: set[str] = set()
    internal_net: set[str] = set()
    lower_text = text.lower()
    cfg = config or {}
    extra_cli_flags = [
        str(fl).strip() for fl in cfg.get("extra_cli_flags", []) if str(fl).strip()
    ]

    if any(k in lower_text for k in ("revoke ", "grant ", "drop table", "alter role", "create user")):
        for m in RE_SQL_LEAK.finditer(text):
            sql_db.add(" ".join(m.group(0).split()))

    if any(
        k in text
        for k in (
            "kubectl",
            "helm ",
            "docker exec",
            "psql ",
            "pg_dump",
            "systemctl",
            "--rotate-key",
            "--reset-db",
            "--force-sync",
            "--drop-all",
            "--sync-all",
        )
    ):
        for m in RE_CLI_LEAK.finditer(text):
            cli_ops.add(" ".join(m.group(0).split()))

    if extra_cli_flags:
        for flag_tok in extra_cli_flags:
            if flag_tok in text:
                for m in re.finditer(rf"(?<!\S){re.escape(flag_tok)}\b", text):
                    cli_ops.add(m.group(0))

    if any(k in text for k in ("10.", "172.", "192.168.")):
        for m in RE_RFC1918_IP.finditer(text):
            candidate = m.group(0)
            if not is_valid_ipv4(candidate):
                continue
            # Filter RFC1918 subnet-base placeholders (e.g. Faker 10.0.0.0, 172.16.0.0, 192.168.0.0)
            # and 4-part package/app version numbers (e.g. version:"10.2.3.4", v 10.2.3.4)
            if ":" not in candidate:
                if candidate.endswith(".0.0"):
                    continue
                before_ip = text[max(0, m.start() - 32) : m.start()]
                if RE_VERSION_CONTEXT_BEFORE.search(before_ip):
                    continue
            internal_net.add(candidate)

    # IPv6 private / ULA (fc00::/7, fd00::/8) and link-local (fe80::/10) addresses
    if "::" in text or ":0:" in text:
        for m in RE_IPV6_PRIVATE.finditer(text):
            ip_raw = m.group("ip")
            if ip_raw.count(":") < 2:
                continue
            try:
                addr = ipaddress.IPv6Address(ip_raw)
            except ValueError:
                continue
            if addr.is_private or addr.is_link_local:
                if m.group("bracket") or _is_inside_quoted_literal(text, m.start(), m.end()):
                    internal_net.add(m.group(0))

    # Suffix-anchored internal host extraction restricted to URL/quoted string context
    # (prevents false positives on JS property access like e.internal, t.local, chrome.storage.local)
    if any(tld in lower_text for tld in (".internal", ".local", ".corp", ".lan")):
        text_len = len(text)
        for m in RE_INTERNAL_TLD.finditer(text):
            end_pos = m.end()
            after_ch = text[end_pos] if end_pos < text_len else ""
            # Reject method calls (dayjs.local()) and deeper JS property chains (e.internal.foo)
            if after_ch in ("(", "."):
                continue

            # Fast O(host_len) backward scan instead of regex slice on thousands of JS property hits
            idx = m.start()
            limit = max(0, idx - 120)
            while idx > limit and (text[idx - 1].isalnum() or text[idx - 1] in "-."):
                idx -= 1
            if idx == m.start():
                continue

            # Check optional http:// or https:// scheme right before hostname
            scheme_start = idx
            if idx >= 8 and text[idx - 8 : idx].lower() == "https://":
                scheme_start = idx - 8
            elif idx >= 7 and text[idx - 7 : idx].lower() == "http://":
                scheme_start = idx - 7

            if scheme_start < idx:
                internal_net.add(text[scheme_start:end_pos])
                continue

            # Bare hostname without http(s):// must sit inside a string literal and not be a browser API or 1-char var
            prefix = text[idx : m.start()]
            prefix_low = prefix.lower()
            if prefix_low in NON_HOST_LOCAL_PREFIXES or any(
                prefix_low.endswith("." + p) for p in ("storage", "chrome.storage", "browser.storage")
            ):
                continue
            first_label = prefix.split(".", 1)[0]
            has_port = ":" in m.group(0)
            if len(first_label) < 2 and not has_port:
                continue

            char_before = text[idx - 1] if idx > 0 else ""
            if char_before in ('"', "'", "`"):
                if after_ch in ('"', "'", "`", "/", "?", "#", " ", "\t", ",", ";", ""):
                    internal_net.add(text[idx:end_pos])
            elif char_before in ("@", " ", "\t", "/", "=", ","):
                if _is_inside_quoted_literal(text, idx, end_pos):
                    internal_net.add(text[idx:end_pos])

    if "localhost:" in lower_text or "127.0.0.1:" in text:
        for m in RE_LOCALHOST_PORT.finditer(text):
            left_scheme = text[max(0, m.start() - 8) : m.start()]
            scheme = ""
            if left_scheme.lower().endswith("https://"):
                scheme = left_scheme[-8:]
            elif left_scheme.lower().endswith("http://"):
                scheme = left_scheme[-7:]
            internal_net.add(scheme + m.group(0))

    if "://" in text and any(
        proto in lower_text for proto in ("postgres://", "postgresql://", "redis://", "mongodb://", "amqp://")
    ):
        for m in RE_INTERNAL_URI.finditer(text):
            internal_net.add(m.group(0))

    return {
        "sql_db": sorted(sql_db),
        "cli_ops": sorted(cli_ops),
        "internal_net": sorted(internal_net),
    }
