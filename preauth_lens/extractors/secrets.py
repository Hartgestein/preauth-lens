"""Extractor 7: Source map directives, high-entropy secrets, and public client key separation."""

from __future__ import annotations

import base64
import json
import re
from typing import Any

from ..patterns import (
    CRITICAL_SECRET_KINDS,
    NON_SECRET_TOKEN_PREFIXES,
    PLACEHOLDER_SUBSTRINGS,
    RE_AWS_KEY,
    RE_GCP_API_KEY,
    RE_GITHUB_TOKEN,
    RE_JWT,
    RE_NAMED_SECRET,
    RE_PEM_PRIVATE_KEY,
    RE_PREFIXED_TOKEN_ANCHOR,
    RE_SLACK_TOKEN,
    RE_SOURCEMAP_URL,
    RE_STRIPE_KEY,
    RE_STRIPE_PUBLISHABLE_KEY,
    RE_TOKEN_PREFIX_LEFT,
)
from ..utils import _is_inside_quoted_literal, mask_secret, sha256_bytes, shannon_entropy

def _is_placeholder_secret(val: str) -> bool:
    """Filter obvious placeholder strings and plain lowercase snake/kebab English phrases."""
    low = val.lower()
    if any(tok in low for tok in PLACEHOLDER_SUBSTRINGS):
        return True
    # Plain lowercase snake_case/kebab-case phrase with no digits/uppercase (e.g. "my_dev_secret_value")
    if (
        ("_" in val or "-" in val)
        and not any(ch.isdigit() or ch.isupper() for ch in val)
        and re.match(r"^[a-z_-]+$", val)
    ):
        return True
    return False


def _is_supabase_anon_jwt(token: str) -> bool:
    """Detect intentionally public Supabase anon JWTs (never service_role)."""
    parts = token.split(".")
    if len(parts) != 3:
        return False
    payload_b64 = parts[1]
    pad = "=" * (-len(payload_b64) % 4)
    try:
        raw = base64.urlsafe_b64decode(payload_b64 + pad)
        data = json.loads(raw.decode("utf-8", errors="strict"))
    except Exception:
        return False
    if not isinstance(data, dict):
        return False
    role = str(data.get("role", "")).lower()
    iss = str(data.get("iss", "")).lower()
    return role == "anon" and "supabase" in iss


def extract_sourcemaps_and_secrets(text: str, rel_path: str) -> dict[str, list[dict[str, Any]]]:
    """Extractor 7: sourceMappingURL directives, secrets (critical/high), and public client keys (info)."""
    source_maps: list[dict[str, Any]] = []
    secrets: list[dict[str, Any]] = []
    seen_secret_hashes: set[str] = set()

    if "sourceMappingURL" in text:
        for m in RE_SOURCEMAP_URL.finditer(text):
            # Ignore string literals like `"//# sourceMappingURL=" + mapFile` in bundlers/SDKs
            char_before = text[m.start() - 1] if m.start() > 0 else ""
            if char_before in ('"', "'", "`") or _is_inside_quoted_literal(
                text, m.start(), m.end()
            ):
                continue
            target_map = m.group(1).strip()
            cleaned_target = target_map.strip("\"'`;,)")
            if len(cleaned_target) < 2:
                continue
            source_maps.append({"file": rel_path, "source_map": target_map, "kind": "directive"})

    structured_kinds = {
        "jwt",
        "aws_key",
        "github_token",
        "slack_token",
        "stripe_key",
        "pem_private_key",
        "public_client_key",
    }

    def _record_secret(
        kind: str,
        raw_val: str,
        key_name: str | None = None,
        *,
        severity: str | None = None,
        provider: str | None = None,
    ) -> None:
        if kind != "pem_private_key" and raw_val.startswith(("http://", "https://", "/")):
            # Allow Sentry DSN URLs only when explicitly paired with a dsn key and credentials
            if not (key_name and "dsn" in key_name.lower() and "@" in raw_val):
                return
        ent = round(shannon_entropy(raw_val), 2)
        if kind in structured_kinds:
            if kind != "public_client_key" and any(
                tok in raw_val.lower()
                for tok in ("example", "placeholder", "dummy", "changeme", "change_me", "replace_me")
            ):
                return
        else:
            if _is_placeholder_secret(raw_val):
                return
            min_ent = 4.0 if kind == "named_secret" else 3.8
            if ent < min_ent:
                return
        digest = sha256_bytes(raw_val.encode("utf-8"))[:16]
        if digest in seen_secret_hashes:
            return
        seen_secret_hashes.add(digest)
        resolved_sev = severity or (
            "critical"
            if kind in CRITICAL_SECRET_KINDS
            else ("info" if kind == "public_client_key" else "high")
        )
        entry: dict[str, Any] = {
            "file": rel_path,
            "kind": kind,
            "severity": resolved_sev,
            "preview": mask_secret(raw_val),
            "length": len(raw_val),
            "entropy": ent,
            "fingerprint": digest,
        }
        if provider:
            entry["provider"] = provider
        if key_name:
            entry["key"] = key_name
        secrets.append(entry)

    # High-signal critical provider secret formats (literal-anchored, zero backtracking)
    if "AKIA" in text or "ASIA" in text:
        for m in RE_AWS_KEY.finditer(text):
            _record_secret("aws_key", m.group("val"), severity="critical")

    if any(k in text for k in ("ghp_", "gho_", "ghu_", "ghs_", "ghr_", "github_pat_")):
        for m in RE_GITHUB_TOKEN.finditer(text):
            _record_secret("github_token", m.group("val"), severity="critical")

    if "xox" in text:
        for m in RE_SLACK_TOKEN.finditer(text):
            _record_secret("slack_token", m.group("val"), severity="critical")

    if any(k in text for k in ("sk_live_", "sk_test_", "rk_live_", "rk_test_")):
        for m in RE_STRIPE_KEY.finditer(text):
            val = m.group("val")
            is_live = "_live_" in val
            _record_secret(
                "stripe_key",
                val,
                severity="critical" if is_live else "high",
            )

    if "PRIVATE KEY-----" in text:
        for m in RE_PEM_PRIVATE_KEY.finditer(text):
            _record_secret("pem_private_key", m.group("val"), severity="critical")

    # Intentionally public client keys (recorded as severity="info" before generic matchers
    # so they never inflate risk score or double-match as named_secret/prefixed_token)
    if "pk_live_" in text or "pk_test_" in text:
        for m in RE_STRIPE_PUBLISHABLE_KEY.finditer(text):
            _record_secret(
                "public_client_key",
                m.group("val"),
                severity="info",
                provider="stripe_publishable",
            )

    if "AIza" in text:
        for m in RE_GCP_API_KEY.finditer(text):
            _record_secret(
                "public_client_key",
                m.group("val"),
                severity="info",
                provider="firebase_gcp_api_key",
            )

    # Check JWTs BEFORE RE_NAMED_SECRET so `{ apiKey: "<supabase_anon_jwt>" }` is classified
    # as info/public_client_key instead of high/named_secret.
    if "eyJ" in text:
        for m in RE_JWT.finditer(text):
            jwt_val = m.group("val")
            if _is_supabase_anon_jwt(jwt_val):
                _record_secret(
                    "public_client_key",
                    jwt_val,
                    severity="info",
                    provider="supabase_anon_key",
                )
            else:
                _record_secret("jwt", jwt_val)

    lower_text = text.lower()
    if any(
        k in lower_text
        for k in (
            "apikey",
            "api_key",
            "api-key",
            "secret",
            "privatekey",
            "private_key",
            "private-key",
            "authtoken",
            "auth_token",
            "auth-token",
            "accesstoken",
            "access_token",
            "access-token",
            "signingkey",
            "signing_key",
            "signing-key",
            "bearertoken",
            "bearer_token",
            "bearer-token",
            "supabase",
            "encryption",
            "masterkey",
            "master_key",
            "master-key",
            "sentry_dsn",
            "sentry-dsn",
            "sentrydsn",
        )
    ):
        for m in RE_NAMED_SECRET.finditer(text):
            k_name = m.group("key")
            raw_val = m.group("val")
            k_low = k_name.lower()
            if ("supabase" in k_low and "anon" in k_low) or _is_supabase_anon_jwt(raw_val):
                _record_secret(
                    "public_client_key",
                    raw_val,
                    key_name=k_name,
                    severity="info",
                    provider="supabase_anon_key",
                )
            elif "dsn" in k_low and raw_val.startswith(("http://", "https://")) and "@" in raw_val:
                # Modern Sentry DSN (https://<pub>@host/proj) is an intentionally public client key;
                # only legacy DSNs containing a secret key (https://<pub>:<secret>@host/proj) are high.
                userinfo = raw_val.split("://", 1)[1].split("@", 1)[0]
                if ":" not in userinfo:
                    _record_secret(
                        "public_client_key",
                        raw_val,
                        key_name=k_name,
                        severity="info",
                        provider="sentry_public_dsn",
                    )
                else:
                    _record_secret("named_secret", raw_val, key_name=k_name)
            else:
                _record_secret("named_secret", raw_val, key_name=k_name)

    if any(k in text for k in ("_live_", "_test_", "_prod_", "_secret_", "_tok_", "_key_")):
        for m in RE_PREFIXED_TOKEN_ANCHOR.finditer(text):
            left_slice = text[max(0, m.start() - 12) : m.start()]
            pm = RE_TOKEN_PREFIX_LEFT.search(left_slice)
            if pm:
                prefix = pm.group(1)
                suffix = m.group(0)
                pref_low = prefix.lower()
                # Explicitly exclude Stripe publishable keys (pk_live_ / pk_test_) and UI/DOM IDs (btn_test_...)
                if pref_low == "pk" and suffix.startswith(("_live_", "_test_")):
                    continue
                if pref_low in NON_SECRET_TOKEN_PREFIXES:
                    continue
                if suffix.startswith("_test_") and not any(ch.isdigit() for ch in suffix[6:]):
                    continue
                _record_secret("prefixed_token", prefix + suffix)

    secrets.sort(key=lambda x: (x["file"], x["kind"], x["fingerprint"]))
    return {
        "source_maps": source_maps,
        "secrets": secrets,
    }
