"""SARIF 2.1.0 report generator for GitHub Code Scanning and CI/CD security gates."""

from __future__ import annotations

import hashlib
from typing import Any

from .._version import VERSION
from ..utils import _is_public_preauth_endpoint

SARIF_SCHEMA = (
    "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/main/sarif-2.1/schema/sarif-schema-2.1.0.json"
)

_SARIF_RULES: list[dict[str, Any]] = [
    {
        "id": "PLENS001",
        "name": "PreAuthProtectedApiEndpoint",
        "shortDescription": {"text": "Protected API endpoint exposed in pre-auth bundle"},
        "defaultConfiguration": {"level": "warning"},
        "properties": {"tags": ["security", "opsec", "pre-auth", "api"]},
    },
    {
        "id": "PLENS002",
        "name": "PreAuthRbacExposure",
        "shortDescription": {"text": "RBAC roles or permission matrix embedded in pre-auth bundle"},
        "defaultConfiguration": {"level": "warning"},
        "properties": {"tags": ["security", "opsec", "rbac"]},
    },
    {
        "id": "PLENS003",
        "name": "PreAuthInternalRoute",
        "shortDescription": {"text": "Internal or privileged SPA route exposed pre-auth"},
        "defaultConfiguration": {"level": "warning"},
        "properties": {"tags": ["security", "opsec", "routes"]},
    },
    {
        "id": "PLENS004",
        "name": "PreAuthFeatureFlag",
        "shortDescription": {"text": "Feature flag exposed in pre-auth bundle"},
        "defaultConfiguration": {"level": "note"},
        "properties": {"tags": ["security", "opsec", "feature-flags"]},
    },
    {
        "id": "PLENS005",
        "name": "PreAuthInfraLeak",
        "shortDescription": {"text": "Internal infrastructure, CLI, or SQL string leaked in bundle"},
        "defaultConfiguration": {"level": "error"},
        "properties": {"tags": ["security", "opsec", "infra"]},
    },
    {
        "id": "PLENS006",
        "name": "PreAuthSourceMapExposure",
        "shortDescription": {"text": "Source map file or sourceMappingURL directive exposed"},
        "defaultConfiguration": {"level": "warning"},
        "properties": {"tags": ["security", "opsec", "sourcemaps"]},
    },
    {
        "id": "PLENS007",
        "name": "PreAuthSecretExposure",
        "shortDescription": {"text": "Hardcoded secret or high-entropy credential in pre-auth bundle"},
        "defaultConfiguration": {"level": "error"},
        "properties": {"tags": ["security", "secrets"]},
    },
]


def _fp(rule_id: str, uri: str, value: str) -> str:
    raw = f"{rule_id}|{uri}|{value}".encode("utf-8")
    return hashlib.sha256(raw).hexdigest()[:32]


def _make_result(
    rule_id: str,
    level: str,
    message: str,
    uri: str,
    key_value: str,
) -> dict[str, Any]:
    clean_uri = (uri or "index.html").replace("\\", "/")
    return {
        "ruleId": rule_id,
        "level": level,
        "message": {"text": message},
        "locations": [
            {
                "physicalLocation": {
                    "artifactLocation": {"uri": clean_uri},
                }
            }
        ],
        "partialFingerprints": {
            "primaryLocationLineHash": _fp(rule_id, clean_uri, key_value),
        },
    }


def _scan_to_sarif_results(result: dict[str, Any]) -> list[dict[str, Any]]:
    findings = result["findings"]
    extra_public = result.get("config_public_endpoints") or []
    out: list[dict[str, Any]] = []

    # 1. Protected pre-auth API endpoints
    for ep, meta in findings["api_endpoints"].items():
        if _is_public_preauth_endpoint(ep, extra_public):
            continue
        uri = (meta.get("sources") or ["index.html"])[0]
        methods = ",".join(meta.get("methods") or []) or "ANY"
        origins = meta.get("origins") or []
        orig_note = f" (origins: {', '.join(origins)})" if origins else ""
        out.append(
            _make_result(
                "PLENS001",
                "warning",
                f"Protected pre-auth API endpoint exposed: [{methods}] {ep}{orig_note}",
                uri,
                ep,
            )
        )

    # 2. RBAC privileged roles / permission matrix
    rbac = findings["rbac"]
    rbac_sources = rbac.get("sources") or {}
    priv_set = set(rbac.get("privileged_roles") or [])
    for role in rbac.get("roles") or []:
        if role not in priv_set and role not in (rbac.get("permission_matrix") or {}):
            continue
        uri = (rbac_sources.get(role) or ["bundle"])[0]
        lvl = "error" if role in priv_set else "warning"
        perms = (rbac.get("permission_matrix") or {}).get(role, [])
        detail = f" (permissions: {', '.join(perms[:5])})" if perms else ""
        out.append(
            _make_result(
                "PLENS002",
                lvl,
                f"Pre-auth RBAC exposure for role '{role}'{detail}",
                uri,
                role,
            )
        )

    # 3. Internal routes
    rt_sources = findings["routes"].get("sources") or {}
    for route in findings["routes"].get("internal") or []:
        uri = (rt_sources.get(route) or ["bundle"])[0]
        out.append(
            _make_result(
                "PLENS003",
                "warning",
                f"Internal/privileged frontend route exposed pre-auth: {route}",
                uri,
                route,
            )
        )

    # 4. Feature flags
    ff_sources = findings.get("feature_flag_sources") or {}
    for flag in findings.get("feature_flags") or []:
        uri = (ff_sources.get(flag) or ["bundle"])[0]
        out.append(
            _make_result(
                "PLENS004",
                "note",
                f"Feature flag exposed in pre-auth bundle: {flag}",
                uri,
                flag,
            )
        )

    # 5. Internal infra / CLI / SQL leaks
    infra = findings["infra_leaks"]
    infra_sources = infra.get("sources") or {}
    for label, bucket in (("SQL/DB", "sql_db"), ("CLI/Ops", "cli_ops"), ("Internal Net", "internal_net")):
        for item in infra.get(bucket) or []:
            uri = (infra_sources.get(item) or ["bundle"])[0]
            out.append(
                _make_result(
                    "PLENS005",
                    "error",
                    f"Internal {label} leak exposed in pre-auth bundle: {item}",
                    uri,
                    f"{bucket}:{item}",
                )
            )

    # 6. Source maps
    for sm in findings.get("source_maps") or []:
        uri = sm.get("file") or "bundle"
        out.append(
            _make_result(
                "PLENS006",
                "warning",
                f"Source map exposed ({sm.get('kind', 'directive')}): {sm.get('source_map', uri)}",
                uri,
                f"{uri}:{sm.get('source_map', '')}",
            )
        )

    # 7. Actionable secrets (exclude info public client keys)
    for sec in findings.get("secrets") or []:
        if sec.get("severity") == "info":
            continue
        uri = sec.get("file") or "bundle"
        lvl = "error" if sec.get("severity") in ("critical", "high") else "warning"
        out.append(
            _make_result(
                "PLENS007",
                lvl,
                f"Secret candidate ({sec.get('kind')}, severity={sec.get('severity')}) exposed: {sec.get('preview')} (H={sec.get('entropy')})",
                uri,
                sec.get("fingerprint", sec.get("preview", "")),
            )
        )

    return out


def _diff_to_sarif_results(result: dict[str, Any]) -> list[dict[str, Any]]:
    """Emit SARIF results for newly introduced findings in a semantic diff using actual file POSIX URIs."""
    d = result["diff"]
    extra_public = result.get("config_public_endpoints") or []
    added_srcs = d.get("added_sources") or {}
    fallback_uri = "index.html"
    out: list[dict[str, Any]] = []

    for ep, meta in d["api_endpoints"]["added"].items():
        if _is_public_preauth_endpoint(ep, extra_public):
            continue
        uri = (meta.get("sources") or [fallback_uri])[0]
        methods = ",".join(meta.get("methods") or []) or "ANY"
        origins = meta.get("origins") or []
        orig_note = f" (origins: {', '.join(origins)})" if origins else ""
        out.append(
            _make_result(
                "PLENS001",
                "warning",
                f"New protected pre-auth API endpoint introduced: [{methods}] {ep}{orig_note}",
                uri,
                ep,
            )
        )

    for role in d["rbac"]["roles_added"]:
        lvl = "error" if role in d["rbac"]["privileged_roles_added"] else "warning"
        uri = ((added_srcs.get("rbac") or {}).get(role) or [fallback_uri])[0]
        out.append(
            _make_result(
                "PLENS002",
                lvl,
                f"New RBAC role introduced pre-auth: '{role}'",
                uri,
                role,
            )
        )

    for route in d["routes"]["internal_added"]:
        uri = ((added_srcs.get("routes") or {}).get(route) or [fallback_uri])[0]
        out.append(
            _make_result(
                "PLENS003",
                "warning",
                f"New internal/privileged route introduced pre-auth: {route}",
                uri,
                route,
            )
        )

    for flag in d["feature_flags"]["added"]:
        uri = ((added_srcs.get("feature_flags") or {}).get(flag) or [fallback_uri])[0]
        out.append(
            _make_result(
                "PLENS004",
                "note",
                f"New feature flag introduced pre-auth: {flag}",
                uri,
                flag,
            )
        )

    for label, bucket in (("SQL/DB", "sql_db"), ("CLI/Ops", "cli_ops"), ("Internal Net", "internal_net")):
        for item in d["infra_leaks"][bucket]["added"]:
            uri = ((added_srcs.get("infra_leaks") or {}).get(item) or [fallback_uri])[0]
            out.append(
                _make_result(
                    "PLENS005",
                    "error",
                    f"New internal {label} leak introduced: {item}",
                    uri,
                    f"{bucket}:{item}",
                )
            )

    for sm in d["source_maps"]["added"]:
        uri = sm.get("file") or fallback_uri
        out.append(
            _make_result(
                "PLENS006",
                "warning",
                f"New source map exposed ({sm.get('kind', 'directive')}): {sm.get('source_map', uri)}",
                uri,
                f"{uri}:{sm.get('source_map', '')}",
            )
        )

    for sec in d["secrets"]["added"]:
        if sec.get("severity") == "info":
            continue
        uri = sec.get("file") or fallback_uri
        out.append(
            _make_result(
                "PLENS007",
                "error",
                f"New secret candidate ({sec.get('kind')}) introduced: {sec.get('preview')} (H={sec.get('entropy')})",
                uri,
                sec.get("fingerprint", sec.get("preview", "")),
            )
        )

    return out


def render_sarif_report(result: dict[str, Any]) -> dict[str, Any]:
    """Render a SARIF 2.1.0 dictionary compatible with GitHub Code Scanning."""
    mode = result.get("mode")
    if mode == "scan":
        sarif_results = _scan_to_sarif_results(result)
    elif mode == "diff":
        sarif_results = _diff_to_sarif_results(result)
    else:
        raise ValueError(f"Unsupported report mode for SARIF: {mode}")

    return {
        "$schema": SARIF_SCHEMA,
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "preauth-lens",
                        "version": VERSION,
                        "informationUri": "https://github.com/Hartgestein/preauth-lens",
                        "rules": _SARIF_RULES,
                    }
                },
                "results": sarif_results,
            }
        ],
    }
