"""OPSEC risk scoring engine and Blue Team remediation recommendations."""

from __future__ import annotations

from typing import Any

from .patterns import CRITICAL_SECRET_FLOOR
from .utils import _is_public_preauth_endpoint

def calculate_risk_score(
    findings: dict[str, Any], *, config: dict[str, Any] | None = None
) -> dict[str, Any]:
    """
    Calculate weighted 0-100 OPSEC risk score and Blue Team recommendations.
    Categories (max 100):
      - Pre-auth API endpoint density: 25 (excluding legitimate public/auth/health endpoints)
      - Privileged roles / RBAC map: 20
      - Feature flags & internal/stub routes: 15
      - Internal infra / CLI / DB leaks: 15
      - Source maps (.map) or high-entropy secrets: 25
    """
    breakdown: list[dict[str, Any]] = []
    recommendations: list[str] = []
    extra_public = (config or {}).get("public_endpoints", [])

    # 1. API endpoint density (max 25; legitimate pre-auth login/health/public endpoints do not penalize)
    all_apis = findings["api_endpoints"]
    api_total = len(all_apis)
    protected_api_count = sum(
        1 for ep in all_apis if not _is_public_preauth_endpoint(ep, extra_public)
    )
    public_api_count = api_total - protected_api_count
    if protected_api_count == 0:
        api_score = 0
    elif protected_api_count <= 5:
        api_score = 8
    elif protected_api_count <= 25:
        api_score = 16
    else:
        api_score = 25
    api_detail = f"{api_total} unique API endpoint(s) detected"
    if public_api_count > 0:
        api_detail += f" ({public_api_count} public/auth, {protected_api_count} protected)"
    breakdown.append(
        {
            "category": "Pre-auth API endpoint density",
            "score": api_score,
            "max": 25,
            "detail": api_detail,
        }
    )
    if api_score >= 16:
        recommendations.append(
            "Reduce pre-auth API surface by splitting the login shell from authenticated modules (using reverse-proxy auth_request for cookie/BFF apps or separate builds for stateless CDN SPAs)."
        )
    elif api_score > 0:
        recommendations.append(
            "Review non-public API endpoints exposed before login and keep internal/admin endpoints out of the unauthenticated bundle."
        )

    # 2. Privileged roles & RBAC map (max 20)
    rbac = findings["rbac"]
    priv_count = len(rbac["privileged_roles"])
    role_count = len(rbac["roles"])
    has_matrix = bool(rbac["permission_matrix"])
    if priv_count > 0 and (has_matrix or role_count >= 3):
        rbac_score = 20
    elif priv_count > 0:
        rbac_score = 14
    elif role_count > 0:
        rbac_score = 8
    else:
        rbac_score = 0
    breakdown.append(
        {
            "category": "Privileged roles & RBAC matrix",
            "score": rbac_score,
            "max": 20,
            "detail": f"{role_count} role(s) ({priv_count} privileged), permission matrix: {'yes' if has_matrix else 'no'}",
        }
    )
    if rbac_score > 0:
        recommendations.append(
            "Do not embed full RBAC permission matrices or privileged role lists in pre-auth bundles; return only the active user's permissions post-login."
        )

    # 3. Feature flags & internal/stub routes (max 15)
    ff_count = len(findings["feature_flags"])
    internal_route_count = len(findings["routes"]["internal"])
    ff_score = (8 if ff_count > 0 else 0) + (7 if internal_route_count > 0 else 0)
    breakdown.append(
        {
            "category": "Feature flags & internal/stub routes",
            "score": ff_score,
            "max": 15,
            "detail": f"{ff_count} feature flag(s), {internal_route_count} internal/privileged route(s)",
        }
    )
    if ff_score > 0:
        recommendations.append(
            "Evaluate feature flags server-side and isolate admin/internal modules into gated chunks unreachable before authentication."
        )

    # 4. Internal infra / CLI / DB leaks (max 15)
    infra = findings["infra_leaks"]
    subtypes_hit = sum(
        1 for key in ("sql_db", "cli_ops", "internal_net") if infra[key]
    )
    total_infra = sum(len(infra[key]) for key in ("sql_db", "cli_ops", "internal_net"))
    if subtypes_hit == 0:
        infra_score = 0
    elif subtypes_hit >= 3 or total_infra >= 4:
        infra_score = 15
    elif subtypes_hit == 2:
        infra_score = 12
    else:
        infra_score = 8
    breakdown.append(
        {
            "category": "Internal infra / CLI / DB string leaks",
            "score": infra_score,
            "max": 15,
            "detail": (
                f"SQL/DB: {len(infra['sql_db'])}, CLI: {len(infra['cli_ops'])}, "
                f"Internal net: {len(infra['internal_net'])}"
            ),
        }
    )
    if infra_score > 0:
        recommendations.append(
            "Strip internal IP addresses, private hostnames, operational CLI commands, and SQL/DB strings from client-side bundles before build."
        )

    # 5. Source maps or high-entropy secrets (max 25; critical provider secrets enforce >=75 floor)
    sm_count = len(findings["source_maps"])
    actionable_secrets = [
        s for s in findings["secrets"] if s.get("severity") != "info"
    ]
    public_client_keys = [
        s for s in findings["secrets"] if s.get("severity") == "info"
    ]
    critical_secrets = [
        s for s in actionable_secrets if s.get("severity") == "critical"
    ]
    sec_count = len(actionable_secrets)
    pub_count = len(public_client_keys)
    if sec_count == 0:
        sec_pts = 0
    elif sec_count == 1:
        sec_pts = 18
    elif sec_count <= 3:
        sec_pts = 22
    else:
        sec_pts = 25
    sm_sec_score = min(25, (12 if sm_count > 0 else 0) + sec_pts)

    sec_detail = (
        f"{sm_count} source map indicator(s), {sec_count} secret candidate(s)"
    )
    if pub_count > 0:
        sec_detail += f", {pub_count} public client key(s) [info]"
    if critical_secrets:
        sec_detail += f" (critical secret floor >= {CRITICAL_SECRET_FLOOR})"

    breakdown.append(
        {
            "category": "Source maps (.map) or high-entropy secrets",
            "score": sm_sec_score,
            "max": 25,
            "detail": sec_detail,
        }
    )
    if sm_count > 0:
        recommendations.append(
            "Set build.sourcemap: false (or hidden) in production builds and block .map files from being served publicly."
        )
    if sec_count > 0:
        recommendations.append(
            "Rotate any high-entropy keys or tokens exposed in frontend bundles and proxy privileged API calls through the backend."
        )

    total_score = min(100, sum(item["score"] for item in breakdown))
    critical_floor_applied = False
    if critical_secrets and total_score < CRITICAL_SECRET_FLOOR:
        total_score = CRITICAL_SECRET_FLOOR
        critical_floor_applied = True

    if total_score <= 24:
        band = "Low"
    elif total_score <= 49:
        band = "Medium"
    elif total_score <= 74:
        band = "High"
    else:
        band = "Critical (Pre-Auth OPSEC)"

    return {
        "score": total_score,
        "max_score": 100,
        "band": band,
        "critical_secret_floor_applied": critical_floor_applied,
        "breakdown": breakdown,
        "recommendations": recommendations,
    }
