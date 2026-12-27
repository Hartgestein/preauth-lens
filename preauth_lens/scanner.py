"""Local build/file scan orchestrator with provenance and --exclude/--config support."""

from __future__ import annotations

import time
from pathlib import Path
from typing import Any

from ._version import VERSION
from .extractors import (
    extract_api_surface,
    extract_feature_flags,
    extract_infra_leaks,
    extract_rbac,
    extract_routes,
    extract_sourcemaps_and_secrets,
    extract_vite_chunks,
)
from .patterns import SCANNABLE_EXTENSIONS
from .scoring import calculate_risk_score
from .utils import collect_target_files, parse_vite_asset_name, sha256_bytes, sha256_file

def scan_target(
    target_path: Path,
    exclude: list[str] | None = None,
    *,
    config: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Run all 7 extractors across a local file or dist/ directory with provenance, --exclude & --config."""
    started = time.perf_counter()
    target = target_path.resolve()
    base_dir = target if target.is_dir() else target.parent
    cfg = config or {}
    exclude_patterns = [
        p for p in ([*(cfg.get("exclude") or []), *(exclude or [])]) if p
    ]

    scannable_files, map_files, files_excluded = collect_target_files(
        target, exclude_patterns=exclude_patterns, return_excluded_count=True
    )

    files_meta: list[dict[str, Any]] = []
    api_merged: dict[str, dict[str, set[str]]] = {}
    vite_map_deps: set[str] = set()
    vite_asset_refs: set[str] = set()
    routes_all: set[str] = set()
    routes_internal: set[str] = set()
    route_sources: dict[str, set[str]] = {}
    roles_all: set[str] = set()
    roles_priv: set[str] = set()
    perm_matrix: dict[str, set[str]] = {}
    rbac_sources: dict[str, set[str]] = {}
    feature_flags: set[str] = set()
    ff_sources: dict[str, set[str]] = {}
    infra_sql: set[str] = set()
    infra_cli: set[str] = set()
    infra_net: set[str] = set()
    infra_sources: dict[str, set[str]] = {}
    source_maps: list[dict[str, Any]] = []
    secrets: list[dict[str, Any]] = []
    secret_by_fp: dict[str, dict[str, Any]] = {}

    for mf in map_files:
        rel = mf.relative_to(base_dir).as_posix()
        digest, size_bytes = sha256_file(mf)
        files_meta.append(
            {
                "path": rel,
                "size_bytes": size_bytes,
                "sha256": digest,
                "vite_asset": None,
            }
        )
        source_maps.append({"file": rel, "source_map": rel, "kind": "file"})

    for fpath in scannable_files:
        rel = fpath.relative_to(base_dir).as_posix()
        raw = fpath.read_bytes()
        text = raw.decode("utf-8", errors="replace")
        ext = fpath.suffix.lower()
        is_runtime_json = ext == ".json"

        files_meta.append(
            {
                "path": rel,
                "size_bytes": len(raw),
                "sha256": sha256_bytes(raw),
                "vite_asset": parse_vite_asset_name(fpath.name),
            }
        )

        # 1. API surface (JS/TS/HTML and runtime config JSON)
        if ext != ".css":
            api_res = extract_api_surface(text, config=cfg)
            for ep, info in api_res.items():
                slot = api_merged.setdefault(
                    ep,
                    {
                        "methods": set(),
                        "query_params": set(),
                        "sources": set(),
                        "origins": set(),
                    },
                )
                slot["methods"].update(info["methods"])
                slot["query_params"].update(info["query_params"])
                slot["origins"].update(info.get("origins", []))
                slot["sources"].add(rel)

        # 2. Vite/Webpack chunks (skip JSON)
        if not is_runtime_json:
            vite_res = extract_vite_chunks(text)
            vite_map_deps.update(vite_res["map_deps"])
            vite_asset_refs.update(vite_res["asset_refs"])

        # 3-6. Routes, RBAC, Feature flags, Infra leaks (skip CSS; JSON runs flags + infra only)
        if ext != ".css":
            if not is_runtime_json:
                rt_res = extract_routes(text, config=cfg)
                routes_all.update(rt_res["all"])
                routes_internal.update(rt_res["internal"])
                for rt in rt_res["all"]:
                    route_sources.setdefault(rt, set()).add(rel)

                rbac_res = extract_rbac(text, config=cfg)
                roles_all.update(rbac_res["roles"])
                roles_priv.update(rbac_res["privileged_roles"])
                for role in rbac_res["roles"]:
                    rbac_sources.setdefault(role, set()).add(rel)
                for role, perms in rbac_res["permission_matrix"].items():
                    perm_matrix.setdefault(role, set()).update(perms)

            ff_res = extract_feature_flags(text, config=cfg)
            feature_flags.update(ff_res)
            for flag in ff_res:
                ff_sources.setdefault(flag, set()).add(rel)

            infra_res = extract_infra_leaks(text, config=cfg)
            infra_sql.update(infra_res["sql_db"])
            infra_cli.update(infra_res["cli_ops"])
            infra_net.update(infra_res["internal_net"])
            for bucket in ("sql_db", "cli_ops", "internal_net"):
                for item in infra_res[bucket]:
                    infra_sources.setdefault(item, set()).add(rel)

        # 7. Source maps & secrets (all scannable, including CSS sourceMappingURL and runtime config JSON)
        sm_sec = extract_sourcemaps_and_secrets(text, rel)
        source_maps.extend(sm_sec["source_maps"])
        for sec in sm_sec["secrets"]:
            fp = sec["fingerprint"]
            if fp not in secret_by_fp:
                sec_copy = dict(sec)
                sec_copy["sources"] = [rel]
                secret_by_fp[fp] = sec_copy
                secrets.append(sec_copy)
            else:
                if rel not in secret_by_fp[fp]["sources"]:
                    secret_by_fp[fp]["sources"].append(rel)
                    secret_by_fp[fp]["sources"].sort()

    files_meta.sort(key=lambda x: x["path"])
    source_maps.sort(key=lambda x: (x["file"], x["source_map"], x["kind"]))
    secrets.sort(key=lambda x: (x["file"], x["kind"], x["fingerprint"]))

    api_sources_map = {
        ep: sorted(info["sources"]) for ep, info in sorted(api_merged.items())
    }
    routes_sources_map = {r: sorted(fs) for r, fs in sorted(route_sources.items())}
    rbac_sources_map = {r: sorted(fs) for r, fs in sorted(rbac_sources.items())}
    ff_sources_map = {fl: sorted(fs) for fl, fs in sorted(ff_sources.items())}
    infra_sources_map = {item: sorted(fs) for item, fs in sorted(infra_sources.items())}

    findings: dict[str, Any] = {
        "files": files_meta,
        "api_endpoints": {
            ep: {
                "methods": sorted(info["methods"]),
                "query_params": sorted(info["query_params"]),
                "sources": sorted(info["sources"]),
                **(
                    {"origins": sorted(info["origins"])}
                    if info.get("origins")
                    else {}
                ),
            }
            for ep, info in sorted(api_merged.items())
        },
        "vite_chunks": {
            "map_deps": sorted(vite_map_deps),
            "asset_refs": sorted(vite_asset_refs),
        },
        "routes": {
            "all": sorted(routes_all),
            "internal": sorted(routes_internal),
            "sources": routes_sources_map,
        },
        "rbac": {
            "roles": sorted(roles_all),
            "privileged_roles": sorted(roles_priv),
            "permission_matrix": {
                r: sorted(p) for r, p in sorted(perm_matrix.items())
            },
            "sources": rbac_sources_map,
        },
        "feature_flags": sorted(feature_flags),
        "feature_flag_sources": ff_sources_map,
        "infra_leaks": {
            "sql_db": sorted(infra_sql),
            "cli_ops": sorted(infra_cli),
            "internal_net": sorted(infra_net),
            "sources": infra_sources_map,
        },
        "source_maps": source_maps,
        "secrets": secrets,
        "sources": {
            "api_endpoints": api_sources_map,
            "routes": routes_sources_map,
            "rbac": rbac_sources_map,
            "feature_flags": ff_sources_map,
            "infra_leaks": infra_sources_map,
            "source_maps": sorted({sm["file"] for sm in source_maps}),
            "secrets": sorted(
                {src for sec in secrets for src in sec.get("sources", [sec["file"]])}
            ),
        },
    }

    risk = calculate_risk_score(findings, config=cfg)
    warnings: list[str] = []
    if not files_meta:
        supported = ", ".join(sorted(SCANNABLE_EXTENSIONS | {".map"}))
        warnings.append(
            f"WARNING: No supported SPA/build files found in '{target_path}' "
            f"(supported extensions: {supported}). Risk score 0/100 does not indicate a verified clean build."
        )

    actionable_secret_count = sum(
        1 for sec in findings["secrets"] if sec.get("severity") != "info"
    )
    public_key_count = sum(
        1 for sec in findings["secrets"] if sec.get("severity") == "info"
    )

    elapsed_ms = round((time.perf_counter() - started) * 1000, 2)

    return {
        "tool": "preauth-lens",
        "version": VERSION,
        "mode": "scan",
        "target": str(target_path),
        "excluded_patterns": exclude_patterns,
        "config_public_endpoints": [str(p) for p in cfg.get("public_endpoints", []) if p],
        "elapsed_ms": elapsed_ms,
        "warnings": warnings,
        "summary": {
            "files_scanned": len(files_meta),
            "files_excluded": files_excluded,
            "api_endpoints": len(findings["api_endpoints"]),
            "vite_chunks": len(set(findings["vite_chunks"]["map_deps"]) | set(findings["vite_chunks"]["asset_refs"])),
            "routes": len(findings["routes"]["all"]),
            "internal_routes": len(findings["routes"]["internal"]),
            "roles": len(findings["rbac"]["roles"]),
            "privileged_roles": len(findings["rbac"]["privileged_roles"]),
            "feature_flags": len(findings["feature_flags"]),
            "infra_leaks": (
                len(findings["infra_leaks"]["sql_db"])
                + len(findings["infra_leaks"]["cli_ops"])
                + len(findings["infra_leaks"]["internal_net"])
            ),
            "source_maps": len(findings["source_maps"]),
            "secrets": actionable_secret_count,
            "public_client_keys": public_key_count,
        },
        "risk": risk,
        "findings": findings,
    }
