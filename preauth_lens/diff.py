"""Noise-free semantic JS diff engine and automatic deploy summary generator."""

from __future__ import annotations

import time
from pathlib import Path
from typing import Any

from ._version import VERSION
from .patterns import CSS_EXTENSIONS, JS_EXTENSIONS
from .scanner import scan_target
from .utils import parse_vite_asset_name

def _logical_asset_key(rel_path: str) -> str:
    """
    Normalize Vite hashed asset paths to a stable logical key so hash rotation
    maps to 'changed' rather than 'removed + added'.
    Example: 'assets/index-A1B2C3D4.js' -> 'assets/index.js'
    """
    parts = rel_path.rsplit("/", 1)
    if len(parts) == 2:
        parent, name = parts
    else:
        parent, name = "", parts[0]

    parsed = parse_vite_asset_name(name)
    if not parsed:
        return rel_path
    logical_name = f"{parsed['base']}.{parsed['ext']}"
    return f"{parent}/{logical_name}" if parent else logical_name


def _logical_map_name(source_map: str) -> str:
    """Normalize hashed .map target names (e.g. index-A1B2C3D4.js.map -> index.js.map)."""
    if source_map.endswith(".map"):
        stem = source_map[:-4]
        return _logical_asset_key(stem) + ".map"
    return _logical_asset_key(source_map)


def _file_ext(path_str: str) -> str:
    return Path(path_str).suffix.lower()


def _index_files_by_logical_key(files_meta: list[dict[str, Any]]) -> dict[str, dict[str, Any]]:
    indexed: dict[str, dict[str, Any]] = {}
    for fm in files_meta:
        key = _logical_asset_key(fm["path"])
        if key in indexed:
            key = fm["path"]
        indexed[key] = fm
    return indexed


def _diff_chunks_and_files(
    old_files: list[dict[str, Any]],
    new_files: list[dict[str, Any]],
    single_file_pair: bool,
) -> dict[str, list[dict[str, Any]]]:
    added: list[dict[str, Any]] = []
    removed: list[dict[str, Any]] = []
    changed: list[dict[str, Any]] = []
    unchanged: list[dict[str, Any]] = []

    if single_file_pair and len(old_files) == 1 and len(new_files) == 1:
        of = old_files[0]
        nf = new_files[0]
        old_key = _logical_asset_key(of["path"])
        new_key = _logical_asset_key(nf["path"])
        logical = new_key if old_key == new_key else f"{of['path']} -> {nf['path']}"
        old_bh = of["vite_asset"]["build_hash"] if of.get("vite_asset") else None
        new_bh = nf["vite_asset"]["build_hash"] if nf.get("vite_asset") else None
        if of["sha256"] != nf["sha256"] or old_bh != new_bh:
            changed.append(
                {
                    "logical": logical,
                    "old_path": of["path"],
                    "new_path": nf["path"],
                    "ext": _file_ext(nf["path"]),
                    "old_build_hash": old_bh,
                    "new_build_hash": new_bh,
                    "old_sha256": of["sha256"],
                    "new_sha256": nf["sha256"],
                    "old_size_bytes": of["size_bytes"],
                    "new_size_bytes": nf["size_bytes"],
                    "size_delta": nf["size_bytes"] - of["size_bytes"],
                }
            )
        else:
            unchanged.append(
                {
                    "logical": logical,
                    "path": nf["path"],
                    "ext": _file_ext(nf["path"]),
                    "size_bytes": nf["size_bytes"],
                    "sha256": nf["sha256"],
                    "build_hash": new_bh,
                }
            )
        return {
            "added": added,
            "removed": removed,
            "changed": changed,
            "unchanged": unchanged,
        }

    old_map = _index_files_by_logical_key(old_files)
    new_map = _index_files_by_logical_key(new_files)

    for key in sorted(set(old_map) | set(new_map)):
        if key not in old_map:
            nf = new_map[key]
            added.append(
                {
                    "logical": key,
                    "path": nf["path"],
                    "ext": _file_ext(nf["path"]),
                    "size_bytes": nf["size_bytes"],
                    "sha256": nf["sha256"],
                    "build_hash": (
                        nf["vite_asset"]["build_hash"] if nf.get("vite_asset") else None
                    ),
                }
            )
        elif key not in new_map:
            of = old_map[key]
            removed.append(
                {
                    "logical": key,
                    "path": of["path"],
                    "ext": _file_ext(of["path"]),
                    "size_bytes": of["size_bytes"],
                    "sha256": of["sha256"],
                    "build_hash": (
                        of["vite_asset"]["build_hash"] if of.get("vite_asset") else None
                    ),
                }
            )
        else:
            of = old_map[key]
            nf = new_map[key]
            old_bh = of["vite_asset"]["build_hash"] if of.get("vite_asset") else None
            new_bh = nf["vite_asset"]["build_hash"] if nf.get("vite_asset") else None
            if of["sha256"] != nf["sha256"] or old_bh != new_bh:
                changed.append(
                    {
                        "logical": key,
                        "old_path": of["path"],
                        "new_path": nf["path"],
                        "ext": _file_ext(nf["path"]),
                        "old_build_hash": old_bh,
                        "new_build_hash": new_bh,
                        "old_sha256": of["sha256"],
                        "new_sha256": nf["sha256"],
                        "old_size_bytes": of["size_bytes"],
                        "new_size_bytes": nf["size_bytes"],
                        "size_delta": nf["size_bytes"] - of["size_bytes"],
                    }
                )
            else:
                unchanged.append(
                    {
                        "logical": key,
                        "path": nf["path"],
                        "ext": _file_ext(nf["path"]),
                        "size_bytes": nf["size_bytes"],
                        "sha256": nf["sha256"],
                        "build_hash": new_bh,
                    }
                )

    return {
        "added": added,
        "removed": removed,
        "changed": changed,
        "unchanged": unchanged,
    }


def _diff_map_deps(old_deps: list[str], new_deps: list[str]) -> dict[str, Any]:
    old_idx = {_logical_asset_key(d): d for d in old_deps}
    new_idx = {_logical_asset_key(d): d for d in new_deps}
    added: list[str] = []
    removed: list[str] = []
    changed: list[dict[str, str]] = []
    unchanged: list[str] = []

    for key in sorted(set(old_idx) | set(new_idx)):
        if key not in old_idx:
            added.append(new_idx[key])
        elif key not in new_idx:
            removed.append(old_idx[key])
        elif old_idx[key] != new_idx[key]:
            changed.append({"logical": key, "old": old_idx[key], "new": new_idx[key]})
        else:
            unchanged.append(new_idx[key])

    return {
        "added": added,
        "removed": removed,
        "changed": changed,
        "unchanged": unchanged,
    }


def build_deploy_summary(chunk_diff: dict[str, list[dict[str, Any]]]) -> str:
    """
    Generate an automatic human-readable deploy summary from file/chunk hash changes.
    Examples:
      - 'CSS unchanged, JS-only update + 1 new chunk added'
      - 'Full CSS + JS rebuild'
      - 'JS unchanged, CSS-only update'
      - 'No changes (all file and chunk hashes unchanged)'
    """
    counts = {
        "js": {"added": 0, "removed": 0, "changed": 0, "unchanged": 0},
        "css": {"added": 0, "removed": 0, "changed": 0, "unchanged": 0},
        "other": {"added": 0, "removed": 0, "changed": 0, "unchanged": 0},
    }

    for state in ("added", "removed", "changed", "unchanged"):
        for item in chunk_diff[state]:
            ext = item.get("ext", "")
            if ext in JS_EXTENSIONS:
                bucket = "js"
            elif ext in CSS_EXTENSIONS:
                bucket = "css"
            else:
                bucket = "other"
            counts[bucket][state] += 1

    js = counts["js"]
    css = counts["css"]
    other = counts["other"]

    js_total = sum(js.values())
    css_total = sum(css.values())
    js_touched = (js["changed"] + js["added"] + js["removed"]) > 0
    css_touched = (css["changed"] + css["added"] + css["removed"]) > 0
    other_touched = (other["changed"] + other["added"] + other["removed"]) > 0

    if not (js_touched or css_touched or other_touched):
        return "No changes (all file and chunk hashes unchanged)"

    chunks_added = js["added"] + css["added"]
    chunks_removed = js["removed"] + css["removed"]

    if css_touched and js_touched:
        base = "Full CSS + JS rebuild"
    elif css_total > 0 and not css_touched and js_touched:
        if js["changed"] > 0:
            base = "CSS unchanged, JS-only update"
        else:
            base = "CSS unchanged, JS chunk layout changed"
    elif js_total > 0 and not js_touched and css_touched:
        if css["changed"] > 0:
            base = "JS unchanged, CSS-only update"
        else:
            base = "JS unchanged, CSS chunk layout changed"
    elif js_touched and css_total == 0:
        if js["changed"] > 0:
            base = "JS bundle changed"
        else:
            base = "JS chunk layout changed"
    elif css_touched and js_total == 0:
        if css["changed"] > 0:
            base = "CSS bundle changed"
        else:
            base = "CSS chunk layout changed"
    else:
        return "JS and CSS unchanged, HTML/shell file only changed"

    extras: list[str] = []
    if chunks_added > 0:
        word = "chunk" if chunks_added == 1 else "chunks"
        extras.append(f"+ {chunks_added} new {word} added")
    if chunks_removed > 0:
        word = "chunk" if chunks_removed == 1 else "chunks"
        extras.append(f"- {chunks_removed} {word} removed")

    if extras:
        return f"{base} {' '.join(extras)}"
    return base


def _diff_sorted_lists(old_items: list[str], new_items: list[str]) -> dict[str, list[str]]:
    old_set = set(old_items)
    new_set = set(new_items)
    return {
        "added": sorted(new_set - old_set),
        "removed": sorted(old_set - new_set),
    }


def diff_targets(
    old_path: Path,
    new_path: Path,
    exclude: list[str] | None = None,
    *,
    config: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """
    Compare two local build directories or JS/HTML files semantically.
    Ignores minified variable name mangling while reporting real API, chunk,
    route, RBAC, feature flag, infra leak, source map, and secret changes.
    """
    started = time.perf_counter()
    old_scan = scan_target(old_path, exclude=exclude, config=config)
    new_scan = scan_target(new_path, exclude=exclude, config=config)

    single_file_pair = old_path.resolve().is_file() and new_path.resolve().is_file()

    old_f = old_scan["findings"]
    new_f = new_scan["findings"]

    # 1. File / Vite chunk hash diff + automatic deploy summary
    chunks_diff = _diff_chunks_and_files(
        old_f["files"], new_f["files"], single_file_pair=single_file_pair
    )
    deploy_summary = build_deploy_summary(chunks_diff)
    map_deps_diff = _diff_map_deps(
        old_f["vite_chunks"]["map_deps"], new_f["vite_chunks"]["map_deps"]
    )

    # 2. API endpoints diff (added / removed / method or query-param changes)
    old_apis = old_f["api_endpoints"]
    new_apis = new_f["api_endpoints"]
    apis_added = {ep: new_apis[ep] for ep in sorted(set(new_apis) - set(old_apis))}
    apis_removed = {ep: old_apis[ep] for ep in sorted(set(old_apis) - set(new_apis))}
    apis_changed: dict[str, dict[str, list[str]]] = {}
    for ep in sorted(set(old_apis) & set(new_apis)):
        m_diff = _diff_sorted_lists(old_apis[ep]["methods"], new_apis[ep]["methods"])
        q_diff = _diff_sorted_lists(
            old_apis[ep]["query_params"], new_apis[ep]["query_params"]
        )
        o_diff = _diff_sorted_lists(
            old_apis[ep].get("origins", []), new_apis[ep].get("origins", [])
        )
        if any(
            (
                m_diff["added"],
                m_diff["removed"],
                q_diff["added"],
                q_diff["removed"],
                o_diff["added"],
                o_diff["removed"],
            )
        ):
            apis_changed[ep] = {
                "methods_added": m_diff["added"],
                "methods_removed": m_diff["removed"],
                "query_params_added": q_diff["added"],
                "query_params_removed": q_diff["removed"],
                "origins_added": o_diff["added"],
                "origins_removed": o_diff["removed"],
            }

    # 3. Frontend routes diff
    routes_all_diff = _diff_sorted_lists(old_f["routes"]["all"], new_f["routes"]["all"])
    routes_int_diff = _diff_sorted_lists(
        old_f["routes"]["internal"], new_f["routes"]["internal"]
    )

    # 4. RBAC roles & permission matrix diff
    roles_diff = _diff_sorted_lists(old_f["rbac"]["roles"], new_f["rbac"]["roles"])
    priv_diff = _diff_sorted_lists(
        old_f["rbac"]["privileged_roles"], new_f["rbac"]["privileged_roles"]
    )
    old_pm = old_f["rbac"]["permission_matrix"]
    new_pm = new_f["rbac"]["permission_matrix"]
    pm_added = {r: new_pm[r] for r in sorted(set(new_pm) - set(old_pm))}
    pm_removed = {r: old_pm[r] for r in sorted(set(old_pm) - set(new_pm))}
    pm_changed: dict[str, dict[str, list[str]]] = {}
    for r in sorted(set(old_pm) & set(new_pm)):
        p_diff = _diff_sorted_lists(old_pm[r], new_pm[r])
        if p_diff["added"] or p_diff["removed"]:
            pm_changed[r] = p_diff

    # 5. Feature flags diff
    ff_diff = _diff_sorted_lists(old_f["feature_flags"], new_f["feature_flags"])

    # 6. Infra leaks diff
    infra_diff = {
        key: _diff_sorted_lists(old_f["infra_leaks"][key], new_f["infra_leaks"][key])
        for key in ("sql_db", "cli_ops", "internal_net")
    }

    # 7. Source maps & secrets semantic diff (immune to Vite chunk hash rotation)
    def _sm_key(item: dict[str, Any]) -> tuple[str, str, str]:
        file_key = (
            "<target>" if single_file_pair else _logical_asset_key(item["file"])
        )
        return (file_key, item["kind"], _logical_map_name(item["source_map"]))

    old_sm_idx = {_sm_key(sm): sm for sm in old_f["source_maps"]}
    new_sm_idx = {_sm_key(sm): sm for sm in new_f["source_maps"]}
    sm_added = [new_sm_idx[k] for k in sorted(set(new_sm_idx) - set(old_sm_idx))]
    sm_removed = [old_sm_idx[k] for k in sorted(set(old_sm_idx) - set(new_sm_idx))]

    def _sec_key(item: dict[str, Any]) -> tuple[str, str]:
        return (item["fingerprint"], item["kind"])

    old_sec_idx = {_sec_key(s): s for s in old_f["secrets"]}
    new_sec_idx = {_sec_key(s): s for s in new_f["secrets"]}
    sec_added = [new_sec_idx[k] for k in sorted(set(new_sec_idx) - set(old_sec_idx))]
    sec_removed = [old_sec_idx[k] for k in sorted(set(old_sec_idx) - set(new_sec_idx))]

    actionable_sec_added = [s for s in sec_added if s.get("severity") != "info"]
    actionable_sec_removed = [s for s in sec_removed if s.get("severity") != "info"]
    pub_sec_added = [s for s in sec_added if s.get("severity") == "info"]
    pub_sec_removed = [s for s in sec_removed if s.get("severity") == "info"]

    semantic_change_count = (
        len(apis_added)
        + len(apis_removed)
        + len(apis_changed)
        + len(routes_all_diff["added"])
        + len(routes_all_diff["removed"])
        + len(roles_diff["added"])
        + len(roles_diff["removed"])
        + len(pm_added)
        + len(pm_removed)
        + len(pm_changed)
        + len(ff_diff["added"])
        + len(ff_diff["removed"])
        + sum(len(infra_diff[k]["added"]) + len(infra_diff[k]["removed"]) for k in infra_diff)
        + len(sm_added)
        + len(sm_removed)
        + len(actionable_sec_added)
        + len(actionable_sec_removed)
    )

    old_risk = old_scan["risk"]
    new_risk = new_scan["risk"]
    warnings: list[str] = []
    if old_scan["summary"]["files_scanned"] == 0:
        warnings.append(
            f"WARNING: Baseline target '{old_path}' contains 0 supported SPA/build files."
        )
    if new_scan["summary"]["files_scanned"] == 0:
        warnings.append(
            f"WARNING: New target '{new_path}' contains 0 supported SPA/build files."
        )
    elapsed_ms = round((time.perf_counter() - started) * 1000, 2)

    return {
        "tool": "preauth-lens",
        "version": VERSION,
        "mode": "diff",
        "old_target": str(old_path),
        "new_target": str(new_path),
        "config_public_endpoints": new_scan.get("config_public_endpoints", []),
        "elapsed_ms": elapsed_ms,
        "warnings": warnings,
        "deploy_summary": deploy_summary,
        "risk": {
            "old_score": old_risk["score"],
            "new_score": new_risk["score"],
            "score_delta": new_risk["score"] - old_risk["score"],
            "old_band": old_risk["band"],
            "new_band": new_risk["band"],
        },
        "summary": {
            "semantic_change_count": semantic_change_count,
            "chunks_added": len(chunks_diff["added"]),
            "chunks_removed": len(chunks_diff["removed"]),
            "chunks_changed": len(chunks_diff["changed"]),
            "chunks_unchanged": len(chunks_diff["unchanged"]),
            "api_added": len(apis_added),
            "api_removed": len(apis_removed),
            "api_changed": len(apis_changed),
            "routes_added": len(routes_all_diff["added"]),
            "routes_removed": len(routes_all_diff["removed"]),
            "roles_added": len(roles_diff["added"]),
            "roles_removed": len(roles_diff["removed"]),
            "feature_flags_added": len(ff_diff["added"]),
            "feature_flags_removed": len(ff_diff["removed"]),
            "infra_leaks_added": sum(len(infra_diff[k]["added"]) for k in infra_diff),
            "infra_leaks_removed": sum(len(infra_diff[k]["removed"]) for k in infra_diff),
            "source_maps_added": len(sm_added),
            "source_maps_removed": len(sm_removed),
            "secrets_added": len(actionable_sec_added),
            "secrets_removed": len(actionable_sec_removed),
            "public_keys_added": len(pub_sec_added),
            "public_keys_removed": len(pub_sec_removed),
        },
        "diff": {
            "chunks": chunks_diff,
            "map_deps": map_deps_diff,
            "api_endpoints": {
                "added": apis_added,
                "removed": apis_removed,
                "changed": apis_changed,
            },
            "routes": {
                "added": routes_all_diff["added"],
                "removed": routes_all_diff["removed"],
                "internal_added": routes_int_diff["added"],
                "internal_removed": routes_int_diff["removed"],
            },
            "rbac": {
                "roles_added": roles_diff["added"],
                "roles_removed": roles_diff["removed"],
                "privileged_roles_added": priv_diff["added"],
                "privileged_roles_removed": priv_diff["removed"],
                "permission_matrix": {
                    "added": pm_added,
                    "removed": pm_removed,
                    "changed": pm_changed,
                },
            },
            "feature_flags": ff_diff,
            "infra_leaks": infra_diff,
            "source_maps": {"added": sm_added, "removed": sm_removed},
            "secrets": {"added": sec_added, "removed": sec_removed},
            "added_sources": {
                "routes": {
                    r: new_f["routes"]["sources"].get(r, [])
                    for r in routes_all_diff["added"]
                },
                "rbac": {
                    r: new_f["rbac"]["sources"].get(r, [])
                    for r in roles_diff["added"]
                },
                "feature_flags": {
                    fl: new_f["feature_flag_sources"].get(fl, [])
                    for fl in ff_diff["added"]
                },
                "infra_leaks": {
                    item: new_f["infra_leaks"]["sources"].get(item, [])
                    for k in ("sql_db", "cli_ops", "internal_net")
                    for item in infra_diff[k]["added"]
                },
            },
        },
    }
