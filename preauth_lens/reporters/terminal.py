"""Terminal report formatters for scan and semantic diff outputs."""

from __future__ import annotations

from typing import Any

def _fmt_sources_tag(sources: list[str] | None) -> str:
    if not sources:
        return ""
    if len(sources) <= 2:
        return f"  [src: {', '.join(sources)}]"
    return f"  [src: {', '.join(sources[:2])} (+{len(sources) - 2})]"


def format_scan_terminal(result: dict[str, Any]) -> str:
    """Format scan results as a clean, readable terminal report."""
    lines: list[str] = []
    risk = result["risk"]
    f = result["findings"]
    s = result["summary"]

    lines.append("=" * 72)
    lines.append(f"preauth-lens v{result['version']} | SPA OPSEC Audit Report")
    lines.append("=" * 72)
    lines.append(f"Target      : {result['target']}")
    excl_note = (
        f", {s['files_excluded']} excluded"
        if s.get("files_excluded", 0) > 0
        else ""
    )
    lines.append(
        f"Scanned     : {s['files_scanned']} file(s){excl_note} ({result['elapsed_ms']} ms)"
    )
    lines.append(f"OPSEC Score : {risk['score']}/{risk['max_score']}  [{risk['band']}]")
    lines.append("-" * 72)

    if result.get("warnings"):
        lines.append("[WARNING]")
        for warn in result["warnings"]:
            lines.append(f"  ! {warn}")
        lines.append("-" * 72)

    lines.append("[Score Breakdown]")
    for item in risk["breakdown"]:
        lines.append(
            f"  - {item['category']:<44} {item['score']:>2}/{item['max']:<2}  ({item['detail']})"
        )

    lines.append("")
    lines.append(f"[1. API Endpoints ({s['api_endpoints']})]")
    if f["api_endpoints"]:
        for ep, meta in f["api_endpoints"].items():
            m_str = ",".join(meta["methods"]) if meta["methods"] else "-"
            q_str = f" ?{','.join(meta['query_params'])}" if meta["query_params"] else ""
            o_str = f" @{','.join(meta['origins'])}" if meta.get("origins") else ""
            src_str = _fmt_sources_tag(meta.get("sources"))
            lines.append(f"  - [{m_str:<10}] {ep}{q_str}{o_str}{src_str}")
    else:
        lines.append("  (None detected)")

    lines.append("")
    lines.append(f"[2. Vite Chunks & File Hashes ({s['files_scanned']} file(s))]")
    for fm in f["files"]:
        va = fm["vite_asset"]
        tag = f" [chunk:{va['base']} hash:{va['build_hash']}]" if va else ""
        lines.append(
            f"  - {fm['path']} ({fm['size_bytes']} B, sha256:{fm['sha256'][:12]}){tag}"
        )
    if f["vite_chunks"]["map_deps"]:
        lines.append("  __vite__mapDeps:")
        for dep in f["vite_chunks"]["map_deps"]:
            lines.append(f"    * {dep}")

    lines.append("")
    lines.append(
        f"[3. Frontend Routes ({s['routes']} total, {s['internal_routes']} internal/privileged)]"
    )
    if f["routes"]["all"]:
        internal_set = set(f["routes"]["internal"])
        rt_sources = f["routes"].get("sources", {})
        for route in f["routes"]["all"]:
            mark = " [INTERNAL/PRIVILEGED]" if route in internal_set else ""
            src_str = _fmt_sources_tag(rt_sources.get(route))
            lines.append(f"  - {route}{mark}{src_str}")
    else:
        lines.append("  (None detected)")

    lines.append("")
    lines.append(
        f"[4. RBAC & Roles ({s['roles']} role(s), {s['privileged_roles']} privileged)]"
    )
    if f["rbac"]["roles"]:
        priv_set = set(f["rbac"]["privileged_roles"])
        rbac_sources = f["rbac"].get("sources", {})
        role_tags = [
            f"{r}*" if r in priv_set else r for r in f["rbac"]["roles"]
        ]
        lines.append(f"  Roles: {', '.join(role_tags)} (* = privileged)")
        if rbac_sources:
            all_rbac_files = sorted(
                {sf for flist in rbac_sources.values() for sf in flist}
            )
            lines.append(f"  Sources: {', '.join(all_rbac_files)}")
        if f["rbac"]["permission_matrix"]:
            lines.append("  Permission Matrix:")
            for role, perms in f["rbac"]["permission_matrix"].items():
                src_str = _fmt_sources_tag(rbac_sources.get(role))
                lines.append(f"    * {role}: {', '.join(perms)}{src_str}")
    else:
        lines.append("  (None detected)")

    lines.append("")
    lines.append(f"[5. Feature Flags ({s['feature_flags']})]")
    if f["feature_flags"]:
        ff_sources = f.get("feature_flag_sources", {})
        for flag in f["feature_flags"]:
            src_str = _fmt_sources_tag(ff_sources.get(flag))
            lines.append(f"  - {flag}{src_str}")
    else:
        lines.append("  (None detected)")

    lines.append("")
    lines.append(f"[6. Internal Infra / CLI / DB Leaks ({s['infra_leaks']})]")
    if s["infra_leaks"] > 0:
        inf_sources = f["infra_leaks"].get("sources", {})
        for label, key in (
            ("SQL/DB", "sql_db"),
            ("CLI/Ops", "cli_ops"),
            ("Internal Net", "internal_net"),
        ):
            for entry in f["infra_leaks"][key]:
                src_str = _fmt_sources_tag(inf_sources.get(entry))
                lines.append(f"  - [{label}] {entry}{src_str}")
    else:
        lines.append("  (None detected)")

    lines.append("")
    pub_count = s.get("public_client_keys", 0)
    pub_suffix = f", {pub_count} Public Client Key(s) [info]" if pub_count else ""
    lines.append(
        f"[7. Source Maps ({s['source_maps']}) & Secrets ({s['secrets']}){pub_suffix}]"
    )
    if f["source_maps"]:
        for sm in f["source_maps"]:
            lines.append(
                f"  - [SourceMap:{sm['kind']}] {sm['file']} -> {sm['source_map']}"
            )
    if f["secrets"]:
        for sec in f["secrets"]:
            key_hint = f" key={sec['key']}" if sec.get("key") else ""
            if sec.get("severity") == "info":
                prov = sec.get("provider") or sec["kind"]
                lines.append(
                    f"  - [PublicKey:{prov} (info)] {sec['file']}{key_hint} "
                    f"preview={sec['preview']} len={sec['length']}"
                )
            else:
                sev_tag = f" ({sec['severity']})" if sec.get("severity") else ""
                lines.append(
                    f"  - [Secret:{sec['kind']}{sev_tag}] {sec['file']}{key_hint} "
                    f"preview={sec['preview']} len={sec['length']} H={sec['entropy']}"
                )
    if not f["source_maps"] and not f["secrets"]:
        lines.append("  (None detected)")

    if risk["recommendations"]:
        lines.append("")
        lines.append("[Blue Team Remediation Checklist]")
        for idx, rec in enumerate(risk["recommendations"], start=1):
            lines.append(f"  {idx}. {rec}")

    lines.append("=" * 72)
    return "\n".join(lines)


def format_diff_terminal(result: dict[str, Any]) -> str:
    """Format semantic diff results as a noise-free terminal report."""
    lines: list[str] = []
    d = result["diff"]
    s = result["summary"]
    r = result["risk"]

    delta_sign = "+" if r["score_delta"] > 0 else ""

    lines.append("=" * 72)
    lines.append(f"preauth-lens v{result['version']} | Semantic JS Diff Report")
    lines.append("=" * 72)
    lines.append(f"Old            : {result['old_target']}")
    lines.append(f"New            : {result['new_target']}")
    lines.append(f"Elapsed        : {result['elapsed_ms']} ms")
    lines.append(f"Deploy Summary : {result['deploy_summary']}")
    lines.append(
        f"OPSEC Score    : {r['old_score']} [{r['old_band']}] -> "
        f"{r['new_score']} [{r['new_band']}] (delta: {delta_sign}{r['score_delta']})"
    )
    lines.append(
        f"Semantic Diff  : {s['semantic_change_count']} change(s) "
        "(minified variable mangling filtered)"
    )
    lines.append("-" * 72)

    if result.get("warnings"):
        lines.append("[WARNING]")
        for warn in result["warnings"]:
            lines.append(f"  ! {warn}")
        lines.append("-" * 72)

    # 1. Chunks & file hashes
    ch = d["chunks"]
    lines.append(
        f"[1. File & Chunk Hash Diff] "
        f"(+{s['chunks_added']} / -{s['chunks_removed']} / ~{s['chunks_changed']} / ={s['chunks_unchanged']})"
    )
    for item in ch["added"]:
        bh = f" [hash:{item['build_hash']}]" if item["build_hash"] else ""
        lines.append(
            f"  + ADDED     {item['path']} ({item['size_bytes']} B, sha256:{item['sha256'][:12]}){bh}"
        )
    for item in ch["removed"]:
        bh = f" [hash:{item['build_hash']}]" if item["build_hash"] else ""
        lines.append(
            f"  - REMOVED   {item['path']} ({item['size_bytes']} B, sha256:{item['sha256'][:12]}){bh}"
        )
    for item in ch["changed"]:
        sd = item["size_delta"]
        sd_str = f"+{sd}" if sd > 0 else str(sd)
        if item["old_build_hash"] or item["new_build_hash"]:
            hash_info = f"hash:{item['old_build_hash']} -> {item['new_build_hash']}"
        else:
            hash_info = f"sha256:{item['old_sha256'][:12]} -> {item['new_sha256'][:12]}"
        lines.append(
            f"  ~ CHANGED   {item['logical']} ({hash_info}, size:{sd_str} B)"
        )
    for item in ch["unchanged"]:
        bh = f" [hash:{item['build_hash']}]" if item["build_hash"] else ""
        lines.append(f"  = UNCHANGED {item['path']}{bh}")

    md = d["map_deps"]
    if md["added"] or md["removed"] or md["changed"]:
        lines.append("  __vite__mapDeps diff:")
        for dep in md["added"]:
            lines.append(f"    + {dep}")
        for dep in md["removed"]:
            lines.append(f"    - {dep}")
        for dep in md["changed"]:
            lines.append(f"    ~ {dep['logical']}: {dep['old']} -> {dep['new']}")

    # 2. API endpoints
    api = d["api_endpoints"]
    lines.append("")
    lines.append(
        f"[2. API Endpoints] (+{s['api_added']} / -{s['api_removed']} / ~{s['api_changed']})"
    )
    if api["added"] or api["removed"] or api["changed"]:
        for ep, meta in api["added"].items():
            m_str = ",".join(meta["methods"]) if meta["methods"] else "-"
            q_str = f" ?{','.join(meta['query_params'])}" if meta["query_params"] else ""
            o_str = f" @{','.join(meta['origins'])}" if meta.get("origins") else ""
            lines.append(f"  + [{m_str:<10}] {ep}{q_str}{o_str}")
        for ep, meta in api["removed"].items():
            m_str = ",".join(meta["methods"]) if meta["methods"] else "-"
            q_str = f" ?{','.join(meta['query_params'])}" if meta["query_params"] else ""
            o_str = f" @{','.join(meta['origins'])}" if meta.get("origins") else ""
            lines.append(f"  - [{m_str:<10}] {ep}{q_str}{o_str}")
        for ep, chg in api["changed"].items():
            parts: list[str] = []
            if chg["methods_added"]:
                parts.append(f"+methods:{','.join(chg['methods_added'])}")
            if chg["methods_removed"]:
                parts.append(f"-methods:{','.join(chg['methods_removed'])}")
            if chg["query_params_added"]:
                parts.append(f"+params:{','.join(chg['query_params_added'])}")
            if chg["query_params_removed"]:
                parts.append(f"-params:{','.join(chg['query_params_removed'])}")
            if chg.get("origins_added"):
                parts.append(f"+origins:{','.join(chg['origins_added'])}")
            if chg.get("origins_removed"):
                parts.append(f"-origins:{','.join(chg['origins_removed'])}")
            lines.append(f"  ~ {ep} ({'; '.join(parts)})")
    else:
        lines.append("  (No changes)")

    # 3. Routes
    rt = d["routes"]
    lines.append("")
    lines.append(f"[3. Frontend Routes] (+{s['routes_added']} / -{s['routes_removed']})")
    if rt["added"] or rt["removed"]:
        int_add = set(rt["internal_added"])
        int_rem = set(rt["internal_removed"])
        for route in rt["added"]:
            mark = " [INTERNAL/PRIVILEGED]" if route in int_add else ""
            lines.append(f"  + {route}{mark}")
        for route in rt["removed"]:
            mark = " [INTERNAL/PRIVILEGED]" if route in int_rem else ""
            lines.append(f"  - {route}{mark}")
    else:
        lines.append("  (No changes)")

    # 4. RBAC
    rb = d["rbac"]
    pm = rb["permission_matrix"]
    rbac_touched = any(
        (rb["roles_added"], rb["roles_removed"], pm["added"], pm["removed"], pm["changed"])
    )
    lines.append("")
    lines.append(f"[4. RBAC & Roles] (+{s['roles_added']} / -{s['roles_removed']})")
    if rbac_touched:
        for role in rb["roles_added"]:
            mark = "*" if role in rb["privileged_roles_added"] else ""
            lines.append(f"  + role: {role}{mark}")
        for role in rb["roles_removed"]:
            mark = "*" if role in rb["privileged_roles_removed"] else ""
            lines.append(f"  - role: {role}{mark}")
        for role, perms in pm["added"].items():
            lines.append(f"  + matrix[{role}]: {', '.join(perms)}")
        for role, perms in pm["removed"].items():
            lines.append(f"  - matrix[{role}]: {', '.join(perms)}")
        for role, chg in pm["changed"].items():
            parts = []
            if chg["added"]:
                parts.append(f"+{','.join(chg['added'])}")
            if chg["removed"]:
                parts.append(f"-{','.join(chg['removed'])}")
            lines.append(f"  ~ matrix[{role}]: {' '.join(parts)}")
    else:
        lines.append("  (No changes)")

    # 5. Feature flags
    ff = d["feature_flags"]
    lines.append("")
    lines.append(
        f"[5. Feature Flags] (+{s['feature_flags_added']} / -{s['feature_flags_removed']})"
    )
    if ff["added"] or ff["removed"]:
        for flag in ff["added"]:
            lines.append(f"  + {flag}")
        for flag in ff["removed"]:
            lines.append(f"  - {flag}")
    else:
        lines.append("  (No changes)")

    # 6. Infra leaks
    inf = d["infra_leaks"]
    lines.append("")
    lines.append(
        f"[6. Internal Infra / CLI / DB Leaks] "
        f"(+{s['infra_leaks_added']} / -{s['infra_leaks_removed']})"
    )
    if s["infra_leaks_added"] or s["infra_leaks_removed"]:
        for label, key in (
            ("SQL/DB", "sql_db"),
            ("CLI/Ops", "cli_ops"),
            ("Internal Net", "internal_net"),
        ):
            for entry in inf[key]["added"]:
                lines.append(f"  + [{label}] {entry}")
            for entry in inf[key]["removed"]:
                lines.append(f"  - [{label}] {entry}")
    else:
        lines.append("  (No changes)")

    # 7. Source maps & secrets
    sm = d["source_maps"]
    sec = d["secrets"]
    lines.append("")
    lines.append(
        f"[7. Source Maps & Secrets] "
        f"(+{s['source_maps_added'] + s['secrets_added']} / -{s['source_maps_removed'] + s['secrets_removed']})"
    )
    if sm["added"] or sm["removed"] or sec["added"] or sec["removed"]:
        for item in sm["added"]:
            lines.append(f"  + [SourceMap:{item['kind']}] {item['file']} -> {item['source_map']}")
        for item in sm["removed"]:
            lines.append(f"  - [SourceMap:{item['kind']}] {item['file']} -> {item['source_map']}")
        for item in sec["added"]:
            lbl = "PublicKey" if item.get("severity") == "info" else f"Secret:{item['kind']}"
            lines.append(
                f"  + [{lbl}] {item['file']} preview={item['preview']} H={item['entropy']}"
            )
        for item in sec["removed"]:
            lbl = "PublicKey" if item.get("severity") == "info" else f"Secret:{item['kind']}"
            lines.append(
                f"  - [{lbl}] {item['file']} preview={item['preview']} H={item['entropy']}"
            )
    else:
        lines.append("  (No changes)")

    lines.append("=" * 72)
    return "\n".join(lines)
