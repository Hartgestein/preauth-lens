"""Extractor 4: Structural RBAC role and enterprise permission matrix extraction."""

from __future__ import annotations

import re
from typing import Any

from ..patterns import (
    AMBIGUOUS_ROLES,
    ENTERPRISE_PERM_ACTIONS,
    HIGH_SIGNAL_ROLES,
    KNOWN_ROLES,
    NON_HOST_LOCAL_PREFIXES,
    NON_PERM_COLON_PREFIXES,
    NON_ROLE_MAP_KEYS,
    PRIVILEGED_ROLES,
    RE_DOTTED_OR_UPPER_PERM_STR,
    RE_DYNAMIC_ROLE_KEY_BEFORE,
    RE_EXPLICIT_ROLE_BEFORE,
    RE_PERMISSION_STR,
    RE_RESOURCE_KEY_BEFORE,
    RE_ROLE_CALL_BEFORE,
    RE_ROLE_CASE_BEFORE,
    RE_ROLE_CMP_AFTER,
    RE_ROLE_CMP_BEFORE,
    RE_STRICT_PERM_STR,
    ROLE_PROP_SKIP_KEYS,
)
from ..utils import _find_enclosing_brackets, _iter_simple_quoted

def extract_rbac(
    text: str, *, config: dict[str, Any] | None = None
) -> dict[str, Any]:
    """Extractor 4: Minify-independent structural RBAC role names and permission/resource matrices."""
    cfg = config or {}
    extra_roles = {str(r).lower() for r in cfg.get("extra_roles", []) if r}
    extra_priv = {str(r).lower() for r in cfg.get("extra_privileged_roles", []) if r}
    eff_high_signal = HIGH_SIGNAL_ROLES | extra_roles | extra_priv
    eff_known = KNOWN_ROLES | eff_high_signal
    eff_privileged = PRIVILEGED_ROLES | extra_priv

    lower_text = text.lower()
    present_roles = sorted(
        (r for r in eff_known if r in lower_text), key=len, reverse=True
    )
    has_dynamic_candidates = "[" in text and (
        ":" in text or "." in text or "CAN_" in text or "PERM_" in text or "ALLOW_" in text
    )
    if not present_roles and not has_dynamic_candidates:
        return {"roles": [], "privileged_roles": [], "permission_matrix": {}}

    roles: set[str] = set()
    permission_matrix: dict[str, set[str]] = {}
    seen_arrays: set[tuple[int, int]] = set()
    seen_dyn_arrays: set[tuple[int, int]] = set()

    if present_roles:
        present_alt = "|".join(re.escape(r) for r in present_roles)
        re_map_entry = re.compile(
            rf"""\b(?P<role>{present_alt})["'`]?\s*:\s*\[(?P<perms>[^\[\]]{{0,300}})\]""",
            re.IGNORECASE,
        )
        re_role_lit = re.compile(
            rf"""["'`](?P<role>{present_alt})["'`]""",
            re.IGNORECASE,
        )

        # 1. Explicit role -> permissions matrix: { superadmin: ["*", "users:write"] }
        #    Require actual permission tokens so UI maps like { editor: ["bold"], owner: [], root: [] }
        #    cannot bypass 2-tier RBAC protection.
        for m in re_map_entry.finditer(text):
            role = m.group("role").lower()
            perms_raw = m.group("perms")
            perms = {p.group(1) for p in RE_PERMISSION_STR.finditer(perms_raw)}
            if perms:
                roles.add(role)
                permission_matrix.setdefault(role, set()).update(perms)

        # 2. Fast role-literal anchored structural checks with 2-tier confidence
        #    Ambiguous UI/domain words (root, editor, viewer, owner, staff, member, operator, analyst, tenant)
        #    require explicit role context or same-statement / same-switch co-occurrence
        #    with a high-signal role (never bleeding across unrelated function blocks).
        present_high_signal = [r for r in present_roles if r in eff_high_signal]
        high_signal_re = (
            re.compile(
                rf"""["'`](?:{"|".join(re.escape(r) for r in present_high_signal)})["'`]""",
                re.IGNORECASE,
            )
            if present_high_signal
            else None
        )

        def _bounded_window(pos_start: int, pos_end: int, stop_chars: str, radius: int = 120) -> str:
            l_bound = max(0, pos_start - radius)
            l_pos = pos_start
            while l_pos > l_bound and text[l_pos - 1] not in stop_chars:
                l_pos -= 1
            r_bound = min(len(text), pos_end + radius)
            r_pos = pos_end
            while r_pos < r_bound and text[r_pos] not in stop_chars:
                r_pos += 1
            return text[l_pos:r_pos]

        def _ambiguous_role_allowed(
            match_start: int, match_end: int, before_s: str, *, is_switch_case: bool = False
        ) -> bool:
            if RE_EXPLICIT_ROLE_BEFORE.search(before_s):
                return True
            if high_signal_re is None:
                return False
            stops = "{}" if is_switch_case else "{};\n"
            local_ctx = _bounded_window(match_start, match_end, stops, radius=120)
            return bool(high_signal_re.search(local_ctx))

        for m in re_role_lit.finditer(text):
            if text[m.start()] != text[m.end() - 1]:
                continue
            role = m.group("role").lower()
            is_ambiguous = role not in eff_high_signal
            before = text[max(0, m.start() - 60) : m.start()]
            after = text[m.end() : min(len(text), m.end() + 60)]

            # 2a. Any-variable comparison: e === 'admin' || e === 'tenant', 'admin' !== t
            if RE_ROLE_CMP_BEFORE.search(before) or RE_ROLE_CMP_AFTER.search(after):
                if role not in roles and (
                    not is_ambiguous or _ambiguous_role_allowed(m.start(), m.end(), before)
                ):
                    roles.add(role)
                continue

            # 2b. Switch case: case 'admin': or minified case"viewer":
            if RE_ROLE_CASE_BEFORE.search(before) and after.lstrip().startswith(":"):
                if role not in roles and (
                    not is_ambiguous
                    or _ambiguous_role_allowed(
                        m.start(), m.end(), before, is_switch_case=True
                    )
                ):
                    roles.add(role)
                continue

            # 2c. Membership check call: _s.has('admin'), t.includes(`tenant`), hasRole("admin")
            if RE_ROLE_CALL_BEFORE.search(before):
                if role not in roles and (
                    not is_ambiguous or _ambiguous_role_allowed(m.start(), m.end(), before)
                ):
                    roles.add(role)
                continue

            # 2d. Structural role array or resource->roles map:
            #     var _r = { "settings": ["admin"] }, new Set(["admin", "tenant"]), ["admin"].includes(e)
            bounds = _find_enclosing_brackets(text, m.start(), m.end())
            if bounds and bounds not in seen_arrays:
                seen_arrays.add(bounds)
                l_idx, r_idx = bounds
                items = _iter_simple_quoted(text[l_idx + 1 : r_idx])
                if not items or len(items) > 30:
                    continue
                if not all(re.match(r"^[A-Za-z0-9_-]{2,28}$", it) for it in items):
                    continue
                matched_roles = [it.lower() for it in items if it.lower() in eff_known]
                if not matched_roles or (len(matched_roles) * 2) < len(items):
                    continue

                pre_arr = text[max(0, l_idx - 80) : l_idx]
                has_high_signal = any(r in eff_high_signal for r in matched_roles)
                key_m = RE_RESOURCE_KEY_BEFORE.search(pre_arr)
                key_name = (
                    (key_m.group("qkey") or key_m.group("ikey") or "").strip()
                    if key_m
                    else ""
                )
                explicit_role_arr = key_name.lower() in ROLE_PROP_SKIP_KEYS
                if not has_high_signal and not explicit_role_arr:
                    continue

                roles.update(matched_roles)

                if key_name and key_name.lower() not in ROLE_PROP_SKIP_KEYS:
                    for r_name in matched_roles:
                        permission_matrix.setdefault(r_name, set()).add(
                            f"resource:{key_name}"
                        )

    extra_perm_actions = {
        str(a).lower() for a in cfg.get("extra_perm_actions", []) if a
    }
    eff_perm_actions = ENTERPRISE_PERM_ACTIONS | extra_perm_actions

    def _is_valid_perm_action(act_part: str) -> bool:
        if act_part == "*":
            return True
        low = act_part.lower()
        if low in eff_perm_actions:
            return True
        # Support compound actions like read_own, write_all, delete.any
        first_tok = re.split(r"[_.-]", low, maxsplit=1)[0]
        return first_tok in eff_perm_actions

    def _is_enterprise_perm_token(item: str) -> bool:
        if item == "*":
            return True
        if ":" in item:
            res_part, act_part = item.split(":", 1)
            return (
                res_part.lower() not in NON_PERM_COLON_PREFIXES
                and bool(re.match(r"^[a-zA-Z][a-zA-Z0-9_-]{1,24}$", res_part))
                and bool(re.match(r"^[a-zA-Z0-9_*.-]{1,24}$", act_part))
                and _is_valid_perm_action(act_part)
            )
        if "." in item and item.count(".") == 1:
            res_part, act_part = item.split(".", 1)
            return (
                res_part.lower() not in NON_HOST_LOCAL_PREFIXES
                and _is_valid_perm_action(act_part)
                and bool(re.match(r"^[a-zA-Z][a-zA-Z0-9_-]{1,24}$", res_part))
            )
        if item.startswith(("CAN_", "PERM_", "ALLOW_")) and re.match(
            r"^(?:CAN|PERM|ALLOW)_[A-Z0-9_]{3,40}$", item
        ):
            return True
        return False

    # 3. Dynamic custom enterprise role matrices:
    #    { billing_manager: ["invoices:write"], approver: ["invoices.write", "CAN_APPROVE_LOANS"] }
    if has_dynamic_candidates:
        cand_spans: list[tuple[int, int]] = []
        if ":" in text:
            for pm in RE_STRICT_PERM_STR.finditer(text):
                if pm.group("res").lower() not in NON_PERM_COLON_PREFIXES:
                    cand_spans.append((pm.start(), pm.end()))
        if "." in text or "CAN_" in text or "PERM_" in text or "ALLOW_" in text:
            for dm in RE_DOTTED_OR_UPPER_PERM_STR.finditer(text):
                if dm.group("uperm") or (
                    dm.group("dact")
                    and dm.group("dact").lower() in ENTERPRISE_PERM_ACTIONS
                    and dm.group("dres").lower() not in NON_HOST_LOCAL_PREFIXES
                ):
                    cand_spans.append((dm.start(), dm.end()))

        for c_start, c_end in cand_spans:
            bounds = _find_enclosing_brackets(text, c_start, c_end, radius=260)
            if not bounds or bounds in seen_dyn_arrays:
                continue
            seen_dyn_arrays.add(bounds)
            l_idx, r_idx = bounds
            pre_arr = text[max(0, l_idx - 64) : l_idx]
            key_m = RE_DYNAMIC_ROLE_KEY_BEFORE.search(pre_arr)
            if not key_m:
                continue
            role_key = (key_m.group("qkey") or key_m.group("ikey") or "").strip().lower()
            if not role_key or len(role_key) < 2 or role_key in NON_ROLE_MAP_KEYS:
                continue
            arr_body = text[l_idx + 1 : r_idx]
            all_items = _iter_simple_quoted(arr_body)
            if not all_items or len(all_items) > 40:
                continue
            valid_perms: set[str] = set()
            strict_count = 0
            for item in all_items:
                if _is_enterprise_perm_token(item):
                    valid_perms.add(item)
                    if item != "*":
                        strict_count += 1
            if strict_count == 0 or (len(valid_perms) * 2) < len(all_items):
                continue
            roles.add(role_key)
            permission_matrix.setdefault(role_key, set()).update(valid_perms)

    privileged = sorted(r for r in roles if r in eff_privileged)

    return {
        "roles": sorted(roles),
        "privileged_roles": privileged,
        "permission_matrix": {
            role: sorted(perms) for role, perms in sorted(permission_matrix.items())
        },
    }
