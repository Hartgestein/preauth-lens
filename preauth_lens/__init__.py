"""
preauth-lens: Offline SPA OPSEC auditor and semantic JS diff CLI.

Strict scope boundary (Path A):
- Operates ONLY on local files and build directories.
- Zero external dependencies (Python 3.11+ standard library only).
- Zero network modules or remote requests.
"""

from ._version import VERSION, __version__
from .cli import _emit_outputs, build_arg_parser, emit_outputs, has_diff_regression, main
from .diff import build_deploy_summary, diff_targets
from .extractors import (
    extract_api_surface,
    extract_feature_flags,
    extract_infra_leaks,
    extract_rbac,
    extract_routes,
    extract_sourcemaps_and_secrets,
    extract_vite_chunk_refs_raw,
    extract_vite_chunks,
)
from .patterns import (
    AMBIGUOUS_ROLES,
    CRITICAL_SECRET_FLOOR,
    CRITICAL_SECRET_KINDS,
    HIGH_SIGNAL_ROLES,
    KNOWN_ROLES,
    PRIVILEGED_ROLES,
    RUNTIME_CONFIG_JSON_NAMES,
    SCANNABLE_EXTENSIONS,
)
from .reporters import (
    format_diff_terminal,
    format_scan_terminal,
    render_html_report,
    render_sarif_report,
)
from .scanner import scan_target
from .scoring import calculate_risk_score
from .utils import (
    collect_target_files,
    is_valid_ipv4,
    load_config,
    mask_secret,
    parse_vite_asset_name,
    sha256_bytes,
    sha256_file,
    shannon_entropy,
)

__all__ = [
    "VERSION",
    "__version__",
    "SCANNABLE_EXTENSIONS",
    "RUNTIME_CONFIG_JSON_NAMES",
    "HIGH_SIGNAL_ROLES",
    "AMBIGUOUS_ROLES",
    "PRIVILEGED_ROLES",
    "KNOWN_ROLES",
    "CRITICAL_SECRET_KINDS",
    "CRITICAL_SECRET_FLOOR",
    "shannon_entropy",
    "mask_secret",
    "sha256_bytes",
    "sha256_file",
    "load_config",
    "is_valid_ipv4",
    "parse_vite_asset_name",
    "collect_target_files",
    "extract_api_surface",
    "extract_vite_chunk_refs_raw",
    "extract_vite_chunks",
    "extract_routes",
    "extract_rbac",
    "extract_feature_flags",
    "extract_infra_leaks",
    "extract_sourcemaps_and_secrets",
    "calculate_risk_score",
    "scan_target",
    "build_deploy_summary",
    "diff_targets",
    "format_scan_terminal",
    "format_diff_terminal",
    "render_html_report",
    "render_sarif_report",
    "build_arg_parser",
    "emit_outputs",
    "has_diff_regression",
    "_emit_outputs",
    "main",
]
