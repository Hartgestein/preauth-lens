"""Core static extractors for preauth-lens."""

from .api import extract_api_surface
from .chunks import extract_vite_chunk_refs_raw, extract_vite_chunks
from .flags import extract_feature_flags
from .infra import extract_infra_leaks
from .rbac import extract_rbac
from .routes import extract_routes
from .secrets import extract_sourcemaps_and_secrets

__all__ = [
    "extract_api_surface",
    "extract_vite_chunk_refs_raw",
    "extract_vite_chunks",
    "extract_routes",
    "extract_rbac",
    "extract_feature_flags",
    "extract_infra_leaks",
    "extract_sourcemaps_and_secrets",
]
