#!/usr/bin/env python3
"""
Thin CLI launcher for preauth-lens.

The modular implementation lives in the `preauth_lens` package (100% offline,
zero external dependencies, zero network imports).
"""

from __future__ import annotations

from preauth_lens.cli import main

if __name__ == "__main__":
    raise SystemExit(main())
