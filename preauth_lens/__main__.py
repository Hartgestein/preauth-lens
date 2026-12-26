"""Allow running `python -m preauth_lens`."""

from .cli import main

if __name__ == "__main__":
    raise SystemExit(main())
