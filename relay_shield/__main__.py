"""Module entrypoint for `python3 -m relay_shield`."""

from __future__ import annotations

import sys

from relay_shield.cli import main

if __name__ == "__main__":
    sys.exit(main())
