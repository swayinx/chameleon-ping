#!/usr/bin/env python3
"""PyInstaller entrypoint for portable single-binary Chameleon-Ping."""

from src.app import main

if __name__ == "__main__":
    raise SystemExit(main())
