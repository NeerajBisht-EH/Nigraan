#!/usr/bin/env python3
"""Nigraan: live threat intelligence.  Run `python nigraan.py --help`."""
import sys

try:
    from engine.cli import main
except ModuleNotFoundError as exc:
    sys.exit(f"Missing package '{exc.name}'. Run:  pip install -r requirements.txt")

if __name__ == "__main__":
    sys.exit(main())
