#!/usr/bin/python3
"""Test-only adapter for the private detail-store fd seams, never deployed."""
import os
from pathlib import Path
import runpy
import sys

root, lib, action, *args = sys.argv[1:]
base = Path(root)
base.mkdir(mode=0o700, exist_ok=True)
(base / "var/log").mkdir(parents=True, exist_ok=True)
P = runpy.run_path(str(Path(lib) / "sysguard-detail-store.py"))
fd = os.open(base, P["DIR_FLAGS"])
try:
    if action == "create":
        print(P["create_at"](fd, os.geteuid(), os.getegid()))
    elif action == "save":
        path = P["save_at"](fd, os.geteuid(), os.getegid(), *args)
        print(str(base) + path)
    else:
        sys.exit(2)
finally:
    os.close(fd)
