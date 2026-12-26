"""Compatibility launcher for the unprivileged A2b development lab."""
from pathlib import Path
import runpy
import sys
D=runpy.run_path(str(Path(__file__).resolve().parents[2]/"usr/local/lib/sysguard/sysguard-doctor.py"))
if __name__=="__main__":
    sys.exit(D["main"](sys.argv[1:]))
