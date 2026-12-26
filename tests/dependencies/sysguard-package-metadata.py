"""Compatibility launcher for C2 local package metadata."""
from pathlib import Path
import runpy

if __name__ == "__main__":
    runpy.run_path(str(Path(__file__).resolve().parents[2] /
                       "usr/local/lib/sysguard/sysguard-package-metadata.py"),
                   run_name="__main__")
