"""Short safe runner: python scripts/run.py test [pytest args] or <module> [args]."""

from pathlib import Path
import subprocess
import sys
import os

root = Path(__file__).resolve().parents[1]
python = root / ".venv" / ("Scripts/python.exe" if sys.platform == "win32" else "bin/python")
args = sys.argv[1:]
if not args:
    args = ["test"]
if args[0] == "test":
    args = ["pytest", *(args[1:] or ["tests", "-v"])]
env = dict(os.environ)
env["PYTHONPATH"] = str(root / "src")
raise SystemExit(subprocess.call([str(python), "-m", *args], cwd=root, env=env))
