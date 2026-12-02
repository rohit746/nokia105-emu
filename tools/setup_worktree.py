#!/usr/bin/env python3
"""Make a git worktree ready to work in: what git doesn't carry over from
the main checkout.

usage: python3 tools/setup_worktree.py [--analysis]

Creates .venv, builds the native helpers, links the dump and copies the
regression reference. Safe to run again: the reference is replaced by the
main checkout's. --analysis also copies the Ghidra project and its
companions from analysis/ next to the main checkout, since Ghidra lets only
one process open a project.
"""
import argparse
import os
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def main_checkout(root):
    """The checkout the worktree at root belongs to."""
    git_dir = subprocess.run(["git", "-C", str(root), "rev-parse", "--path-format=absolute", "--git-common-dir"],
                             check=True, capture_output=True, text=True).stdout.strip()
    return Path(git_dir).parent


def find_dump(main):
    """The dump the main checkout uses: $NOKIA_DUMP, dump/ in it or next to it."""
    places = [Path(os.environ["NOKIA_DUMP"])] if os.environ.get("NOKIA_DUMP") else []
    for place in [*places, main / "dump", main.parent / "dump"]:
        if all((place / name).is_file() for name in ("flash.bin", "bootrom.bin")):
            return place.resolve()
    raise SystemExit("no dump found: set NOKIA_DUMP to the directory with flash.bin and bootrom.bin")


def link_dump(root, dump):
    link = root / "dump"
    if link.is_symlink():
        link.unlink()
    elif link.exists():
        raise SystemExit(f"{link} is not a link: move it away")
    link.symlink_to(dump)


def copy_reference(root, main):
    source, target = (base / "tests" / "reference" for base in (main, root))
    if not source.is_dir():
        raise SystemExit(f"{source} not found: record it with make test-update in {main}")
    shutil.rmtree(target, ignore_errors=True)
    shutil.copytree(source, target)


def copy_analysis(root, main):
    source, target = main.parent / "analysis", root / "analysis"
    if target.exists():
        print(f"{target} is already there, left as it is")
        return
    if not source.is_dir():
        raise SystemExit(f"{source} not found")
    if list(source.rglob("*.lock")):
        raise SystemExit(f"the Ghidra project in {source} is open: close it first")
    shutil.copytree(source, target)


def build(root):
    python = root / ".venv" / "bin" / "python"
    if not python.exists():
        subprocess.run([sys.executable, "-m", "venv", str(root / ".venv")], check=True)
    subprocess.run([str(python), "-m", "pip", "install", "-q", "--disable-pip-version-check",
                    "-r", str(root / "requirements.txt")], check=True)
    subprocess.run(["make", "-s", "-C", str(root)], check=True)


def main():
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    p.add_argument("--analysis", action="store_true", help="copy the Ghidra project too")
    args = p.parse_args()
    checkout = main_checkout(ROOT)
    if checkout == ROOT:
        raise SystemExit("this is the main checkout: nothing to set up")
    link_dump(ROOT, find_dump(checkout))
    copy_reference(ROOT, checkout)
    if args.analysis:
        copy_analysis(ROOT, checkout)
    build(ROOT)
    print(f"{ROOT} is ready: make test")


if __name__ == "__main__":
    main()
