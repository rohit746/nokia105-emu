#!/usr/bin/env python3
"""Running Ghidra without its window, for the tools that use it, one at a time.

usage: python3 tools/headless.py locked COMMAND...
           run a command while holding the lock (make rebuild)

Ghidra runs only while a lock is held that all worktrees of this repository
share: a file in git's common directory. A run waits, saying who holds it,
until the other ends. The system frees the lock when the process that holds it
ends, however it ends, so no lock is left behind by a crash.

GHIDRA_LOG=FILE (outside the repository) keeps Ghidra's output there, each
line with the seconds since its start, and how long each step took.
"""
import contextlib
import datetime
import fcntl
import os
import shlex
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SCRIPTS = Path(__file__).resolve().parent / "ghidra"
GHIDRA_VERSION = "12.1.4"
HOLDER = "NOKIA_GHIDRA_LOCK"    # the process that holds the lock, for those it starts
_held = 0                       # how deep this process is in lock()


def ghidra_home():
    home = Path(os.environ.get("GHIDRA_HOME", ""))
    properties = home / "Ghidra" / "application.properties"
    if not properties.is_file() or f"application.version={GHIDRA_VERSION}\n" not in properties.read_text():
        raise SystemExit(f"set GHIDRA_HOME to the directory of Ghidra {GHIDRA_VERSION}:"
                         " another version may convert the project")
    return home


# the lock

def lock_path(root=ROOT):
    """The file all worktrees of the repository lock: in git's common
    directory, or in the checkout if it is none."""
    done = subprocess.run(["git", "-C", str(root), "rev-parse", "--path-format=absolute", "--git-common-dir"],
                          capture_output=True, text=True)
    common = Path(done.stdout.strip()) if not done.returncode and done.stdout.strip() else root
    return common / "ghidra.lock"


def holder(path):
    """Who wrote the lock file last: the one that holds it, if any does."""
    try:
        pid, since, where, command = path.read_text().rstrip("\n").split("\t")
    except (OSError, ValueError):
        return "another run"
    return f"{command} (PID {pid}, in {where}, since {since})"


def held_by_parent(path):
    """Whether a process that started this one holds the lock: it said so
    in the environment, wrote the file and holds it still."""
    pid = os.environ.get(HOLDER)
    if not pid or not path.exists() or path.read_text().partition("\t")[0] != pid:
        return False
    fd = os.open(path, os.O_RDWR)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        return True
    finally:
        os.close(fd)        # frees it if this took it
    return False


@contextlib.contextmanager
def lock(path=None, say=sys.stderr):
    """Hold the lock, waiting while another process holds it. It is freed
    when the block ends, and by the system when the process ends."""
    global _held
    path = path or lock_path()
    if _held or held_by_parent(path):
        _held += 1
        try:
            yield
        finally:
            _held -= 1
        return
    fd = os.open(path, os.O_RDWR | os.O_CREAT, 0o644)
    try:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            print(f"waiting for the Ghidra lock ({path}): {holder(path)} runs Ghidra", file=say, flush=True)
            fcntl.flock(fd, fcntl.LOCK_EX)
            print("got the Ghidra lock", file=say, flush=True)
        since = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        command = " ".join(Path(sys.argv[0]).name if i == 0 else a for i, a in enumerate(sys.argv)) or "python"
        os.ftruncate(fd, 0)
        os.pwrite(fd, f"{os.getpid()}\t{since}\t{Path.cwd()}\t{command}\n".encode(), 0)
        before, os.environ[HOLDER] = os.environ.get(HOLDER), str(os.getpid())
        _held = 1
        try:
            yield
        finally:
            _held = 0
            if before is None:
                os.environ.pop(HOLDER, None)
            else:
                os.environ[HOLDER] = before
            os.ftruncate(fd, 0)
    finally:
        os.close(fd)        # frees the lock


# the log

def log_file():
    """GHIDRA_LOG, which must be outside the repository, or None."""
    name = os.environ.get("GHIDRA_LOG")
    if not name:
        return None
    path = Path(name).expanduser().resolve()
    if path == ROOT or ROOT in path.parents:
        raise SystemExit("GHIDRA_LOG must be outside the repository: Ghidra's output names the firmware's code")
    return path


def note(text):
    """A line in the log, if one is kept."""
    path = log_file()
    if path:
        with path.open("a") as f:
            f.write(f"{datetime.datetime.now():%H:%M:%S} {text}\n")


@contextlib.contextmanager
def step(name):
    """Note in the log how long a step took."""
    start = time.monotonic()
    try:
        yield
    finally:
        note(f"step {name}: {time.monotonic() - start:.1f} s")


def run(project, *args, answer, write=False):
    """Run Ghidra on a project, its .gpr. Ghidra ends well even when a script
    of ours failed, so the script has to write the file answer."""
    home = ghidra_home()
    path = log_file()
    with lock(), tempfile.TemporaryDirectory() as tmp:
        # Ghidra refuses a path through a hidden directory, as T3's worktrees have
        folder = Path(tmp) / "project"
        folder.symlink_to(project.parent.resolve())
        command = [home / "support" / "analyzeHeadless", folder, project.stem, *args,
                   *([] if write else ["-readOnly"]), "-scriptPath", SCRIPTS]
        start, lines, seconds = time.monotonic(), [], []
        with subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True) as ghidra:
            for line in ghidra.stdout:
                lines.append(line)
                seconds.append(time.monotonic() - start)
        output = "".join(lines)
        if path:
            with path.open("a") as f:
                f.write(f"{datetime.datetime.now():%H:%M:%S} ghidra {shlex.join(map(str, args))}\n")
                f.writelines(f"{t:8.2f} {line}" for t, line in zip(seconds, lines))
                f.write(f"{datetime.datetime.now():%H:%M:%S} ghidra took {time.monotonic() - start:.1f} s,"
                        f" ended {ghidra.returncode}\n")
    if ghidra.returncode or not answer.exists() or (write and "REPORT: Save succeeded" not in output):
        raise SystemExit(output[-2000:] + "\nGhidra failed")


def main():
    if len(sys.argv) < 3 or sys.argv[1] != "locked":
        raise SystemExit("usage: python3 tools/headless.py locked COMMAND...")
    with lock():
        sys.exit(subprocess.run(sys.argv[2:]).returncode)


if __name__ == "__main__":
    main()
