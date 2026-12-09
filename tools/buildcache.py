"""The builds of tools/tracks.py, kept for a run whose inputs are all the same.

A key is a digest of everything a build reads: the dump, the programs cut out
of it, the ledger, the tools and Ghidra scripts, the scenarios' blocks, reads
and calls, Ghidra's version and extensions, the JDK it runs and Python. When
one of them can't be told, or TRACKS_CACHE=0, nothing is kept or reused. What two agreeing
builds said of each program (tools/ghidra/Stats.java: addresses and counts) is
kept under that key, in git's common directory, which all worktrees share and
no commit holds. The key names nothing of the firmware, but stays on this
machine with the rest. Whatever can't be read back is built again.
"""
import hashlib
import json
import os
import shutil
import subprocess
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import headless  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
VERSION = 1                 # of what an entry holds
KEEP = 8                    # entries, the newest


def folder():
    return headless.lock_path().parent / "tracks-cache"


class Digest:
    def __init__(self):
        self.sha = hashlib.sha256(f"tracks cache {VERSION}\0".encode())

    def add(self, name, data):
        """A named part of the input; data is bytes or text."""
        data = data if isinstance(data, bytes) else str(data).encode()
        self.sha.update(f"{name}\0{len(data)}\0".encode() + data)

    def files(self, name, base, paths):
        for path in sorted(paths):
            self.add(f"{name}/{path.relative_to(base).as_posix()}", path.read_bytes())


def tool_files(root=ROOT):
    """What the build runs of this repository: the tools and Ghidra scripts."""
    tools = root / "tools"
    return [*tools.rglob("*.py"), *(tools / "ghidra").glob("*.java")]


def files_in(top):
    """Every file under top, through symbolic links too, but not a link back
    to a folder it is in; not Finder's dotfiles. A folder that can't be read
    raises OSError: no key, then."""
    found = []

    def walk(folder, above):
        real = os.path.realpath(folder)
        if real in above:
            return
        with os.scandir(folder) as entries:
            for entry in sorted(entries, key=lambda e: e.name):
                if entry.is_dir():
                    walk(Path(folder, entry.name), above | {real})
                elif not entry.name.startswith("."):
                    found.append(Path(folder, entry.name))
    walk(top, frozenset())
    return found


def ghidra_files(home):
    """What says which Ghidra runs: the bytes of every file of it (about a
    second for 0.9 GB) and of the extensions in the user's settings (each
    system has its place)."""
    found = [(f"file/{path.relative_to(home).as_posix()}", hashlib.sha256(path.read_bytes()).hexdigest())
             for path in files_in(home)]
    config = Path(os.environ.get("XDG_CONFIG_HOME") or Path.home() / ".config")
    places = []
    for user in (Path.home() / ".ghidra", config / "ghidra", Path.home() / "Library" / "ghidra"):
        places += sorted(user.glob("*/Extensions"))
    for place in places:
        found += [(f"extension/{path}", path.read_bytes()) for path in files_in(place)]
    return found


def java(home):
    """Which Java Ghidra runs, as its launcher (support/launch.sh) finds it: the
    java on the path, else JAVA_HOME's, asks LaunchSupport for the JDK, which
    its release file says. None when that can't be found out."""
    launcher = shutil.which("java") or (os.environ.get("JAVA_HOME") and str(Path(os.environ["JAVA_HOME"]) / "bin" / "java"))
    if not launcher:
        return None
    try:
        found = subprocess.run([launcher, "-cp", str(home / "support" / "LaunchSupport.jar"), "LaunchSupport", str(home),
                                "-jdk_home"], capture_output=True, text=True, timeout=60)
        jdk = found.stdout.strip()
        if found.returncode or not jdk:
            return None
        return f"{jdk}\n{(Path(jdk) / 'release').read_text()}"
    except (OSError, ValueError, subprocess.TimeoutExpired):
        return None


def key(programs, blocks, reads, calls, dump, symbols, home, root=ROOT):
    """The digest of every input of the builds of these programs, or None when
    one of them can't be told."""
    d = Digest()
    dump = Path(dump).resolve()
    d.files("dump", dump, [p for p in dump.rglob("*") if p.is_file()])
    for program in programs:
        d.add("program", repr((program.name, [(s.name, s.address, s.flags, hashlib.sha256(s.data).hexdigest())
                                             for s in program.parts], program.shared, program.blank)))
    d.files("symbols", symbols, list(Path(symbols).glob("*.csv")))
    d.files("tools", root, tool_files(root))
    d.add("blocks", repr(sorted((name, sorted(found)) for name, found in blocks.items())))
    d.add("reads", repr(sorted(reads)))
    d.add("calls", repr(sorted(calls.items() if hasattr(calls, "items") else calls)))
    for name, data in ghidra_files(home):
        d.add(f"ghidra/{name}", data)
    runtime = java(home)
    if runtime is None:
        return None
    d.add("java", runtime)
    d.add("python", sys.version)
    return d.sha.hexdigest()


def enabled():
    return os.environ.get("TRACKS_CACHE", "1") != "0"


def load(name, where=None):
    """program -> the text of Stats.java, kept under that key, or None."""
    path = (where or folder()) / f"{name}.json"
    if not enabled():
        return None
    try:
        entry = json.loads(path.read_text())
        if entry["version"] != VERSION or entry["key"] != name or entry["sha256"] != checksum(entry["stats"]):
            return None
        os.utime(path)      # used: kept longer
        return {program: str(text) for program, text in entry["stats"].items()}
    except (OSError, ValueError, KeyError, TypeError, AttributeError):
        return None


def checksum(stats):
    """Of what an entry keeps: an entry changed since is not used."""
    return hashlib.sha256(json.dumps(stats, sort_keys=True).encode()).hexdigest()


def save(name, stats, builds, where=None):
    """Keep what the builds said; builds: program -> how many it took."""
    if not enabled():
        return
    try:
        where = where or folder()
        where.mkdir(exist_ok=True)
        part = where / f"{name}.{os.getpid()}.part"
        part.write_text(json.dumps(dict(version=VERSION, key=name, made=time.strftime("%Y-%m-%dT%H:%M:%S"),
                                        builds=builds, stats=stats, sha256=checksum(stats))))
        part.replace(where / f"{name}.json")
        for old in sorted(where.glob("*.json"), key=lambda p: p.stat().st_mtime, reverse=True)[KEEP:]:
            old.unlink(missing_ok=True)
    except OSError as e:
        print(f"the builds are not kept (tools/buildcache.py): {e}", file=sys.stderr)
