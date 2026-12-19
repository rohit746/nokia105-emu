"""The scenarios and builds of tools/tracks.py, kept for runs whose inputs are
the same.

Each cache entry is keyed by a digest of every input it depends on, and kept
in git's common directory, which all worktrees share and no commit holds. The
keys name nothing of the firmware, and the entries hold only addresses, sizes,
counts and Stats.java lines. When any input can't be told, or TRACKS_CACHE=0,
nothing is kept or reused. Whatever can't be read back is run or built again.
"""
import collections
import concurrent.futures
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
import ledger  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
VERSION = 1                 # of what an entry holds
KEEP = 8                    # entries per kind, the newest

# tools and Ghidra scripts read when building a program other than main
BOOT_TOOLS = ("tools/buildcache.py", "tools/headless.py", "tools/ledger.py", "tools/segments.py", "tools/tracks.py",
              "tools/ghidra/Build.java", "tools/ghidra/Returns.java", "tools/ghidra/Session.java", "tools/ghidra/Stats.java")


def folder():
    return headless.lock_path().parent / "tracks-cache"


class Digest:
    def __init__(self, label=f"tracks cache {VERSION}"):
        self.sha = hashlib.sha256(f"{label}\0".encode())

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


def emulator_files(root=ROOT):
    """What the scenarios and progress runs execute of this repository."""
    found = [*root.glob("*.py"), *root.glob("*.c"), *root.glob("lib*.dylib"), *root.glob("lib*.so"),
             *(root / "third_party").glob("*.h")]
    for rel in ("requirements.txt", "tests/regress.py", "tools/buildcache.py", "tools/coverage.py",
                "tools/headless.py", "tools/ledger.py", "tools/progress.py", "tools/segments.py"):
        path = root / rel
        if path.is_file():
            found.append(path)
    return found


def unicorn_version():
    """The version of Unicorn that will run the scenarios, or None."""
    try:
        import unicorn
        return repr(unicorn.uc_version())
    except Exception:
        return None


def capstone_version():
    """The version of Capstone that decodes instructions, or None."""
    try:
        import capstone
        return str(capstone.__version__)
    except Exception:
        return None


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


def _sha256_file(path):
    with open(path, "rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


def ghidra_files(home, pool=None):
    """What says which Ghidra runs: the bytes of every file of it and of the
    extensions in the user's settings (each system has its place)."""
    paths = files_in(home)
    if pool is not None and len(paths) > 16:
        digests = list(pool.map(_sha256_file, paths))
    elif len(paths) > 16:
        with concurrent.futures.ThreadPoolExecutor(max_workers=min(8, os.cpu_count() or 4)) as local:
            digests = list(local.map(_sha256_file, paths))
    else:
        digests = [_sha256_file(path) for path in paths]
    found = [(f"file/{path.relative_to(home).as_posix()}", digest) for path, digest in zip(paths, digests)]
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


def ghidra_env(home):
    """(ghidra_files(home), java(home)): computed once and shared across keys."""
    with concurrent.futures.ThreadPoolExecutor(max_workers=min(8, os.cpu_count() or 4)) as pool:
        runtime = pool.submit(java, home)
        files = ghidra_files(home, pool=pool)
        return files, runtime.result()


def _add_env(d, home, env):
    files, runtime = env if env is not None else ghidra_env(home)
    for name, data in files:
        d.add(f"ghidra/{name}", data)
    cs = capstone_version()
    if runtime is None or cs is None:
        return False
    d.add("java", runtime)
    d.add("capstone", cs)
    d.add("python", sys.version)
    return True


def _program_repr(program):
    return repr((program.name, [(s.name, s.address, s.flags, hashlib.sha256(s.data).hexdigest())
                                for s in program.parts], program.shared, program.blank))


def key(programs, blocks, reads, calls, dump, symbols, home, root=ROOT, env=None):
    """The digest of every input of the builds of these programs, or None when
    one of them can't be told."""
    d = Digest()
    dump = Path(dump).resolve()
    d.files("dump", dump, [p for p in dump.rglob("*") if p.is_file()])
    for program in programs:
        d.add("program", _program_repr(program))
    d.files("symbols", symbols, list(Path(symbols).glob("*.csv")))
    d.files("tools", root, tool_files(root))
    d.add("blocks", repr(sorted((name, sorted(found)) for name, found in blocks.items())))
    d.add("reads", repr(sorted(reads)))
    d.add("calls", repr(sorted(calls.items() if hasattr(calls, "items") else calls)))
    if not _add_env(d, home, env):
        return None
    return d.sha.hexdigest()


def _in_program(program, name, address):
    parts = program.parts if name == program.name else [
        s for s in program.parts if program.name == ledger.MAIN or s.name in program.shared
    ] if name == ledger.MAIN else []
    return any(s.address <= address < s.address + len(s.data) for s in parts)


def program_key(program, blocks, reads, calls, dump, symbols, home, root=ROOT, env=None):
    """The digest of every input of one program's build, or None when one of
    them can't be told. For boot programs, changes that only affect main
    (gaps.py, indirect.py, Grow.java, main-only symbols or reads) leave this
    key unchanged."""
    if program.name == ledger.MAIN:
        return key([program], blocks, reads, calls, dump, symbols, home, root, env=env)
    d = Digest(f"program cache {VERSION}")
    d.add("program", _program_repr(program))
    try:
        rows = [row for row in ledger.load(Path(symbols)) if _in_program(program, row.program, row.key[1])]
        d.add("symbols", repr(sorted(rows)))
        mine = {row.address for row in rows}
        d.add("noreturn", repr([mark for mark in ledger.load_noreturn(ledger.load(Path(symbols)), Path(symbols))
                                if mark.address in mine]))
    except SystemExit:
        d.files("symbols", Path(symbols), list(Path(symbols).glob("*.csv")))
    tools = [root / rel for rel in BOOT_TOOLS if (root / rel).is_file()]
    d.files("tools", root, tools)
    seeds = [block for name in dict.fromkeys((program.name, ledger.MAIN)) for block in blocks.get(name, ())
             if _in_program(program, name, block[0])]
    d.add("blocks", repr(sorted(seeds)))
    ran = sorted({(site, thumb, target, to_thumb) for name, site, thumb, to, target, to_thumb in calls
                  if name == to and _in_program(program, name, site) and _in_program(program, name, target)})
    d.add("calls", repr(ran))
    if not _add_env(d, home, env):
        return None
    return d.sha.hexdigest()


def runs_key(dump, root=ROOT):
    """The digest of every input of coverage.runs() and progress.measure_all(),
    or None when one of them can't be told."""
    uc, cs = unicorn_version(), capstone_version()
    if uc is None or cs is None:
        return None
    d = Digest(f"runs cache {VERSION}")
    dump = Path(dump).resolve()
    d.files("dump", dump, [p for p in dump.rglob("*") if p.is_file()])
    d.files("emu", root, emulator_files(root))
    d.add("unicorn", uc)
    d.add("capstone", cs)
    d.add("python", sys.version)
    return d.sha.hexdigest()


def enabled():
    return os.environ.get("TRACKS_CACHE", "1") != "0"


def checksum(payload):
    """Of what an entry keeps: an entry changed since is not used."""
    return hashlib.sha256(json.dumps(payload, sort_keys=True).encode()).hexdigest()


def _prune(where, pattern, keep=KEEP):
    for old in sorted(where.glob(pattern), key=lambda p: p.stat().st_mtime, reverse=True)[keep:]:
        old.unlink(missing_ok=True)


def _write_entry(where, filename, entry, pattern, keep=KEEP):
    where.mkdir(exist_ok=True)
    part = where / f"{filename}.{os.getpid()}.part"
    part.write_text(json.dumps(entry))
    part.replace(where / filename)
    _prune(where, pattern, keep)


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


def save(name, stats, builds, where=None):
    """Keep what the builds said; builds: program -> how many it took."""
    if not enabled():
        return
    try:
        where = where or folder()
        entry = dict(version=VERSION, key=name, made=time.strftime("%Y-%m-%dT%H:%M:%S"),
                     builds=builds, stats=stats, sha256=checksum(stats))
        where.mkdir(exist_ok=True)
        part = where / f"{name}.{os.getpid()}.part"
        part.write_text(json.dumps(entry))
        part.replace(where / f"{name}.json")
        # prune only whole-run entries (not runs-* or prog-*)
        whole = [p for p in where.glob("*.json") if not p.name.startswith(("runs-", "prog-"))]
        for old in sorted(whole, key=lambda p: p.stat().st_mtime, reverse=True)[KEEP:]:
            old.unlink(missing_ok=True)
    except OSError as e:
        print(f"the builds are not kept (tools/buildcache.py): {e}", file=sys.stderr)


def load_program(program_name, name, where=None):
    """The text of Stats.java for one program, kept under that key, or None."""
    path = (where or folder()) / f"prog-{program_name}-{name}.json"
    if not enabled():
        return None
    try:
        entry = json.loads(path.read_text())
        if (entry["version"] != VERSION or entry["key"] != name or entry["program"] != program_name
                or entry["sha256"] != checksum(entry["stats"])):
            return None
        os.utime(path)
        return str(entry["stats"])
    except (OSError, ValueError, KeyError, TypeError, AttributeError):
        return None


def save_program(program_name, name, text, builds, where=None):
    """Keep what the builds of one program said."""
    if not enabled():
        return
    try:
        where = where or folder()
        entry = dict(version=VERSION, program=program_name, key=name, made=time.strftime("%Y-%m-%dT%H:%M:%S"),
                     builds=builds, stats=text, sha256=checksum(text))
        _write_entry(where, f"prog-{program_name}-{name}.json", entry, f"prog-{program_name}-*.json")
    except OSError as e:
        print(f"the build of {program_name} is not kept (tools/buildcache.py): {e}", file=sys.stderr)


def load_runs(name, where=None):
    """(blocks, reads, calls, progress_data) kept under runs_key, or None."""
    path = (where or folder()) / f"runs-{name}.json"
    if not enabled():
        return None
    try:
        entry = json.loads(path.read_text())
        payload = entry["payload"]
        if entry["version"] != VERSION or entry["key"] != name or entry["sha256"] != checksum(payload):
            return None
        os.utime(path)
        blocks = {prog: [tuple(b) for b in found] for prog, found in payload["blocks"].items()}
        reads = [tuple(r) for r in payload["reads"]]
        calls = collections.Counter({tuple(c[:6]): c[6] for c in payload["calls"]})
        return blocks, reads, calls, payload.get("progress")
    except (OSError, ValueError, KeyError, TypeError, AttributeError):
        return None


def save_runs(name, blocks, reads, calls, progress_data=None, where=None):
    """Keep what coverage.runs() (and optionally progress.measure_all()) returned."""
    if not enabled():
        return
    try:
        where = where or folder()
        payload = dict(blocks={prog: [list(b) for b in found] for prog, found in sorted(blocks.items())},
                       reads=[list(r) for r in reads],
                       calls=[[fp, site, ft, tp, target, tt, n]
                              for (fp, site, ft, tp, target, tt), n in sorted(calls.items())])
        if progress_data is not None:
            payload["progress"] = progress_data
        entry = dict(version=VERSION, key=name, made=time.strftime("%Y-%m-%dT%H:%M:%S"),
                     payload=payload, sha256=checksum(payload))
        _write_entry(where, f"runs-{name}.json", entry, "runs-*.json")
    except OSError as e:
        print(f"the scenarios are not kept (tools/buildcache.py): {e}", file=sys.stderr)
