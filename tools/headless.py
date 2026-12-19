#!/usr/bin/env python3
"""Running Ghidra without its window, for the tools that use it, one at a time.

usage: python3 tools/headless.py locked COMMAND...
           run a command while holding the lock (make rebuild)

Ghidra runs only while a lock is held that all worktrees of this repository
share: a file in git's common directory. A run waits, saying who holds it,
until the other ends. The processes that run Ghidra hold it too, and the system
frees it when the last of them ends, however it ends: a crash leaves no lock,
and no Ghidra runs unlocked.

GHIDRA_LOG=FILE (outside the repository) keeps Ghidra's output there, each
line with the seconds since its start, and how long each step took.
"""
import contextlib
import datetime
import fcntl
import os
import re
import shlex
import signal
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SCRIPTS = Path(__file__).resolve().parent / "ghidra"
GHIDRA_VERSION = "12.1.4"
HOLDER = "NOKIA_GHIDRA_LOCK"    # the descriptor of the held lock, for the processes this one starts
_held = 0                       # how deep this process is in lock(), in all its threads
_fd = None                      # the descriptor through which it holds the lock
_depth = threading.Lock()


def ghidra_home():
    home = Path(os.environ.get("GHIDRA_HOME", ""))
    properties = home / "Ghidra" / "application.properties"
    if not properties.is_file() or f"application.version={GHIDRA_VERSION}\n" not in properties.read_text():
        raise SystemExit(f"set GHIDRA_HOME to the directory of Ghidra {GHIDRA_VERSION}:"
                         " another version may convert the project")
    return home


def heap():
    """The most memory a Ghidra's Java takes for its heap: analyzeHeadless's
    GHIDRA_HEADLESS_MAXMEM or GHIDRA_MAXMEM, else its 2 GB."""
    text = os.environ.get("GHIDRA_HEADLESS_MAXMEM") or os.environ.get("GHIDRA_MAXMEM") or "2G"
    m = re.fullmatch(r"(\d+)([kKmMgGtT]?)", text.strip())
    if not m:
        raise SystemExit(f"can't read the heap {text!r}: say it as Java does, as in 2G")
    return int(m[1]) << {"": 0, "k": 10, "m": 20, "g": 30, "t": 40}[m[2].lower()]


def ghidra_env():
    """Environment for analyzeHeadless: throughput-oriented JVM defaults
    (ParallelGC with a large young generation and single-threaded Ghidra
    analysis pools so parallel builds do not contend on CachingPool or CPU
    cores) unless the caller already chose a GC."""
    env = os.environ.copy()
    existing = f"{env.get('GHIDRA_JAVA_OPTIONS', '')} {env.get('GHIDRA_HEADLESS_JAVA_OPTIONS', '')}"
    if "GC" in existing:
        return env
    xms_mb = min(512, max(64, heap() >> 20))
    defaults = (f"-XX:+UseParallelGC -Xms{xms_mb}m -XX:NewRatio=1 "
                f"-XX:ParallelGCThreads=2 -XX:CICompilerCount=2 -Dcpu.core.override=1")
    extra = env.get("GHIDRA_HEADLESS_JAVA_OPTIONS", "").strip()
    env["GHIDRA_HEADLESS_JAVA_OPTIONS"] = f"{defaults} {extra}".strip()
    return env


# the lock

def lock_path(root=ROOT):
    """The file all worktrees of the repository lock: in git's common
    directory, or in the checkout if it is none."""
    done = subprocess.run(["git", "-C", str(root), "rev-parse", "--path-format=absolute", "--git-common-dir"],
                          capture_output=True)
    found = done.stdout.removesuffix(b"\n")
    return (Path(os.fsdecode(found)) if not done.returncode and found else root) / "ghidra.lock"


def holder(path):
    """Who wrote the lock file last: the one that holds it, if any does."""
    try:
        pid, since, where, command = path.read_text().rstrip("\n").split("\t")
    except (OSError, ValueError):
        return "another run"
    return f"{command} (PID {pid}, in {where}, since {since})"


def inherited(path):
    """The descriptor of the lock that the process which started this one
    handed down (HOLDER, open here as in it), or None."""
    text = os.environ.get(HOLDER, "")
    if not text.isdigit():
        return None
    fd = int(text)
    try:
        mine, there = os.fstat(fd), os.stat(path)
        if (mine.st_dev, mine.st_ino) != (there.st_dev, there.st_ino):
            return None
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)     # held through it already, or now
    except OSError:
        return None
    return fd


def handed_down():
    """pass_fds for a process that runs Ghidra while the lock is held: it
    holds the lock as long as it runs, even after this process ended."""
    return () if _fd is None else (_fd,)


@contextlib.contextmanager
def lock(path=None, say=sys.stderr):
    """Hold the lock, waiting while another process holds it. The processes
    started with handed_down() hold it too: the system frees it when the
    last of them ends, however it ends."""
    global _held, _fd
    path = path or lock_path()
    with _depth:
        inside = _held > 0
        if inside:
            _held += 1
    fd = None if inside else inherited(path)
    if inside or fd is not None:
        with _depth:
            if not inside:
                _held, _fd = _held + 1, fd
        try:
            yield
        finally:
            with _depth:
                _held -= 1
                if not _held:
                    _fd = None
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
        before, os.environ[HOLDER] = os.environ.get(HOLDER), str(fd)
        with _depth:
            _held, _fd = _held + 1, fd
        try:
            yield
        finally:
            with _depth:
                _held, _fd = _held - 1, None
            if before is None:
                os.environ.pop(HOLDER, None)
            else:
                os.environ[HOLDER] = before
            os.ftruncate(fd, 0)
    finally:
        os.close(fd)        # frees the lock, unless a process it was handed down to still runs


# the log

def repository():
    """Every checkout of the repository, and git's own directory."""
    done = subprocess.run(["git", "-C", str(ROOT), "worktree", "list", "--porcelain", "-z"], capture_output=True)
    if done.returncode:
        raise SystemExit("GHIDRA_LOG: can't list the worktrees, to keep the log out of them: " +
                         done.stderr.decode(errors="replace").strip())
    trees = [Path(os.fsdecode(field[9:])) for field in done.stdout.split(b"\0") if field.startswith(b"worktree ")]
    return {p.resolve() for p in [ROOT, *trees, lock_path(ROOT).parent]}


def log_file():
    """GHIDRA_LOG, which must be outside the repository, or None."""
    name = os.environ.get("GHIDRA_LOG")
    if not name:
        return None
    path = Path(name).expanduser().resolve()
    if any(path == folder or folder in path.parents for folder in repository()):
        raise SystemExit("GHIDRA_LOG must be outside the repository and its worktrees: Ghidra's output names the"
                         " firmware's code")
    return path


def check_log():
    """Stop before the work if GHIDRA_LOG can't be written."""
    path = log_file()
    if path:
        try:
            path.open("a").close()
        except OSError as e:
            raise SystemExit(f"GHIDRA_LOG: {e}")


def note(text):
    """A line in the log, if one is kept."""
    path = log_file()
    if path:
        with path.open("a") as f:
            f.write(f"{datetime.datetime.now():%H:%M:%S} {text}\n")


@contextlib.contextmanager
def step(name):
    """Note in the log how long a step took, when it ends well."""
    start = time.monotonic()
    yield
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
        with subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
                              env=ghidra_env(), pass_fds=handed_down()) as ghidra:
            for line in ghidra.stdout:
                lines.append(line)
                seconds.append(time.monotonic() - start)
        output = "".join(lines)
        unlogged = path and write_log(path, shlex.join(map(str, args)), lines, seconds, start, ghidra.returncode)
    if ghidra.returncode or not answer.exists() or (write and "REPORT: Save succeeded" not in output):
        raise SystemExit(output[-2000:] + "\nGhidra failed" + (f" ({unlogged})" if unlogged else ""))
    if unlogged:
        raise SystemExit(unlogged)


def write_log(path, title, lines, seconds, start, code):
    """Add Ghidra's output to the log; what went wrong, if it couldn't."""
    try:
        with path.open("a") as f:
            f.write(f"{datetime.datetime.now():%H:%M:%S} ghidra {title}\n")
            f.writelines(f"{t:8.2f} {line}" for t, line in zip(seconds, lines))
            f.write(f"{datetime.datetime.now():%H:%M:%S} ghidra took {time.monotonic() - start:.1f} s, ended {code}\n")
    except OSError as e:
        return f"GHIDRA_LOG: {e}"
    return None


class Session:
    """One Ghidra for a program and the steps that follow its analysis:
    tools/ghidra/Session.java runs the scripts asked of it there. args are
    those of analyzeHeadless to import the program; answer is the file a
    script of the import writes. Use it in a with block: it ends Ghidra when
    the block ends, and stops it if the block failed."""
    POLL = 0.01
    live = set()            # the sessions that run, which stop_all() ends
    stopping = False        # and then no more start
    starting = threading.Lock()

    def __init__(self, project, *args, answer, write=False):
        home = ghidra_home()
        self.answer, self.write, self.n, self.args = answer, write, 0, args
        with contextlib.ExitStack() as stack:
            stack.enter_context(lock())
            with Session.starting:
                if Session.stopping:
                    raise SystemExit("Ghidra was stopped")
                self.begin(stack, home, project)
                Session.live.add(self)
            self.stack = stack.pop_all()

    @classmethod
    def stop_all(cls):
        """End every session, and start none until stopping is False again:
        for sessions in threads, when one failed."""
        with cls.starting:
            cls.stopping = True
            live = list(cls.live)
        for session in live:
            session.stop()

    def begin(self, stack, home, project):
        args, write = self.args, self.write
        tmp = Path(stack.enter_context(tempfile.TemporaryDirectory()))
        folder, self.requests = tmp / "project", tmp / "requests"
        folder.symlink_to(project.parent.resolve())     # Ghidra refuses a path through a hidden directory
        self.requests.mkdir()
        self.lines, self.seconds, self.start, self.adding = [], [], time.monotonic(), threading.Lock()
        # a process group of its own, which stop() ends with the Java that analyzeHeadless starts
        self.ghidra = subprocess.Popen([home / "support" / "analyzeHeadless", folder, project.stem, *args,
                                        *([] if write else ["-readOnly"]), "-scriptPath", SCRIPTS,
                                        "-postScript", "Session.java", self.requests, str(os.getpid())],
                                       stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, start_new_session=True,
                                       env=ghidra_env(), pass_fds=handed_down())
        self.reader = threading.Thread(target=self.read, daemon=True)
        self.reader.start()

    def read(self):
        for line in self.ghidra.stdout:
            self.add(line)

    def add(self, line):
        with self.adding:
            self.lines.append(line)
            self.seconds.append(time.monotonic() - self.start)

    def ask(self, *lines):
        part = self.requests / f"{self.n}.part"
        part.write_text("".join(f"{line}\n" for line in lines))
        part.rename(self.requests / f"{self.n}.request")
        self.n += 1
        return self.requests / f"{self.n - 1}.done"

    def run(self, script, *args, answer):
        """Run one of tools/ghidra/ on the program; it has to write answer."""
        done, start = self.ask(script, *args), time.monotonic()
        while not done.exists():
            if self.ghidra.poll() is not None:
                self.fail(f"Ghidra ended before {script} did")
            time.sleep(self.POLL)
        self.add(f"[{script} {' '.join(map(str, args))}: {time.monotonic() - start:.1f} s]\n")
        if not self.answer.exists():
            self.fail("the import's script failed")
        if done.read_text() != "ok\n" or not answer.exists():
            self.fail(done.read_text())

    def output(self):
        self.reader.join(5)
        return "".join(line for line in self.lines if not line.startswith("["))

    def fail(self, why):
        self.stop()
        raise SystemExit(self.output()[-2000:] + "\n" + why + "\nGhidra failed")

    def stop(self):
        if self.ghidra.poll() is None:
            with contextlib.suppress(ProcessLookupError):
                os.killpg(self.ghidra.pid, signal.SIGTERM)
        self.ghidra.wait()

    def close(self):
        try:
            self.ask("end")
            code = self.ghidra.wait()
        except BaseException:
            self.stop()
            raise
        output = self.output()
        if code or not self.answer.exists() or (self.write and "REPORT: Save succeeded" not in output):
            raise SystemExit(output[-2000:] + "\nGhidra failed")

    def __enter__(self):
        return self

    def __exit__(self, kind, *_):
        try:
            if kind:
                self.stop()
            else:
                self.close()
        finally:
            try:
                self.reader.join(5)
                self.ghidra.stdout.close()
                path = log_file()
                unlogged = path and write_log(path, shlex.join(map(str, self.args)), self.lines, self.seconds,
                                              self.start, self.ghidra.returncode)
            finally:
                Session.live.discard(self)
                self.stack.close()
        if unlogged:        # after the session's own error, if any
            raise SystemExit(unlogged)


def main():
    if len(sys.argv) < 3 or sys.argv[1] != "locked":
        raise SystemExit("usage: python3 tools/headless.py locked COMMAND...")
    with lock():
        sys.exit(subprocess.run(sys.argv[2:], pass_fds=handed_down()).returncode)


if __name__ == "__main__":
    main()
