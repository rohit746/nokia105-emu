"""Running Ghidra without its window, for the tools that use it."""
import os
import subprocess
import tempfile
from pathlib import Path

SCRIPTS = Path(__file__).resolve().parent / "ghidra"
GHIDRA_VERSION = "12.1.4"


def ghidra_home():
    home = Path(os.environ.get("GHIDRA_HOME", ""))
    properties = home / "Ghidra" / "application.properties"
    if not properties.is_file() or f"application.version={GHIDRA_VERSION}\n" not in properties.read_text():
        raise SystemExit(f"set GHIDRA_HOME to the directory of Ghidra {GHIDRA_VERSION}:"
                         " another version may convert the project")
    return home


def run(project, *args, answer, write=False):
    """Run Ghidra on a project, its .gpr. Ghidra ends well even when a script
    of ours failed, so the script has to write the file answer."""
    home = ghidra_home()
    with tempfile.TemporaryDirectory() as tmp:
        # Ghidra refuses a path through a hidden directory, as T3's worktrees have
        folder = Path(tmp) / "project"
        folder.symlink_to(project.parent.resolve())
        done = subprocess.run([home / "support" / "analyzeHeadless", folder, project.stem, *args,
                               *([] if write else ["-readOnly"]), "-scriptPath", SCRIPTS],
                              stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    if done.returncode or not answer.exists() or (write and "REPORT: Save succeeded" not in done.stdout):
        raise SystemExit(done.stdout[-2000:] + "\nGhidra failed")
