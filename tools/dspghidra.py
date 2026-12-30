#!/usr/bin/env python3
"""The DSP's program in Ghidra: makes the processor module of the TeakLite, installs it, and imports the
program into a Ghidra project of its own (docs/DSP-CODE.md, "In Ghidra").

usage: .venv/bin/python -I tools/dspghidra.py install [SETTINGS]    the module, for Ghidra's window too
       .venv/bin/python -I tools/dspghidra.py import [IMAGE.bin]    the project out/dsp/dsp.gpr
       .venv/bin/python -I tools/dspghidra.py decompile OUT.c       all functions of that project
       .venv/bin/python -I tools/dspghidra.py check [IMAGE.bin]     Ghidra's reading against tools/dspdis.py
       .venv/bin/python -I tools/dspghidra.py words                 the same for every first word; needs no dump

install puts the module among the extensions in Ghidra's settings folder, never into Ghidra's own:
without SETTINGS into yours, so that the window has it from its next start. The other commands use a
settings folder of their own in out/dsp/, so they need no install. GHIDRA_HOME has to be set. The
project and what check writes is firmware: both stay in out/, which git ignores.
"""
import argparse
import collections
import contextlib
import getpass
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path[:0] = [str(ROOT), str(ROOT / "tools")]
import dspdis  # noqa: E402
import headless  # noqa: E402
import teak  # noqa: E402
import teaksleigh  # noqa: E402

PARTS = ROOT / "tools" / "teaklite"
OUT = ROOT / "out" / "dsp"
NAME = "TeakLite"
LANGUAGE = "TeakLite:LE:16:default"
WIDE = "TeakLite:LE:16:wide"        # with accumulators of 40 bits, only for tools/teak_effects.py
WORDS_AT = 0x1000                   # where tools/ghidra/TeakWords.java has them
VERSION = headless.GHIDRA_VERSION
PROPERTIES = f"""name={NAME}
description=CEVA TeakLite, made by tools/dspghidra.py from the tables in docs/
author=
createdOn=
version={VERSION}
"""


def extensions(settings):
    """Where Ghidra looks for extensions when its settings are in this folder (ApplicationUtilities)."""
    settings, user = settings.resolve(), "" if settings.resolve().is_relative_to(Path.home()) else f"{getpass.getuser()}-"
    return settings / f"{user}ghidra" / f"ghidra_{VERSION}_PUBLIC" / "Extensions"


def own_extensions():
    """The same for the settings folder that the window of Ghidra uses."""
    if os.environ.get("XDG_CONFIG_HOME"):
        return extensions(Path(os.environ["XDG_CONFIG_HOME"]))
    return Path.home() / ("Library" if sys.platform == "darwin" else ".config") / "ghidra" / f"ghidra_{VERSION}_PUBLIC" / "Extensions"


def write_module(folder, wide=False):
    """The module, with its specification compiled; for tests also one with accumulators of 40 bits."""
    languages = folder / "data" / "languages"
    languages.mkdir(parents=True)
    (folder / "extension.properties").write_text(PROPERTIES)
    (folder / "Module.manifest").write_text("")
    for part in PARTS.iterdir():
        shutil.copy(part, languages)
    sources = [languages / "teaklite.slaspec"]
    sources[0].write_text(teaksleigh.make())
    if wide:
        sources.append(languages / "wide.slaspec")
        sources[1].write_text(teaksleigh.make(40))
        text = (PARTS / "teaklite.ldefs").read_text()
        for old, new in ((LANGUAGE, WIDE), ("teaklite.sla", "wide.sla"), ('variant="default"', 'variant="wide"')):
            assert old in text
            text = text.replace(old, new)
        (languages / "wide.ldefs").write_text(text)
    compilers = [subprocess.Popen([headless.ghidra_home() / "support" / "sleigh", source], stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                  text=True) for source in sources]
    for compiler, source in zip(compilers, sources):
        said = compiler.communicate()[0]
        if compiler.returncode or not source.with_suffix(".sla").exists():
            raise SystemExit(said[-3000:] + "\nthe specification doesn't compile")


def install(folder, wide=False):
    """Puts the module among the extensions, in place of an older one of the same name."""
    target = folder / NAME
    if target.exists() and "tools/dspghidra.py" not in (target / "extension.properties").read_text():
        raise SystemExit(f"{target} is another module: move it away")
    folder.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory() as tmp:
        write_module(Path(tmp) / NAME, wide)
        shutil.rmtree(target, ignore_errors=True)
        shutil.move(Path(tmp) / NAME, target)
    return target


@contextlib.contextmanager
def settings(folder, wide=False):
    """Ghidra with settings of its own and the module as it is now."""
    install(extensions(folder), wide)
    before = os.environ.get("GHIDRA_HEADLESS_JAVA_OPTIONS")
    os.environ["GHIDRA_HEADLESS_JAVA_OPTIONS"] = f"{before or ''} -Dapplication.settingsdir={folder.resolve()}".strip()
    try:
        yield
    finally:
        if before is None:
            del os.environ["GHIDRA_HEADLESS_JAVA_OPTIONS"]
        else:
            os.environ["GHIDRA_HEADLESS_JAVA_OPTIONS"] = before


def run_script(script, *args, answer, wide=False):
    """Runs one of tools/ghidra/ that needs the module but no program."""
    with tempfile.TemporaryDirectory() as tmp:
        blank = Path(tmp) / "blank.bin"
        blank.write_bytes(bytes(16))
        with settings(Path(tmp) / "settings", wide):
            headless.run(Path(tmp) / "blank.gpr", "-import", blank, "-processor", LANGUAGE, "-cspec", "default",
                         "-loader", "BinaryLoader", "-noanalysis", "-postScript", script, *args, answer=answer)


def import_program(words, answer, project=None):
    """Imports the program and follows its code (tools/ghidra/Teak.java). Without a project it is not kept."""
    with tempfile.TemporaryDirectory() as tmp:
        image = Path(tmp) / "dsp.bin"
        image.write_bytes(b"".join(word.to_bytes(2, "little") for word in words))
        where = project or Path(tmp) / "dsp.gpr"
        headless.run(where, "-import", image, "-overwrite", "-processor", LANGUAGE, "-cspec", "default",
                     "-loader", "BinaryLoader", "-loader-blockName", "program", "-noanalysis",
                     "-postScript", "Teak.java", answer, *map(hex, dspdis.VECTORS), answer=answer, write=project is not None)


def plain(text):
    """A text without what the two write in different ways: zeros before a number, a space behind a comma,
    and a distance from r7 of 16 bits, which Ghidra can't write in decimals."""
    text = re.sub(r"(?<=\[r7)([-+])0x([0-9a-f]+)", lambda m: m[1] + str(int(m[2], 16)), text)
    return re.sub(r"\b0x0+(?=[0-9a-f])", "0x", text).replace(", ", ",").rstrip()


def compare(code, lines):
    """What Ghidra and tools/dspdis.py say of the same program: ({what: how many}, differences)."""
    theirs, counts, wrong = {}, {}, []
    for line in lines:
        kind, first, *rest = line.rstrip("\n").split("\t")
        if kind == "count":
            counts[first] = int(rest[0])
        else:
            theirs[int(first, 16)] = rest
    repeats = {at + 1 for at, ins in code.found.items() if ins.name == "rep"}
    ends = {}
    for at, end in code.blocks.items():
        ends[end if end in code.found else end - 1] = at + 2
    same = targets = 0
    wrong += [f"{at:#06x}: only {who}" for who, places in (("Ghidra", theirs.keys() - code.found.keys()),
                                                          ("tools/dspdis.py", code.found.keys() - theirs.keys())) for at in sorted(places)]
    for at in sorted(theirs.keys() & code.found.keys()):
        ins, (length, flow, through, flows, repeated, text) = code.found[at], theirs[at]
        flows = {int(place, 16) for place in flows.split(",")} if flows != "-" else set()
        call = ins.flow == "call" or at in code.pushed
        goes = {ins.target} if ins.flow in ("jump", "call") and ins.target is not None else set()
        goes |= {ends[at]} if at in ends else set()
        returns = code.found[at - 2].values["w"] if at in code.pushed else at + ins.length
        stops = ins.flow in ("jump", "return") and not ins.conditional and not call
        checks = {"text": (plain(text), plain(ins.text)), "length": (int(length), ins.length), "targets": (flows, goes),
                  "call": ("CALL" in flow, call), "return": ("TERMINA" in flow, ins.flow == "return"),
                  "repeat": (repeated == "repeated", at in repeats),
                  "next": (None if through == "-" else int(through, 16), None if stops else returns)}
        bad = [what for what, (one, other) in checks.items() if one != other]
        if bad:
            wrong.append(f"{at:#06x}: another {', '.join(bad)}")
        same += not bad
        targets += len(goes & flows)
    return {"the same": same, "targets": targets, "repeats": len(repeats), "block ends": len(ends),
            "computed": len(code.computed), "pushed": len(code.pushed), **counts}, wrong


def check(image):
    words = dspdis.program(image)
    code = dspdis.Code(words, dspdis.VECTORS, "tl")
    code.fill()
    OUT.mkdir(parents=True, exist_ok=True)
    with settings(OUT / "settings"), tempfile.TemporaryDirectory() as tmp:
        answer = Path(tmp) / "answer"
        import_program(words, answer)
        counts, wrong = compare(code, answer.read_text().splitlines())
    for what, count in counts.items():
        print(f"{count:7,} {what}")
    if wrong:
        raise SystemExit("\n".join([*wrong[:40], f"{len(wrong)} differences"]))


def decompile(out):
    """Writes all functions of the project as the decompiler has them, and says how that went."""
    if not (OUT / "dsp.gpr").exists():
        raise SystemExit("there is no project yet: run import first")
    with settings(OUT / "settings"), tempfile.TemporaryDirectory() as tmp:
        counts = Path(tmp) / "counts"
        headless.run(OUT / "dsp.gpr", "-process", "dsp.bin", "-noanalysis", "-postScript", "TeakDecompile.java", out.resolve(), counts,
                     answer=counts)
        lines = [line.split("\t") for line in counts.read_text().splitlines()]
    warnings = collections.Counter(warning for *_, found in lines for warning in found.split("; ") if warning)
    print(f"{out}: {sum(how == 'ok' for _, how, _ in lines)} of {len(lines)} functions")
    for warning, count in warnings.most_common():
        print(f"{count:5} with the warning: {warning}")
    for at, how, _ in lines:
        if how != "ok":
            print(f"0x{at}: {how}")


def words():
    """Every first word, as Ghidra and as tools/teak.py read it for a TeakLite."""
    with tempfile.TemporaryDirectory() as tmp:
        answer = Path(tmp) / "answer"
        run_script("TeakWords.java", answer, answer=answer)
        lines = answer.read_text().split("\n")[:-1]
    wrong, same, none = [], 0, 0
    for word, line in enumerate(lines):
        ins = teak.decode([0] * WORDS_AT + [word, 0x1234], WORDS_AT, "tl")
        length, _, text = line.partition("\t")
        if (ins is None) != (not line) or ins and (int(length), plain(text)) != (ins.length, plain(ins.text)):
            wrong.append(f"{word:#06x}: {text or 'nothing'} in Ghidra, {ins.text if ins else 'nothing'} here")
        same, none = same + bool(ins), none + (ins is None)
    print(f"{len(lines):,} first words: {same:,} instructions and {none:,} that are none")
    if wrong or len(lines) != 0x10000:
        raise SystemExit("\n".join([*wrong[:40], f"{len(wrong)} differences"]))


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    commands = p.add_subparsers(dest="command", required=True)
    commands.add_parser("words")
    commands.add_parser("decompile").add_argument("out", type=Path)
    commands.add_parser("install").add_argument("settings", type=Path, nargs="?")
    for name in ("import", "check"):
        commands.add_parser(name).add_argument("image", type=Path, nargs="?")
    args = p.parse_args()
    if args.command == "install":
        print(install(extensions(args.settings) if args.settings else own_extensions()))
    elif args.command == "decompile":
        decompile(args.out)
    elif args.command == "words":
        words()
    elif args.command == "check":
        check(args.image)
    else:
        OUT.mkdir(parents=True, exist_ok=True)
        with settings(OUT / "settings"), tempfile.TemporaryDirectory() as tmp:
            import_program(dspdis.program(args.image), Path(tmp) / "answer", OUT / "dsp.gpr")
        print(OUT / "dsp.gpr")


if __name__ == "__main__":
    main()
