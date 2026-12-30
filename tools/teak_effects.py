#!/usr/bin/env python3
"""Tests the effects of docs/teak-effects.csv: Ghidra's emulator, with the module that is made from them,
against teakra's interpreter, on made-up instructions with random registers and memory.

usage: .venv/bin/python -I tools/teak_effects.py TEAKRA [--cases N] [--seed N]

TEAKRA is a checkout of https://github.com/wwylele/teakra (MIT licence) outside of this repository, at
commit 3d697a1. No firmware is used. GHIDRA_HOME has to be set.

Each instruction is tested twice, as teakra emulates a later variant than the TeakLite:
  as it is      teakra unchanged and the module made for accumulators of 40 bits. Left out are the
                instructions that put an address on the stack, which is two words there
  as TeakLite   teakra with 36 bits and one word (TEAKLITE), and the module as it is installed. Left
                out are results that need more than 36 bits, which the module doesn't cut off
"""
import argparse
import collections
import concurrent.futures
import functools
import random
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import dspghidra  # noqa: E402
import teak  # noqa: E402
import teaksleigh  # noqa: E402

START, STOP = 0x1000, 0x1080
ACCUMULATORS = ("a0", "a1", "b0", "b1")
WORDS = ("r0 r1 r2 r3 r4 r5 r7 x0 y0 sp sv repc mixp lc cfgi cfgj cfgib r0b r1b r4b ext0 ext1 ext2 ext3").split()
BITS = ("zf mf nf vf cf ef lf rf sat ie im0 im1 im2 s md0 md1 md2 md3 md4 md5 ou0 ou1 iu0 iu1 ip0 ip1 ip2 "
        "nmic ic0 ic1 ic2").split()
FIELDS = [*ACCUMULATORS, "p0", *WORDS, *BITS, "ps", "page", "bcn"]
STACKED = ("trap", "call", "callr", "calla", "ret", "reti", "rets")
UNTESTED = ("trap", "retd", "retid")        # teakra has no effect for them: worked()
# what makes teakra's interpreter a TeakLite's: 36 bits, and one word for an address on the stack
TEAKLITE = [("SignExtend<40", "SignExtend<36"), ("SignExtend<39>", "SignExtend<35>"), ("0xFF'FFFF'FFFF", "0xF'FFFF'FFFF"),
            ("0xFFFF'FF80'0000'0000", "0xFFFF'FFF8'0000'0000"), ("(u64)1 << 40", "(u64)1 << 36"), ("result >> 40", "result >> 36"),
            (">> 39", ">> 35"), ("<< 39", "<< 35"), ("sv >= 40", "sv >= 36"), ("40 - sv", "36 - sv"), ("40 - nsv", "36 - nsv"),
            ("bit = 38", "bit = 34"), ("count - 8", "count - 4")]
CRASH = """#pragma once
#include <stdexcept>
#define ASSERT(EXPRESSION) ((EXPRESSION) ? (void)0 : throw std::logic_error(#EXPRESSION))
#define UNREACHABLE() throw std::logic_error("unreachable")
"""


def build(teakra, folder, teaklite):
    """The program of tools/teakra_effects.cpp, with teakra's headers as they are but for how they stop."""
    for part in ("src", "include"):
        shutil.copytree(teakra / part, folder / part, ignore=shutil.ignore_patterns("*.cpp", "*.md", "data"))
    (folder / "src" / "crash.h").write_text(CRASH)
    if teaklite:
        path = folder / "src" / "interpreter.h"
        text = path.read_text()
        for old, new in TEAKLITE:
            if old not in text:
                raise SystemExit(f"teakra's interpreter has no {old}: is it at the right commit?")
            text = text.replace(old, new)
        for name, body in {"PushPC": "mem.DataWrite(--regs.sp, (u16)regs.pc);", "PopPC": "SetPC(mem.DataRead(regs.sp++));"}.items():
            text, found = re.subn(rf"void {name}\(\) {{.*?\n    }}\n", f"void {name}() {{ {body} }}\n", text, count=1, flags=re.S)
            assert found == 1
        path.write_text(text)
    out = folder / "teakra_effects"
    subprocess.run(["c++", "-std=c++17", "-O1", "-w", "-I", folder / "src", "-I", folder / "include" / "teakra" / "impl",
                    Path(__file__).with_name("teakra_effects.cpp"), "-o", out], check=True)
    return out


# the cases

def signed(rng, bits):
    """A number with a sign: often a short one, one of the ends, or one with few bits set."""
    size = rng.choice([1, 4, 8, 15, 16, 17, 31, 32, 33, bits, bits])
    size = min(size, bits)
    value = rng.choice([0, 1, -1, (1 << size - 1) - 1, -(1 << size - 1), *[rng.randrange(-(1 << size - 1), 1 << size - 1)] * 8])
    return value


def state(rng, bits):
    """Random registers. An accumulator has its sign in all the bits above."""
    out = {name: signed(rng, bits) & (1 << 40) - 1 for name in ACCUMULATORS}
    if rng.random() < 0.15:
        out["a1"] = out["a0"]
    out["p0"] = (signed(rng, 32) if rng.random() < 0.7 else rng.randrange(1 << 32)) & (1 << 40) - 1
    out.update({name: rng.choice([rng.randrange(1 << 16), rng.randrange(1 << 16), signed(rng, 16) & 0xffff]) for name in WORDS})
    if rng.random() < 0.8:
        out["sv"] = rng.randrange(-bits - 2, bits + 3) & 0xffff
    for name in ("cfgi", "cfgj"):
        if rng.random() < 0.5:      # a buffer of the size of a step's order
            out[name] = rng.randrange(40) << 7 | rng.randrange(128)
    out.update({name: rng.randrange(2) for name in BITS})
    if out["ie"]:                   # nothing interrupts
        out.update(ip0=0, ip1=0, ip2=0)
    out.update(ps=rng.randrange(4), page=rng.randrange(256), bcn=0)
    if rng.random() < 0.3:          # as the program is used to have it
        out.update(sat=1, ps=0, s=0, page=0, md0=0, md1=0, md2=0, md3=0, md4=0, md5=0)
    return out


def line(steps, words, values):
    return " ".join([str(steps), ",".join(f"{word:x}" for word in words), *(f"{values[name]:x}" for name in FIELDS)])


def rows():
    """{pattern: (row, its first words)} of the instructions that a TeakLite has."""
    out = {}
    for source, row in zip(teak.read(teak.INSTRUCTIONS, teak.FIELDS), teak.rows()):
        if row.set == "tl":         # a Teak has something else in place of those of the set "old"
            out[source["pattern"]] = row, list(teak.words_of(row, False))
    return out


def single(rng, cases, bits):
    """[(pattern, word, line)]: each instruction alone, with each of its operations as often."""
    out = []
    for pattern, (row, words) in rows().items():
        if row.name in UNTESTED or row.name in ("rep", "bkrep", "break"):       # those need company: together()
            continue
        groups = collections.defaultdict(list)
        for word in words:
            groups[word >> row.fields["o"][1] & (1 << teak.kinds()[row.fields["o"][0]].bits) - 1 if "o" in row.fields else 0].append(word)
        for group in groups.values():
            count = cases * (4 if {"register", "registerp"} & {kind for kind, _ in row.fields.values()} else 1)
            for _ in range(count):
                word, second = rng.choice(group), rng.choice([rng.randrange(1 << 16), signed(rng, 16) & 0xffff])
                out.append((pattern, word, line(1, [word, second] if row.second else [word], state(rng, bits))))
    return out


@functools.cache
def assemble(*lines):
    """The words of a few lines of text, by reading the table backwards."""
    numbers = sorted({int(number, 16) for text in lines for number in re.findall(r"0x[0-9a-f]+", text)})
    wanted, found = {text for text in lines if not text.startswith("brr")}, {}
    for word, row in enumerate(teak.lookup("tl")):
        if row and any(text.startswith(row.name if "{" not in row.name else "") for text in wanted):
            for words in ([word, second] for second in numbers) if row.second else [[word]]:
                text = teak.decode(words, 0, "tl").text
                if text in wanted and len(words) <= len(found.get(text, words)):
                    found[text] = words
    out = []
    for text in lines:
        if text.startswith("brr"):      # its address is a distance
            to, _, condition = text[4:].partition(", ")
            out.append(0x5000 | (int(to, 16) - START - len(out) - 1 & 0x7f) << 4 | teak.kinds()["cond"].values.index(condition or "always"))
        else:
            out += found[text]
    return out


def together(rng, cases, bits):
    """[(name, None, line)]: a few instructions that only work together, run to their end."""
    at = lambda place: f"{START + place:#06x}"       # noqa: E731
    programs = {
        "rep": [f"rep {rng.randrange(0, 9):#x}", "add [r0+], a0"],
        "rep r": ["mov +5, r1", "rep r1", "mac [r5+s], [r2+s], a1"],
        "rep nop": ["rep 0x7", "nop", "mov repc, a0"],
        "bkrep": [f"bkrep 0x6, {at(3)}", "add [r0+], a0", "mov a0l, [r1+]"],
        "bkrep r": ["mov +3, r2", f"bkrep r2, {at(5)}", "inc a0", "addv 0x1, r3", "mov lc, b0"],
        "bkrep in bkrep": [f"bkrep 0x3, {at(6)}", f"bkrep 0x2, {at(4)}", "inc a0", "inc a1", "modr [r1+]"],
        "bkrep and rep": [f"bkrep 0x3, {at(4)}", "inc a1", "rep 0x2", "inc a0"],
        "break": [f"bkrep 0x9, {at(6)}", "inc a0", f"cmp 0x4, a0", f"brr {at(7)}, le", "nop", "inc a1", "nop", "inc a1"],
        "break and go": ["clr a0", f"bkrep 0x9, {at(9)}", "inc a0", "cmpv 0x4, a0l", f"brr {at(9)}, neq", "break", f"brr {at(10)}", "inc a1", "inc a1"],
        "context": ["cntx s", "mov 0x1234, a1", "addv 0x1, r0", "cntx r"],
        "context twice": ["cntx s", "mov 0xfff, st0", "mov 0xca5, st1", "cntx r", "cntx s"],
        "banke": ["banke cfgi r4 r1 r0", "mov 0x77, r0", "banke cfgi r0"],
        "push and pop": ["push st0", "push a0h", "push cfgi", "pop r2", "pop b1l", "pop st1"],
        "divide": ["clr a1", "mov 0x7b, a0l", "rep 0xf", "divs [page:0x30], a0"],
        "call": [f"call {at(5)}", "inc a0", f"br {STOP:#06x}", "inc a1", "ret"],
        "call with arguments": ["push 0x1234", f"call {at(7)}", "inc a0", f"br {STOP:#06x}", "mov sp, r7", "mov [r7+1], a1", "rets 0x1"],
        "call by push": [f"push {START + 6:#x}", f"mov {START + 9:#x}, r2", "mov r2, pc", "nop", "inc a0", f"br {STOP:#06x}", "inc a1", "ret"],
    }
    out = []
    for name, lines in programs.items():
        words = assemble(*lines)
        for _ in range(max(4, cases // 4)):
            values = state(rng, bits)
            # 36 bits have to do in between too, where compare() can't see it
            values.update(sp=0x8000 | rng.randrange(0x7000), ie=0, repc=0, s=0,
                          **{name: signed(rng, 32) & (1 << 40) - 1 for name in ACCUMULATORS})
            out.append((name, None, line(0, words, values)))
    return out


def worked(rng, count):
    """[(name, None, line, state)]: what teakra's interpreter can't do, with the state that has to come out,
    worked out here by hand from what docs/DSP-CODE.md says of the TeakLite."""
    a = START
    programs = {
        "jump to a register": (["mov r2, pc"], {"pc": "r2"}),
        "jump to a constant": (["mov 0x1234, pc"], {"pc": 0x1234}),
        "jump to a word of memory": (["mov [r1+], pc"], {"pc": "[r1]", "r1": ("r1", 1)}),
        "jump to a word of the stack": (["pop pc"], {"pc": "[sp]", "sp": ("sp", 1)}),
        "read pc": (["mov pc, r1"], {"pc": a + 1, "r1": a + 1}),
        "call by push": ([f"push {a + 6:#x}", f"mov {a + 9:#x}, r2", "mov r2, pc", "nop", "modr [r0+]", f"br {STOP:#06x}", "modr [r1+]", "ret"],
                         {"pc": STOP, "r0": ("r0", 1), "r1": ("r1", 1), "r2": a + 9, "rf": 0, "[sp-1]": a + 6}),
        "trap": (["trap"], {"pc": 2, "sp": ("sp", -1), "[sp-1]": a + 1}),
        "retd": (["retd", "modr [r0+]", "modr [r1+]"], {"pc": "[sp]", "sp": ("sp", 1), "r0": ("r0", 1), "r1": ("r1", 1), "rf": 0}),
        "retid": (["retid", "mov 0x5, r3"], {"pc": "[sp]", "sp": ("sp", 1), "r3": 5, "ie": 1}),
        "dvm": (["mov a0l, dvm", "mov dvm, b1"], {"pc": a + 2, "a0": 0x1234, "b1": 0x1234, "zf": 0, "mf": 0, "nf": 0, "ef": 0}),
        "a0 to a register": (["mov a0, r3"], {"pc": a + 1, "a0": 0x1234, "r3": 0x1234}),
        "a0 to memory": (["mov a0, [r3+]"], {"pc": a + 1, "a0": 0x1234, "r3": ("r3", 1), "[r3]": 0x1234}),
        "a bit of a0": (["tstb a0, 0x4"], {"pc": a + 1, "a0": 0x1234, "zf": 1}),
        "rep nop": (["rep 0x7", "nop", "nop"], {"pc": a + 3, "repc": 0}),
    }
    out = []
    for name, (lines, changes) in programs.items():
        for _ in range(count):
            before = state(rng, teaksleigh.BITS)
            before.update(sp=0x8000 | rng.randrange(0x7000), md0=0, md1=0, md3=0, sat=1, ie=0, repc=0, r0=rng.randrange(0x7000), r1=0x7000,
                          r3=0x7400)
            if "a0" in changes:
                before["a0"] = 0x1234
            memory = lambda place, before=before: before[place[1:3]] + int(place[3:-1] or 0)        # noqa: E731
            value = lambda v, before=before: (before[v[0]] + v[1] if isinstance(v, tuple) else filled(memory(v)) if v[:1] == "["     # noqa: E731
                                              else before[v]) if isinstance(v, (tuple, str)) else v
            after = {**before, **{field: value(v) & 0xffff for field, v in changes.items() if field[0] != "["}}
            wrote = "".join(sorted(f" d{memory(field):x}={value(v):x}" for field, v in changes.items() if field[0] == "["))
            steps = 0 if after["pc"] == STOP else len([text for text in lines if name not in ("retd", "retid")]) or 1
            wanted = " ".join([*(f"{after[field]:x}" for field in FIELDS), f"{after['pc']:x}"]) + wrote
            out.append((f"worked: {name}", None, line(steps, assemble(*lines), before), wanted))
    return out


def filled(address):
    """What tools/teakra_effects.cpp and tools/ghidra/TeakEffects.java have in memory at an address."""
    return (address * 0x9e3b ^ address >> 5) & 0xffff


# the comparison

def fits(values):
    """No accumulator needs more than 36 bits."""
    return all((value ^ 1 << 39) - (1 << 39) in range(-(1 << 35), 1 << 35) for value in values)


def compare(ours, theirs, teaklite):
    """"same", "undefined", "too big" or what is different."""
    if theirs.startswith("undefined"):
        return "undefined"
    if ours.startswith("undefined"):
        return "no effect" if "undefined_effect" in ours else ours
    one, other = ours.split(), theirs.split()
    count = len(FIELDS)
    different = [field for field, a, b in zip([*FIELDS, "pc"], one, other) if a != b]
    if set(one[count + 1:]) != set(other[count + 1:]):
        different.append("memory")
    if different and teaklite and (other[FIELDS.index("vf")] == "1" or not fits(int(value, 16) for value in one[:4])):
        return "too big"
    return " ".join(["DIFFERENT:", *different]) if different else "same"


def prepare(teakra, cases, seed, teaklite, folder):
    """The cases of one of the two ways, written for both sides, and teakra's answers."""
    rng = random.Random(seed)
    # the accumulators start with 36 bits in both ways: the module takes a comparison's sign from its operands
    found = [(*case, None) for case in single(rng, cases, teaksleigh.BITS) + together(rng, cases, teaksleigh.BITS)]
    if teaklite:
        found += worked(rng, max(4, cases // 4))
    else:
        table = rows()
        found = [case for case in found if (table[case[0]][0].name if case[0] in table else case[0].split()[0]) not in STACKED]
    folder.mkdir()
    (folder / "cases").write_text("\n".join([" ".join(FIELDS), *(text for _, _, text, _ in found)]) + "\n")
    with open(folder / "cases") as source, open(folder / "teakra", "w") as out:
        subprocess.run([build(teakra, folder / "build", teaklite)], stdin=source, stdout=out, check=True)
    return found


def run(teakra, cases, seed):
    """[(title, what came out for each case)] of the two ways."""
    with tempfile.TemporaryDirectory() as tmp, concurrent.futures.ThreadPoolExecutor() as pool:
        ways = {"as it is": Path(tmp) / "wide", "as TeakLite": Path(tmp) / "teaklite"}
        found = list(pool.map(lambda way: prepare(teakra, cases, seed, way == "as TeakLite", ways[way]), ways))
        dspghidra.run_script("TeakEffects.java", dspghidra.WIDE, ways["as it is"] / "cases", ways["as it is"] / "ghidra",
                             dspghidra.LANGUAGE, ways["as TeakLite"] / "cases", ways["as TeakLite"] / "ghidra",
                             answer=ways["as TeakLite"] / "ghidra", wide=True)
        out = []
        for (title, folder), asked in zip(ways.items(), found):
            ours, theirs = ((folder / name).read_text().splitlines() for name in ("ghidra", "teakra"))
            if not len(ours) == len(theirs) == len(asked):
                raise SystemExit(f"{len(asked)} cases, {len(ours)} answers from Ghidra and {len(theirs)} from teakra")
            out.append((title, [(name, word, text, compare(a, wanted or b, title == "as TeakLite"), a, wanted or b)
                                for (name, word, text, wanted), a, b in zip(asked, ours, theirs)]))
    return out


def covered(cases):
    """The rows of the table whose instructions were in a case that came out the same."""
    out = set()
    for _, _, text, what, _, _ in cases:
        if what == "same":
            words, at = [int(word, 16) for word in text.split()[1].split(",")] + [0], 0
            while at < len(words) - 1:
                ins = teak.decode(words, at, "tl")
                out.add(id(ins.row))
                at += ins.length
    return out


def explain(case):
    """Where a case went another way: its text and the registers that differ. Nothing in it is firmware."""
    name, word, text, what, ours, theirs = case
    words = [int(part, 16) for part in text.split()[1].split(",")]
    shown = teak.decode([*words, 0], 0, "tl").text if word is not None else name
    before = dict(zip(FIELDS, text.split()[2:]))
    one, other = ours.split(), theirs.split()
    parts = [f"{field} {before.get(field, '')}: {a}, teakra {b}" for field, a, b in zip([*FIELDS, "pc"], one, other) if a != b]
    extra = sorted(set(one[len(FIELDS) + 1:]) ^ set(other[len(FIELDS) + 1:]))
    return f"{shown}: {what}\n    " + "; ".join(parts + extra)


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("teakra", type=Path)
    p.add_argument("--cases", type=int, default=40, help="for each operation of each instruction")
    p.add_argument("--seed", type=int, default=47)
    p.add_argument("--show", type=int, default=12, help="how many differences to explain")
    args = p.parse_args()
    failed, seen = 0, set()
    for title, done in run(args.teakra, args.cases, args.seed):
        counts = collections.Counter(what.partition(":")[0] for *_, what, _, _ in done)
        seen |= covered(done)
        print(f"{title}: {len(done):,} cases of {len({name for name, *_ in done})} instructions and programs, "
              + ", ".join(f"{count:,} {what}" for what, count in counts.most_common()))
        bad = [case for case in done if case[3] not in ("same", "undefined", "too big", "no effect")]
        by_name = {}
        for case in bad:
            by_name.setdefault((case[0], case[3]), case)
        for case in list(by_name.values())[:args.show]:
            print(explain(case))
        failed += len(bad)
    wanted = [(line["pattern"], row) for line, row in zip(teak.read(teak.INSTRUCTIONS, teak.FIELDS), teak.rows())
              if row.set in teak.VARIANTS["tl"][0]]
    missed = [f"{row.name} {row.operands} ({pattern})" for pattern, row in wanted if id(row) not in seen]
    print(f"{len(wanted) - len(missed)} of {len(wanted)} instructions came out the same" + "".join(f"\n    not: {text}" for text in missed))
    if failed:
        raise SystemExit(f"{failed} differences")


if __name__ == "__main__":
    main()
