#!/usr/bin/env python3
"""Compares tools/teak.py with teakra, another disassembler of the Teak family, instruction by
instruction: whether there is one, how many words it has and all of its text.

usage: python3 tools/teakra_check.py ALL.txt              each of the 65,536 first words
       python3 tools/teakra_check.py IMAGE.txt IMAGE.bin  each word of an image

tools/teakra_dump.cpp writes the two .txt files. The text of teakra is put into the notation of
docs/teak-instructions.csv first (translate), so a difference is one in meaning. It prints counts and
first words, nothing else of the image.
"""
import argparse
import collections
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import teak  # noqa: E402

BEHIND = 0x1234         # what teakra_dump puts behind each first word
# teakra has these four, but no names for them: it writes their numbers
UNNAMED = {f"[ERROR]{36 + i}": f"ext{i}" for i in range(4)}
# Words that teakra takes, though the public list of the encodings has them as undefined: a product
# or a square without an accumulator, with the bit for the accumulator set. As mask and value
NO_ACCUMULATOR = [(0xfee0, 0x8800), (0xfee0, 0x8820), (0xfee0, 0x8840), (0xfe00, 0xd800), (0xffc0, 0x9b80),
                  (0xff00, 0xbb00), (0xff00, 0xe800), (0xfffd, 0x5ea1)]

SIGNS = {"mpysxsy": "ss", "mpysxuy": "su", "mpyuxsy": "us"}
I, J = r"(\[arp\d\.i:\d\])", r"(\[arp\d\.j:\d\])"
SUM = r"((?:acc|svr?|0)[-+]p0a?[-+]p1a?)"
# From teakra's text to the table's, in this order. The parts are between bars until the last step.
REWRITE = [(re.compile(old), new) for old, new in [
    (r"arprn([ij])(\d)\+arps[ij](\d)", r"arp\2.\1:\3"),
    (r"arrn(\d)\+ars(\d)", lambda m: f"ar{int(m[1]) // 2}.{int(m[1]) % 2}:{m[2]}"),
    (r"arrn(\d)", lambda m: f"ar{int(m[1]) // 2}.{int(m[1]) % 2}"),
    (r"\+\+s", "+s"), (r"\+\+", "+"), (r"--", "-"),
    (r"\|always$", ""), (r"^reti\b", "reti"), (r"^retic\b", "reti|context"), (r"^retidc$", "retid|context"),
    (r"\|mn$", "|nn"),
    # names
    (r"^mov\?", "mov"), (r"^mov s\|(.*)", r"mov|\1|s"),
    (r"^mov d->p\|(.*)\|\[", r"movd|\1|[code:"), (r"^mov p->pc\|\[(.*)", r"movpdw|[code:\1|pc"),
    (r"^mov p->[rd]\|\[", "movp|[code:"), (r"^pacr p1", "pacr1"),
    (r"^clr0$", "clrp|p0"), (r"^clr1$", "clrp|p1"), (r"^clr$", "clrp|p0|p1"),
    (r"^vtrclr([01])", r"vtrclr|vtr\1"), (r"^vtrclr$", "vtrclr|vtr0|vtr1"), (r"^vtrmov([01])", r"vtrmov|vtr\1"),
    (r"<->", "<>"), (r"->([ab])", r">\1"), (r"a<>b$", "a0<>b0:a1<>b1"), (r"a-x-b", "a0<>b1:a1<>b0"),
    (r"^(max|min)_(..)\|(..)\|\^\|r0\|(.*)", r"\1|\3|r0\4|\2"),
    (r"^(max|min)_(..)\|(..)\|\[r0\]\|(.*)", r"\1d|\3|[r0\4]|\2"),
    (r"\|eemod$", ""), (r"\|edmod$", "|dmodj"), (r"\|demod$", "|dmodi"), (r"\|ddmod$", "|dmodij"),
    (r"^modr\|(r\d)\|([-+]2)", r"modr|[\1\2]"),
    # a product or a square that goes nowhere else
    (r"^(mpy|mpysu)\|(.*)\|a0$", r"\1|\2"), (r"^sqr\|(.*)\|a0$", r"sqr|\1"),
    # both halves, or two moves, at once
    (r"^mov\|\|mov", "mov2"), (r"^mov lihj\|(\w+)\|" + I + r"\|" + J, r"mov2|\1|\3|\2"),
    (r"^mov lihj\|" + I + r"\|" + J, r"mov2|\2|\1"), (r"^mov hilj", "mov2"),
    (r"^exchange (r?)i>a->j\|(\w+)\|(.*)\|(.*)", r"movx|\3|\2|\4|\1"),
    (r"^exchange (r?)j>a->i\|(\w+)\|(.*)\|(.*)", r"movx|\4|\2|\3|\1"),
    (r"^(add|sub)\|\|(add|sub)\|(.*?)\|(\w+)\|\|\|mov\|(.*)", r"\1_\2_mov|\3|sv|\4|\5"),
    (r"^(add|sub)\|\|(add|sub)", r"\1_\2"), (r"^add_sub\|(\S+)\|(\w+)\|\|\|mov\|(.*)", r"add_sub_mov|\1|sv|\2|\3"),
    (r"^(max|min) h\|\|l\|(.*)\|\|\|vtrshr\|\|\|mov\^hjli\|\w+\|(.*)\|(.*)", r"\1_vtr_mov2|\2|\4|\3"),
    (r"^(max|min) h\|\|l\|(.*)\|\|\|vtrshr\|\|\|mov\^hilj\|\w+", r"\1_vtr_mov2|\2"),
    (r"^(max|min) h\|\|l\|(.*)\|\|\|vtrshr\|\|\|mov\^([lh])\|\w+", r"\1_vtr_mov\3|\2"),
    (r"^(max|min) h\|\|l\|(.*)\|\|\|vtrshr$", r"\1_vtr|\2"),
    # both products
    (r"^sqr h\|\|mpysu hl\|(.*)\|\|\|add3a", r"sqr_mpysu|\1|acc+p0+p1a"),
    (r"^sqr h\|\|l\|(.*)\|\|\|add3", r"sqr2|\1|acc+p0+p1"),
    (r"^mac\|y0\|x1->x0|^mac\|y0\|x1>x0", "mac|y0|x1"),
    (r"^" + SUM, r"sum|\1"), (r"^mov\|(\[.*\])\|sv\|" + SUM, r"mov_sum|\1|sv|\2"),
    (r"mpy[su]x[su]y", lambda m: SIGNS[m[0]]), (r"\|dmodi\|dmodj$", "|dmodij"), (r"\|\|dmodj$", "|dmodj"),
    (r"^x0<>x1, (y\d)<-\|(.*)", r"\1=\2"), (r"^x<-\|(.*)", r"x=\1"), (r"^x0<>x1", "xy"),
    (r"^xy<-\|(.*?)\|(.*?)\|" + SUM + r"\|(\w+)\|(\w+)\|(\w+)", r"mul2|\1|\2|\5|\6|\3|\4"),
    (r"^((?:xy|\w+=\S*?))\|" + SUM + r"\|(\w+)\|(\w+)\|(\w+)", r"mul2|\1|\4|\5|\2|\3"),
    (r"^mov\|(.*)\|x0<>x1\|" + SUM + r"\|(\w+)\|(\w+)\|(\w+)", r"mul2_mov|xy|\4|\5|\2|\3|\1"),
    (r"^mov,\^\|\w+\|(.*)\|x0<>x1\|" + SUM + r"\|(\w+)\|(\w+)\|(\w+)", r"mul2_mov|xy|\4|\5|\2|\3|\1"),
    (r"\|+$", "")]]


def translate(text, at):
    """teakra's text for an instruction at a place, in the notation of our table, or None."""
    text = re.sub(r"\[ERROR\]\d+", lambda m: UNNAMED.get(m[0], m[0]), text)
    if "[ERROR]" in text:
        return None
    relative = re.match(r"(brr|callr)\|(\w+)", text)
    if relative:
        text = f"{relative[1]}|{at + 1 + (int(relative[2], 16) ^ 0x8000) - 0x8000:#06x}{text[relative.end():]}"
    elif re.match(r"(br|call|bkrep)\|", text):
        text = re.sub(r"0x(\w{8})", lambda m: f"{int(m[1], 16):#06x}", text)
        text = re.sub(r"0x00(\w\w)u8", lambda m: f"{int(m[1], 16):#x}", text)
    else:
        text = re.sub(r"\[r7([-+])0x(\w+?)(s7)?\]", from_r7, text)
        text = re.sub(r"([-+])0x(\w+)", lambda m: m[1] + str(int(m[2], 16)), text)
        text = re.sub(r"0x([0-9a-f]+)(u8)?", lambda m: f"{int(m[1], 16):#x}", text)
    if text.startswith("banke"):
        order = teak.kinds()["bank"].values
        return " ".join(["banke", *sorted(text.split("|")[1:], key=order.index)])
    for old, new in REWRITE:
        text = old.sub(new, text)
    name, _, operands = text.partition("|")
    return f"{name} {operands.replace('|', ', ')}".rstrip()


def from_r7(found):
    value = int(found[2], 16) * (-1 if found[1] == "-" else 1)
    if not found[3] and value & 0x8000:
        value -= 0x10000
    return f"[r7{value:+d}]"


def plain(ins):
    """Our text, but with two names of teakra's: p* for the register p0h or p0, and mov for mova."""
    text = re.sub("^mova", "mov", ins.text)
    for letter, (kind, _) in ins.row.fields.items():
        if kind in ("register", "registerp") and ins.shown(letter) in ("p0", "p0h"):
            text = re.sub(r"\bp0h?\b(?!.*\bp0)", "p*", text)
    return text


def compare(lines, words=None):
    """{what: how many}, and up to three examples for each kind of difference, as first words."""
    counts, examples = collections.Counter(), collections.defaultdict(list)
    for line in lines:
        place, length, text = line.rstrip("\n").split("\t")
        at = int(place, 16)
        here = [at, BEHIND] if words is None else [words[at], words[at + 1] if at + 1 < len(words) else 0]
        ours, theirs = teak.decode(here, 0), translate(text, 0)
        if ours is None and theirs is None:
            what = "undefined in both"
        elif ours is None and any(here[0] & mask == value for mask, value in NO_ACCUMULATOR):
            what = "undefined here, taken by teakra without its accumulator"
        elif ours is None or theirs is None:
            what = "DIFFERENT: undefined in one"
        elif ours.length != int(length):
            what = "DIFFERENT: length"
        elif plain(ours) != theirs:
            what = "DIFFERENT: text"
        else:
            what = "the same"
        counts[what] += 1
        if what.startswith("DIFF") and len(examples[what]) < 3:
            examples[what].append(here[0])
    return counts, examples


def main():
    p = argparse.ArgumentParser(description=__doc__.partition("\n\n")[0])
    p.add_argument("theirs", type=Path)
    p.add_argument("image", type=Path, nargs="?")
    args = p.parse_args()
    words = None
    if args.image:
        data = args.image.read_bytes()
        words = [int.from_bytes(data[at:at + 2], "little") for at in range(0, len(data) - 1, 2)]
    with open(args.theirs) as lines:
        counts, examples = compare(lines, words)
    if sum(counts.values()) != (0x10000 if words is None else len(words)):
        raise SystemExit(f"{args.theirs} has {sum(counts.values())} lines, which isn't all")
    for what, count in counts.most_common():
        print(f"{count:6} {what}", *(f"{word:#06x}" for word in examples[what]))
    sys.exit(any(what.startswith("DIFF") for what in counts))


if __name__ == "__main__":
    main()
