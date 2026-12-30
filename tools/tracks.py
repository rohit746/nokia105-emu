#!/usr/bin/env python3
"""Every track of issue #5, measured: how much of the firmware is known.

usage: .venv/bin/python -I tools/tracks.py             (make tracks)
           build a new Ghidra project from your dump, measure it, print the
           tracks and write docs/tracks.json, which the progress page shows
       .venv/bin/python -I tools/tracks.py --project P.gpr
           measure the programs of this project instead; prints only
       .venv/bin/python -I tools/tracks.py build P.gpr
           build the project once, give it the ledger's names and keep it;
           P.gpr must not exist yet
       .venv/bin/python -I tools/tracks.py functions P.gpr
           list the functions of the project, as the ledger writes addresses

Needs GHIDRA_HOME, the directory of Ghidra 12.1.4, dump/unpacked
(docs/DUMPING.md) and about four minutes from scratch (4 on an Apple M4, #99),
or a few seconds when nothing it depends on changed. It waits while another
worktree runs Ghidra (tools/headless.py).

The project is all that Ghidra's analysis makes of the firmware, the blocks
that run in the scenarios of tests/regress.py and the functions in the ledger,
with what docs/HARDWARE.md, "Where functions start", says, and the functions
tools/gaps.py then finds in what is left ("Code in the gaps"); work done by hand in
another project doesn't count, since nobody could measure it again. Each
program in it is built until two builds agree: Ghidra's analysis is not always
the same. What a track counts is said in progress.track_rows(): the main
program. The others (tools/segments.py) are counted in the same way and printed
beside it, not added to it. docs/tracks.json holds counts and addresses,
nothing of the firmware itself.
"""
import argparse
import bisect
import collections
import concurrent.futures
import csv
import hashlib
import json
import os
import re
import struct
import sys
import tempfile
import threading
from pathlib import Path
from typing import NamedTuple

sys.path.insert(0, str(Path(__file__).resolve().parent))
import buildcache  # noqa: E402
import coverage  # noqa: E402
import dsp_extract  # noqa: E402
import flashmap  # noqa: E402
import gaps  # noqa: E402
import headless  # noqa: E402
import indirect  # noqa: E402
import ledger  # noqa: E402
import options  # noqa: E402
import progress  # noqa: E402
import segments  # noqa: E402

PROCESSOR = "ARM:LE:32:v5t"
# Not the phone's flags (docs/HARDWARE.md), but those of the baseline: what
# Ghidra finds depends on them, so changing them changes the numbers. The first
# segment of a program keeps the rwx of Ghidra's raw import for the same reason.
FLAGS = {"kern_data": "rw"}
BSS = 0x04309190, 0x93b04   # cleared at startup: flash 0x2d748
IO = [(0x20000000, 0x1000000), (0x30000000, 0x10000), (0x69000000, 0x1000), (0x80000000, 0x8000000),
      (0x88000000, 0x8000000), (0x90000000, 0x100000)]
# What Ghidra doesn't see by itself; the evidence is in docs/HARDWARE.md, "Where
# functions start". A function that jumps by the table behind the Thumb call of
# it, as one of Ghidra's call fixups says, a jump that is a call, with where that
# returns to, and data that something takes for code.
SWITCH8, FIXUP = 0x040c3310, "switch8_r3"
CALLS = {0x04081144: 0x0408114c}
# code Ghidra's analysis decodes in the wrong mode if left to it:
# program:address -> 1 for Thumb (docs/HARDWARE.md, "Where functions start")
CODE_MODE = {"bootrom:0x000027ac": 0, "0x0002514c": 0, "0x000273d2": 1}
# These particular Thumb calls have no continuation in the caller's mode.
# Do not apply a non-returning attribute to every call of either destination.
TERMINAL_CALLS = {0x00025154: 0x00024a60, 0x000273d8: 0x00022ec0}
DATA = {0x00000020: 0x38, 0x00010836: 0x96, 0x04015f0c: 8, 0x080d2970: 4, 0x0811d9d4: 0x38, 0x0819234c: 0x1c}
# ARM relative jump table in 0x040843e0: add pc, pc, r1 at 0x040844a8 indexes 16 signed word offsets at 0x040849fc
ARM_SWITCHES = ((0x040844a8, 0x040849fc, 64),)
# where a function goes on after a conditional branch, past the checks it makes
# before its push, which Ghidra's search for function starts takes for a
# function, or where a number that code compares with leads when Ghidra takes it
# for the target of a call: the place in the main program -> the function it is in
INSIDE = {0x0402579a: 0x0402578e, 0x081ef532: 0x081ef52a, 0x00001428: 0x000013b4}
VENEER = 0xe51ff004         # ldr pc, [pc, #-4]: jumps to the address behind it
BUILDS = 5                  # at most
# what a build takes of the machine's memory beside Ghidra's heap (headless.heap()):
# Java's own and the decompiler's. A build of the main program peaked at 1.3 GB
# with the 2 GB heap, all of it counted (#93)
BESIDE_HEAP = 1 << 30
MEMORY_SHARE = 0.75         # of the machine's memory, for the builds together
ROUNDS = 30                 # of looking for code in the gaps, at most
# the first boot stage's table (docs/HARDWARE.md, "Boot stages"): source,
# destination, size and handler, of which 0x00000888 copies and 0x0000082c decodes
BOOT_TABLE, ENTRIES, COPY, UNPACK = 0x00004ccc, 9, 0x00000888, 0x0000082c
# Data-bounding specifications for the main program (docs/HARDWARE.md, "Data in the gaps"):
# - thin memcpy wrapper 0x0400b374 (returns 0 when r2 == 0, else calls 0x00024ac0 through 0x04087af4)
# - tag-length window tables parsed by 0x081ac038 via tables 0x0829c7e0, 0x082c3f8c, 0x0829c928
#   and callers 0x04029648, 0x040296d6, 0x0402961a, 0x0806bce8
# - MIDI soundbank header 0x040bc5dc (validated by 0x080fa360, read by 0x080fc514, 0x080fb87c, 0x0810a080)
# - keymap tables returned by 0x08217406, 0x0821742e and the getters returned by 0x0821745e (0x240 bytes: copied at 0x082174de, indexed at 0x082174b2)
# - 2-level bitmap-compressed table 0x0812d8a6 indexed by 0x08229df4
# - NV length table registration 0x08000b0a (read by 0x08000b32)
# - compressed-table decoder 0x080eab4c (takes source pointer in r0 and byte length in r1)
# - read-only kern_data2 descriptor 0x04301374 (read by 0x080544ea, never written by code)
# - menu group registration 0x08000a0c (read by 0x08000a22 and 0x040340ac)
# - binary-searched subtable index 0x082c7ee4 -> 0x082c7ff8 in 0x080f8678
COPY_LIBC = {"memcpy", "__aeabi_memcpy", "__aeabi_memcpy4", "__aeabi_memmove", "__aeabi_memmove4",
             "__aeabi_memcpy_boot1", "__aeabi_memcpy4_boot1", "strncpy"}
COMPARE_LIBC = {"memcmp", "strncmp"}
MEMCPY_WRAPPER = 0x0400b374
WINTAB_TABLES = ((0xf000, 0x0829c7e0, 0x29), (0xf100, 0x082c3f8c, 0x16), (0xe000, 0x0829c928, 0x15))
WINTAB_INLINE = {0xf018: 1, 0xe002: 1, 0xf01f: 1, 0xe003: 1, 0xf01d: 0, 0xf01e: 3, 0xe005: 3}
WINTAB_END = frozenset({0xf029, 0xefff})
WINTAB_CALLERS = ((0x081ac038, 1), (0x04029648, 0), (0x040296d6, 1), (0x0402961a, 1), (0x0806bce8, 0))
SOUNDBANK_HEADER = 0x040bc5dc
SOUNDBANK_FIELDS = ((0x08, 0x28, 2, 258), (0x0c, 0x2a, 2, 8), (0x10, 0x2c, 2, 20), (0x14, 0x2e, 2, 32),
                    (0x18, 0x30, 2, 4), (0x1c, 0x30, 2, 4), (0x20, 0x34, 4, 1))
KEYMAP_LOOKUPS = frozenset({0x08217406, 0x0821742e})
KEYMAP_DISPATCH = 0x0821745e
KEYMAP_SIZE = 0x240
BITMAP_FN, BITMAP_DATA = 0x08229df4, 0x0812d8a6
NV_LEN_REG = 0x08000b0a
DECOMPRESS_FN = 0x080eab4c
RO_RAM_DESCRIPTORS = ((0x04301374, 4, 8, 2, 1),)
MENU_GROUP_REG = 0x08000a0c
RAM_MENU_ITEMS = (0x081a4b74, 0x081a4b78)
INPUT_MAPS = (0x0825ae6e, 50, 0x0825ac42)
BIDI = ((0x080e4218, 0x080e41c4, 10, (1, 2)), (0x080e4338, 0x080e42cc, 5, (0, 1)))
SUBTABLE_FN, SUBTABLE_INDEX, SUBTABLE_DATA = 0x080f8678, 0x082c7ee4, 0x082c7ff8
# Layouts inferred from the consumers in docs/HARDWARE.md, "Data in the gaps".
COMMANDS = (0x081355cc, 76)
SHAPING = (0x081542f8, 0x08154354, ((0x08154b0c, 7), (0x08154b36, 7), (0x08154b60, 7),
                                    (0x08154b8a, 7), (0x08154bb4, 3), (0x08154bc6, 4)))
QUANTIZERS = (0x081553a8, 0x08155616, 0x08155896, 5)
CALENDAR = (0x082a85f7, 201)
CLUSTERS = ((0x08153368, 0x081534e8, 19, (9, 18)), (0x08154c20, 0x08154e74, 12, (4, 11)))
TRANSFORMS = ((0x040a6c8a, 0x040a6f8c, 0x040a72d8, 64), (0x040a6d8a, 0x040a708c, 0x040a74b8, 128))
SCALER = (0x08152ec0, 0x08152f60, ((6, 0x0815309c), (9, 0x0815313e), (11, 0x081531fb),
                                  (13, 0x081532a0), (15, 0x08153315)), 16)
RECORD_DIRECTORY = (0x042fd404, 84)
JPEG_HUFFMAN_LOAD = 0x082817a2
POWER_CONFIG = (0x000222c4, 0x40000000 | 1)
CLOCK_TABLES = 0x00022c40
ADI_WORDS = (0x00026ca0, 0x82000008, 0x8200000c)
RELATIVE_ENTRY = (0x00025194, 0x0002667c)
FIXED_FACTORS = (0x04083390, 0x04082238)
POOL_POINTER = (0x04081080, 0x00026d9c, 0x00026da4)
POOL_FACTOR = (0x04085830, 0x040857f8, 0x040857b0)
HALFWORD_SWITCH = (0x081c54ec, 13)
# Literal pool word and distances back to the two independent ARM loads.
SHARED_LITERAL = (0x0407fa94, 408, 332)
POWER_LEVELS = 0x00018082
# Literal load, displacement to first row, number of nonterminal word pairs.
END_PAIRS = ((0x00016b5e, 0, 106), (0x00020d38, 60, 52))
# Pointer group, stride and count. Check every pointer and terminator.
SHORT_NAMES = (
    (0x04304db4, 32, 4), (0x04304294, 8, 10), (0x043042e4, 4, 6),
    (0x042fb3dc, 4, 3), (0x04096d04, 4, 4),
)
COMBINING_MARKS = (0x080f8770, 18)
MENU_LISTS = 0x0821275a
TAG_BANKS = (0x081099d8, 0x08109a50, 0x08109a00)
TEXT_MARKERS = (0x0408135c, 0x04081408)
SHAPE_DIRECTORY = (0x081ed118, 0x081ed11c)
DRAWING_MASKS = (0x04019918, 0x0401a0d8)
MASK_WORDS = ((0x04068b2c, 0, 16), (0x0406c6bc, 0, 12), (0x080f01b6, 8, 16))
DRIVER_DIRECTORY = 0x0403798a
# Literal load, source displacement, copy location and width. Require
# byte-for-byte equality with the complete record read at the source.
REPLICAS = (
    (0x0405d3b2, 81 * 8, 0x040a6140, 4),  # final dispatch key
    (0x000221a8, 200, 0x08120428, 16),  # two repeated pairs

    (0x081bcf48, 0, 0x08115830, 12), (0x081bcf48, 0, 0x081182d4, 12),
    (0x0800513e, 0, 0x08115c04, 12), (0x081b1d42, 0, 0x08118128, 12),
    (0x0801ed34, 0, 0x081182bc, 12), (0x08092028, 0, 0x0812040c, 12),
    (0x08024ad0, 0, 0x08120550, 16), (0x08024ad0, 0, 0x08120560, 16),
    (0x08051834, 0, 0x081205b0, 8), (0x08051834, 0, 0x0812a9ac, 8),
    (0x08051834, 0, 0x0812aa04, 8),
    (0x080c42aa, 0, 0x082bb478, 16),
    (0x0818ee66, 12, 0x0829a554, 12), (0x0818ee66, 12, 0x0829a560, 12),
    (0x080fd1fe, 0, 0x082c93a4, 12),
)
EMPTY_PREFIXES = (0x080e755c, 0x082773bc)
MODULE_RECORDS = (0x080011c6, 0x080262ca, 0x081b972c, 0x08067d12)
FORMAT_PREFIXES = (
    (0x000236bc, 0x000236ca, 0x000236e0, 0x000236e4),
    (0x0002376e, 0x0002378e),
    (0x000237ec, 0x000237fa, 0x00023806, 0x0002380e),
    (0x0002549a, 0x000254b0, 0x000254bc, 0x000254c4),
)
COMPRESSED_HEADER = 0x0402f852
EXTRA_WINDOW = 0x082a4a78
FOUR_CHAR_TAGS = 0x0827407e
INVERSE_ALPHABET = (0x080be5d2, 0x0800689c)
PROFILE_DIRECTORY = 0x081f091a
DISPATCH_GROUP = (0x080676ac, 0x04037ec8)
DIVISION_SEEDS = 0x08298c4d
COEFFICIENT_BANKS = (0x08291360, 0x0829135c, 0x082913bc, 0x082913b8)
# Literal load, element count and stride. See docs/HARDWARE.md for the index bounds.
LITERAL_TABLES = (
    (0x00010a50, 6, 24),  # boot mapping records
    (0x00011dac, 1, 4),  # default format string
    (0x0402ad48, 1, 4),  # repeated transfer source
    (0x081f3978, 2, 1),  # two-row alpha strip
    (0x082350de, 4, 2),  # low two bits select a halfword
    (0x0401d1f0, 18, 2),  # dialling alternatives before the two three-word copies
    (0x0406bb84, 2, 4),  # paired byte lookups
    (0x080d9a90, 64, 1), (0x0817d5c6, 64, 1),  # maximum padding count
    (0x08018fbe, 7, 4),  # weekday resource words
    (0x0806c37a, 1, 24),  # state pointers and callback vector
    (0x081062b2, 17, 1),  # code-length counts including slot zero
    (0x08162778, 3, 1),  # three-byte signature
    (0x0818f69a, 4, 4),  # four two-character names
    (0x081d67de, 1, 2),  # first registered halfword
    (0x081ec1b4, 1, 16),  # three callbacks and a parameter
    (0x080e43c8, 2, 4),  # class increments by parity
    (0x0818e3ea, 3, 4),  # stack arguments
    (0x08250988, 4, 1),  # high two bits
    (0x0825af62, 5, 4 + 3 * 2),  # five words and three parallel halfword arrays
    (0x00010fb8, 2, 20),  # ID and zero-filled name slots
    (0x00011898, 16, 50),  # fixed-width messages
    (0x0001286a, 14, 20),  # fixed-width names
    (0x000137f6, 2, 68),  # two flash layouts, duplicated in boot1
    (0x0001ecfc, 8, 12), (0x00020830, 1, 48), (0x00020d1c, 1, 12),  # PS configuration
    (0x000219f4, 6, 16),  # channel records
    (0x000221a8, 12, 24),  # stop before the sentinel ID
    (0x00022624, 5, 16),  # EIC controllers
    (0x04000108, 55, 4),  # resource IDs through index 54
    (0x04005204, 9, 8),  # ID and result word
    (0x040110f8, 11, 2), (0x0402df36, 15, 1),
    (0x04019e72, 7, 49),  # square drawing masks
    (0x040207f2, 87, 8),  # dispatch ranges
    (0x0402fa7a, 1, 36), (0x0402f852, 1, 36),  # matching headers
    (0x040321cc, 3, 8),  # low masks, high masks and descending bits
    (0x0403a508, 2, 4), (0x0403b48c, 2, 4),  # name and type before the callbacks
    (0x04043b22, 3, 5),  # three five-byte alternatives
    (0x04046778, 51, 1), (0x0404764a, 51, 1), (0x0404a042, 26, 1),  # remainder lookups
    (0x0404f0a2, 104, 1),  # frame number modulo 104
    (0x04057e34, 51, 1),  # signed bytes, wrap at 51
    (0x04059934, 10, 8),  # pairs passed in two registers
    (0x040638cc, 10, 4),  # three 12-byte records and just the sentinel word
    (0x04069460, 15, 2), (0x04067c34, 16, 2),  # thresholds and nibble lookup
    (0x04078ca2, 8, 20),  # consecutive IDs, last field at +16
    (0x0407ae38, 2, 2), (0x0407a660, 4, 2), (0x0407aa78, 4, 2),  # masked halfword indices
    (0x0407fd9c, 256, 2),  # alpha reciprocals
    # Nine sample rates in three octaves, with the index split by three.
    (0x0408a668, 3, 4), (0x0408a670, 3, 4), (0x0408cb28, 9, 2),
    (0x0408e524, 9, 2), (0x0408e550, 9, 4), (0x0408ef48, 9, 2),
    (0x0408d2fc, 16, 2),  # interpolation fractions
    (0x08003d5c, 11, 4),  # resource IDs through index ten
    (0x08005cce, 128, 1),  # primary alphabet
    (0x080234e4, 10, 4),  # millisecond delays
    (0x0802d29e, 16, 4), (0x080319dc, 16, 4),  # resource IDs
    (0x08034982, 164, 3),  # packed digit prefixes
    (0x0806bc64, 1, 4),  # stack argument
    (0x0806c062, 44, 2),  # repeated halfword block
    (0x08088cd4, 75, 4),  # low-byte lookup through code 0x124a
    (0x080bf1a8, 22, 6),  # five-byte payload and flag
    (0x080c614e, 6, 10),  # halfword records
    (0x080c8360, 8, 2),  # successive powers of two
    (0x080e4044, 19, 1), (0x080e4454, 19, 1),  # bidi class maps
    (0x080e5160, 1, 36),  # descriptor through the UUID pointer
    (0x080eff88, 4, 2),  # four packed halfwords selected by two bits
    (0x080fdef0, 64 + 16, 2),  # quotient and remainder
    (0x080fe450, 8, 1), (0x08108e38, 2, 4),
    (0x08100384, 36 * 3 + 1, 2),  # triples through the terminating key
    (0x0810b992, 2 * 16, 4),  # JPEG thresholds and corrections
    # Character conversion pages in order of input code.
    (0x0815f6b0, 256, 1), (0x0815f6cc, 128, 1), (0x0815f6ec, 128, 1),
    (0x0815f6c4, 5, 8),  # five alternative page descriptors
    (0x0815f70c, 128, 1), (0x0815f720, 128, 1), (0x0815f740, 256, 1),
    (0x0815f640, 128, 1), (0x0815f65c, 256, 1), (0x0815f628, 128, 1),
    (0x0815f670, 128, 1), (0x0815f684, 128, 1), (0x0815f69c, 128, 1),
    (0x0815fee4, 6, 4), (0x0815fe58, 7, 1),  # decoding biases and first-byte masks
    (0x0816036c, 32, 1), (0x081626bc, 32, 1),  # fixed comparisons
    (0x0818af82, 128, 2), (0x0818afaa, 128, 2), (0x0818afca, 128, 2),  # extension alphabets
    (0x081a303a, 305, 4),  # callbacks indexed by the key search
    (0x081aea2c, 35, 16),  # file extensions
    (0x081d7bf6, 1, 40),  # single selectable menu item
    (0x081decde, 6 * 10, 4),  # date positions
    (0x081df42c, 15, 8),  # dotted decimal positions
    (0x081f0904, 12, 44),  # profiles
    # Alpha planes and repeated rows or columns.
    (0x081f3838, 6, 5), (0x081f3868, 4, 1), (0x081f38a4, 6, 5),
    (0x081f38e0, 3, 1), (0x081f3914, 3, 1), (0x081f393c, 4, 4), (0x081f39a0, 4, 4),
    (0x08200290, 4, 5),  # power classes
    (0x08200782, 3, 16),  # access intervals and two delay banks
    (0x0822348e, 15, 4),  # count from initialized RAM
    (0x0822a060, 96, 2),  # high-byte conversion
    (0x08246e1c, 168, 4),  # positive words and the signed stop word
    (0x08255454, 61, 2), (0x082555c8, 21, 4),  # signed indices and result words
    (0x0825828a, 8, 2),  # ADPCM index deltas
    (0x0826603a, 89, 4),  # ADPCM steps
    (0x08273e3c, 2 * 3 * 15, 4), (0x08273e62, 4 * 3, 4),  # MPEG bit and sample rates
    (0x08273edc, 15, 2), (0x08273e7c, 2 * 3, 4), (0x08273ef2, 2 * 3, 4),
    (0x08273f06, 3, 4), (0x08273f10, 2 * 2, 4),
    (0x08276e3a, 64, 1),  # longest input to the block update
    (0x082771e8, 9, 4),  # indexed words including null slots
    (0x082771fc, 2, 4), (0x08277210, 2, 4),  # two pairs, including nulls
    (0x082873d4, 12, 15),  # signed state transitions
    (0x0828da8c, 17, 1),  # code-length offsets
    (0x08291324, 8, 2),  # even offsets through 14
)
# Load, first index, count, stride, optional byte displacement.
# Tables with independently bounded fields already partly defined.
PARTIAL_TABLES = (
    (0x00023316, 0, 17, 1, 0x0002331a + 4),  # formatter flags from space to digit zero
    (0x082623d6, 0, 7, 1),  # format selector, both switches have seven arms
    (0x04010702, 0, 12, 2), (0x0401123c, 0, 5, 2, -12),  # key and result
    (0x04065028, 0, 18, 8),  # key and nullable word
    (0x08247fc0, 0, 16, 24), (0x08249920, 0, 16, 36),  # name records
    (0x08250db6, 0, 8, 1),  # bit position within the byte
    (0x0808aa64, 0, 5, 4),  # initializer mirrored by the field stores
    (0x080b8144, 0, 3, 4),  # base and two indexed colour words
    (0x081bf9a2, 0, 1, 8),  # resource and parameter
    (0x0001ed04, 0, 1, 4, -4),  # default configuration enum

    (0x0400e472, 0, 13, 4),  # index checked before loading the pointer
    (0x0401337e, 0, 11, 4), (0x040155f4, 0, 11, 4),  # callbacks, including null slots
    (0x0818d15c, 0, 34, 8),  # search results
    (0x0801c11c, 2, 10, 4),  # repeated parameter between two groups of word loads
    (0x081b8ba8, 0, 3, 12),  # nullable callback triples
    (0x081abf9e, 0, 1, 12, -12),  # first of three sets of resource IDs
    (0x0803f016, 0, 4, 2),  # three UTF-16 characters followed by a terminator
    (0x0828fd82, 0, 1, 8, -24),  # matching eight-byte slot
    (0x04016a64, 16, 1, 16),  # complete terminal record with ID 92
    (0x040638cc, 3, 1, 12),  # terminal ID 47 and two empty fields
    (0x08040c80, 0, 1, 10), (0x0803b2b0, 0, 1, 10),  # style word followed by colour halfwords
    (0x082192ea, 0, 4, 8, -32),  # keys 10 through 13 with a common resource
    (0x080aebee, 0, 3, 4, -12),  # three complementary resources from the same module
    (0x000221a8, 12, 1, 24),  # sentinel with identical final two fields
    (0x040659e4, 0, 3, 20),  # index, three parameters and a shared pointer
    (0x0800b992, 0, 76, 12, 4),  # indices 0 through 75
    (0x08016eca, 0, 7, 1),  # weekday masks
    (0x080f238a, 0, 1, 3),  # identity weights
    (0x081eafc8, 0, 23, 8),  # ID and name pairs, including the last stored pair

    (0x04076e7e, 3, 1, 8),  # fourth result
    (0x0804b01a, 10, 1, 12, -132), (0x0804ae8e, 19, 1, 12),
    (0x08247bf6, 23, 1, 8), (0x08247f4c, 8, 1, 8, 192),
    (0x0825348a, 7, 1, 32), (0x0825aaf0, 17, 1, 2),
    (0x00010ef0, 1, 1, 20),
    (0x04065eb8, 8, 1, 40, 64),
    (0x08039bc8, 128, 1, 2),  # cumulative days at the end of year 128
    (0x04060568, 533, 1, 8), (0x0405f818, 494, 1, 16),
    (0x080028d6, 893, 1, 12), (0x080028d0, 22, 1, 12),
    (0x08003778, 161, 1, 6), (0x08098d7e, 69, 1, 4),
    (0x080c938c, 229, 1, 8), (0x082191fc, 229, 1, 8),
    (0x08217408, 778, 1, 8), (0x08217434, 388, 1, 8),
    (0x081a4cd0, 21, 1, 18), (0x081a4c9a, 4, 1, 18),
)
LITERAL_SLICES = (
    (0x00020d24, 0, 1, 16, 44),  # second contiguous RAM range
    (0x0821a1a0, 0, 3, 2, 4),  # terminated UTF-16 conversion specifier
    (0x080be41e, 0, 1, 2, -218),  # rule zero
    (0x080be22e, 38, 1, 2, -94), (0x080be22e, 38, 1, 2),  # accepting state
    (0x082096f6, 0, 33, 2, 2),  # fixed-length mask and terminator
    (0x0404cb5a, 0, 4, 1, 8),  # fifth four-channel bank
    (0x0404ceec, 0, 4, 4, -4), (0x0404cf10, 0, 4, 8, 16),
    (0x0404c774, 0, 8, 1, 16),  # fifth eight-channel bank
    (0x08018c42, 1, 2, 4), (0x0820f010, 0, 2, 4, -6),  # paired loads
    (0x00025e7a, 0, 1, 8, 0x00025e80 + 4),  # double precision infinity
    (0x0403df3c, 0, 5, 8, 16),  # mask and handler pairs with empty sentinel
    (0x000285c4, 0, 1, 28, 0x000285c8 + 8 - 4),  # C numeric locale
    (0x00028614, 0, 1, 272, 0x00028618 + 8 - 4),  # classification locale
    (0x04047c34, 0, 51, 1, 102),  # slots indexed by frame modulo 51
    (0x0801dbe6, 0, 7, 4, -176),  # weekday resources
    # PC plus the loaded displacement less the bias in the address calculation.
    (0x000252b0, 0, 5, 12, 0x000252b4 + 4 - 186),
    (0x000252d6, 0, 4, 16, 0x000252da + 4 - 164),
    (0x08200290, 0, 3, 32, 20),  # power levels by band
    (0x0820669e, 12, 5, 12), (0x0820669e, 20, 1, 12),  # original rows and empty slot
    # Getters return a count and a pointer at a byte displacement from the literal.
    (0x0001ed04, 0, 1, 4, -8), (0x00020d24, 0, 1, 16, 28), (0x00020d2e, 0, 1, 16, 12),
    # Month lengths with slot zero, then cumulative offsets without it.
    (0x040049ca, 6, 26, 2), (0x0400518e, 32, 24, 2),
    (0x040379a6, 0, 9, 12), (0x040379b0, 0, 6, 16, 108),
    (0x040379bc, 0, 3, 12, 204), (0x040379c8, 0, 3, 12, 240),
    (0x04037ec8, 19 * 4 + 1, 3, 4),  # last record after the separately indexed key
    (0x0404a448, 0, 3, 6, -12),  # three fixed copies
    (0x04051390, 114, 65, 1),  # channel masks
    (0x08003a5e, 0, 9, 2, -92),  # three rows of three halfwords
    (0x08003a6e, 0, 9, 4, -72), (0x08003a78, 0, 9, 4, -36), (0x08003a58, 0, 9, 4),
    (0x0802dbf0, 25, 16, 4),  # resource IDs at literal base + 100
    # The reciprocal lookup shares its high indices with a larger table.
    *((0x080f1b6a, i, 1, 4) for i in range(16)),
    # The word lookup already covers through the last result. Its key is read separately.
    (0x0818f814, 0, 1, 2, 192 + 52 * 8 + 4),
    (0x0818f874, 4, 20, 8),  # key and result records at byte offset 32
    (0x08200a10, 48, 51, 1),  # remainder modulo 51
    (0x0820669e, 0, 12, 12), (0x0820669e, 17, 3, 12), (0x082066ba, 21, 5, 12),
    (0x08206d66, 0, 11, 6, 96), (0x08206d34, 0, 10, 3, 162), (0x08206d00, 0, 12, 2, 192),
    (0x0825fcb0, 28, 129, 4),  # magnitude thresholds
    (0x08288fa0, 4, 1, 4), (0x08288fb0, 4, 1, 4),  # optional script mappings
    (0x08288f84, 4, 1, 4), (0x08288fd8, 4, 1, 4),
    (0x0828fd82, 0, 2, 8, -16), (0x0828fc60, 0, 8, 9),  # returned byte strings
)
# Literal load, two signed byte offsets, count per array, stride.
LITERAL_PAIRS = (
    (0x08039be2, -26, 0, 13, 2),  # cumulative days with year totals
    (0x04035054, -36, 0, 3, 12),  # three selections in each mode
    (0x080490aa, -48, 0, 4, 12),  # paired menu lookups
    (0x080aa854, -44, 0, 3, 4), (0x080aa862, -76, -32, 8, 4),
    (0x080aa876, -184, -176, 2, 4), (0x080aa886, 12, 28, 4, 4),
    (0x080aa8dc, 84, 152, 7, 4), (0x080aa8ec, 44, 112, 10, 4),
    (0x080aa900, 204, 248, 5, 4), (0x080aa910, 180, 224, 6, 4),
    (0x080be5d2, -128, 0, 128, 1),  # primary and escaped 7-bit codes
    (0x080be22e, -94, 0, 38, 2),    # default reductions and action bases
    (0x080be22e, -216, -154, 30, 2),  # left sides and lengths, starting at rule one
    (0x080be22e, -16, 78, 8, 2),    # default destinations and goto bases
    (0x0825fb30, 64, 190, 63, 2),   # cosine and negative sine by transform stage
)
# A second consumer has its own copy of a bounded table. Require a full match.
LITERAL_COPIES = ((0x0810e87a, 0x0810b992, 2 * 16, 4), (0x0825823e, 0x0826603a, 89, 4))
CODE = "ps", "kern", "user"     # the segments Code discovery counts
COMPUTED = progress.ROOT / "docs" / "computed-calls.csv"   # each computed call: tools/indirect.py
ERRORS = progress.ROOT / "docs" / "errors.csv"              # the errors Ghidra noted, and why
# what Ghidra says of an error, and what we call it
ERROR_KINDS = [("Unable to resolve constructor", "undecodable"), ("conflicting data", "data"),
               ("conflicting instruction", "instruction"), ("inconsistent instruction prototype", "mode"),
               ("non-existing memory", "no_memory"), ("repeated byte instructions", "repeated")]
# why an error doesn't stand for something wrong in what is counted, each
# checked against the project and the runs (reason_holds())
REASONS = {"loose": "the flow that failed is of code that no function has and that never ran",
           "loose_caller": "the flow that failed is of a function that never ran, which only code in no function calls",
           "after_call": "the flow that failed goes on after a call, into data or the start of another function",
           "image": "the flow that failed is of code the first boot stage copies to run elsewhere (images())",
           "mixed": "the flow that failed is in a function that never ran and has code of both modes on that flow"}
ERROR_PROGRAMS = ledger.MAIN, *segments.PROGRAMS


# the project

def main_program(dump):
    return segments.Program(ledger.MAIN, segments.load(dump), [], [("bss", *BSS)])


def every_program(dump):
    return [main_program(dump), *segments.programs(dump)]


def inside(parts, address):
    return any(s.address <= address < s.address + len(s.data) for s in parts)


_THUMB_CALL_RE = re.compile(rb"(?=(.[\xf0-\xf7].[\xe8-\xef\xf8-\xff]))", re.DOTALL)


def veneers(parts, target=None):
    """The veneers in some segments, or those that jump to an address."""
    code = struct.pack("<I", VENEER) + (b"" if target is None else struct.pack("<I", target))
    out = []
    for s in parts:
        data, at = s.data, 0
        while (at := data.find(code, at)) >= 0:
            if not at & 3:
                out.append(s.address + at)
                at += 4
            else:
                at += 4 - (at & 3)
    return out


def thumb_calls(parts):
    """(segment, address, target, 1 when it stays Thumb) of everything that is a
    Thumb call in some segments, or looks like one."""
    unpack = struct.unpack_from
    for s in parts:
        if not s.flags & segments.PF_X:
            continue
        data, base = s.data, s.address
        limit = (len(data) // 2) * 2 - 2
        for m in _THUMB_CALL_RE.finditer(data):
            off = m.start()
            if off & 1 or off >= limit:
                continue
            high, low = unpack("<HH", data, off)
            address, thumb = base + off, low >> 12 & 1
            target = address + 4 + ((high & 0x7ff) << 12 | (low & 0x7ff) << 1) - ((high & 0x400) << 13)
            yield s, address, target if thumb else target & ~3, thumb


def switches(parts):
    """(call, table, its size, where it jumps to) of the switches in some
    segments: a byte with the number of cases, for each the halfwords from the
    table to its code, and those of all other cases."""
    helpers = {SWITCH8, *veneers(parts, SWITCH8)}
    for s, call, target, thumb in thumb_calls(parts):
        if thumb or target not in helpers:
            continue
        table = call + 4
        data = s.data[table - s.address:]
        if not data or len(data) < data[0] + 2:
            continue
        size = data[0] + 2
        targets = {table + 2 * offset for offset in data[1:size]}
        if table + size <= min(targets) and max(targets) < table + len(data):   # else it is no call but data
            yield call, table, size, sorted(targets)


def inline_switches(parts):
    """(site, table, size, targets) of inline Thumb halfword switch tables:
    cmp rX, #N; blo @d; ... @d: lsls rX, rX, #1; add rX, pc; ldrh rX, [rX, #4];
    lsls rX, rX, #1; add pc, rX followed by N halfword offsets."""
    for s in parts:
        if not s.flags & segments.PF_X:
            continue
        data, base = s.data, s.address
        end = len(data)
        for reg in range(8):
            seq = struct.pack("<5H", 0x0040 | (reg << 3) | reg, 0x4478 | reg,
                              0x8880 | (reg << 3) | reg, 0x0040 | (reg << 3) | reg, 0x4487 | (reg << 3))
            at = 0
            while (at := data.find(seq, at)) >= 0:
                if at & 1:
                    at += 1
                    continue
                count = None
                for back in range(4, min(14, at + 2), 2):
                    cmp_h, br_h = struct.unpack_from("<2H", data, at - back)
                    if cmp_h >> 8 == (0x28 | reg) and br_h >> 8 == 0xd3:
                        disp = br_h & 0xff
                        if disp >= 0x80:
                            disp -= 0x100
                        if at - back + 2 + 4 + 2 * disp == at:
                            count = cmp_h & 0xff
                            break
                if count and at + 10 + 2 * count <= end:
                    site = base + at + 8
                    table = site + 2
                    size = 2 * count
                    offs = struct.unpack_from(f"<{count}H", data, at + 10)
                    targets = {site + 4 + 2 * o for o in offs}
                    if table + size <= min(targets) and max(targets) < base + end:
                        yield site, table, size, sorted(targets)
                at += 2


def arm_switches(parts):
    """(site, table, size, targets) of ARM pc-relative jump tables (ARM_SWITCHES)."""
    for site, table, size in ARM_SWITCHES:
        s = next((p for p in parts if p.address <= table and table + size <= p.address + len(p.data)), None)
        if s is None or not inside(parts, site):
            continue
        words = struct.unpack_from(f"<{size // 4}i", s.data, table - s.address)
        yield site, table, size, sorted({(site + 8 + w) & 0xffffffff for w in words})


def of_main(program):
    """The segments of a program that are the main program's."""
    return [s for s in program.parts if program.name == ledger.MAIN or s.name in program.shared]


def here(program, name, address):
    """Whether an address of the program of that name is one of this program's."""
    return inside(program.parts if name == program.name else of_main(program) if name == ledger.MAIN else [], address)


def code_at(parts, address, size):
    """The instruction of that size there."""
    return next(int.from_bytes(s.data[address - s.address:][:size], "little") for s in parts if inside([s], address))


def tail_calls(parts, seeds):
    """address -> 1 for Thumb, of the blocks that start with a push of lr and that
    an unconditional branch leads to. A function can start with a condition and
    push after it, but it doesn't branch to its own push."""
    ran, found = {(address, thumb) for address, thumb, _, _ in seeds}, {}
    for address, thumb, size, _ in seeds:
        width, end = (2, address + size) if thumb else (4, address + size)
        code = code_at(parts, end - width, width)
        if code >> (11 if thumb else 24) != (0b11100 if thumb else 0xea):
            continue
        bits = 11 if thumb else 24
        offset = code & (1 << bits) - 1
        target = end + width + width * (offset - ((offset >> bits - 1) << bits))
        if (target, thumb) in ran:
            push = code_at(parts, target, width)
            if push >> 8 == 0xb5 if thumb else push & 0xffff4000 == 0xe92d4000:
                found[target] = thumb
    return found


def entries(program, seeds, rows, more=()):
    """address -> 1 for Thumb, of the functions: what was called in a run or
    branched to at another's end, the veneers that ran, what the ledger has,
    and what was called in the blocks more (of the extra runs). A label in
    the ledger is none."""
    found = {address: thumb for address, thumb, _, called in more if called}
    found.update((address, thumb) for address, thumb, _, called in seeds if called)
    found.update(tail_calls(program.parts, seeds))
    ran = {(address, thumb) for address, thumb, _, _ in seeds}
    found.update((address, 0) for address in veneers(program.parts) if (address, 0) in ran)
    found.update((row.key[1], int(row.kind == "thumb")) for row in rows if row.kind != "label")
    labels = {row.key[1] for row in rows if row.kind == "label"}
    return {address: thumb for address, thumb in sorted(found.items()) if address not in labels}


def plan(program, blocks, folder, rows=(), calls=(), marks=(), measure=False):
    """The lines tools/ghidra/Build.java reads. What is the main program's is
    seeded with the main program's blocks, and a function of the main
    program starts where the extra runs called too. calls: where computed
    calls went in the runs, as coverage.runs() has them; marks: the functions
    that don't return (ledger.load_noreturn())."""
    parts, main = program.parts, of_main(program)
    seeds = [block for name in dict.fromkeys((program.name, ledger.MAIN)) for block in blocks[name]
             if here(program, name, block[0])]
    rows = [row for row in rows if here(program, row.program, row.key[1])]
    labels = {row.key[1] for row in rows if row.kind == "label"}
    kinds = {row.address: row.kind for row in rows}
    letters = [(segments.PF_R, "r"), (segments.PF_W, "w"), (segments.PF_X, "x")]
    lines = [("measure", 1)] if measure else []
    lines.append(("first", parts[0].name))
    for s in parts[1:]:
        flags = FLAGS.get(s.name) or "".join(letter for bit, letter in letters if s.flags & bit)
        lines.append(("bytes", s.name, hex(s.address), flags, folder / s.name))
    lines += [("blank", name, hex(address), "rw", hex(size)) for name, address, size in program.blank]
    lines += [("blank", f"io_{address:08x}", hex(address), "rwv", hex(size)) for address, size in IO]
    lines += [("run", hex(address), thumb, size) for address, thumb, size, _ in seeds]
    lines += [("code", hex(address), thumb) for target, thumb in CODE_MODE.items()
              for name, address in (segments.split(target),) if here(program, name or ledger.MAIN, address)]
    lines += [("data", hex(address), size) for address, size in DATA.items() if inside(main, address)]
    if program.name == ledger.MAIN:
        lines += [("data", hex(start), end - start) for start, end in boot_images(parts)]
    for _, call, target, thumb in thumb_calls(parts):
        if thumb and TERMINAL_CALLS.get(call) == target and inside(main, call):
            lines.append(("terminal", hex(call)))
            if call == 0x00025154 and inside(main, call - 8):
                lines.append(("interwork", hex(call - 4), hex(call)))
        elif thumb and target in labels:
            lines.append(("jump", hex(call)))
    if inside(main, SWITCH8):
        lines += [("fixup", hex(address), FIXUP) for address in (SWITCH8, *veneers(parts, SWITCH8))]
        lines += [("switch", hex(call), hex(table), size, *map(hex, targets)) for call, table, size, targets in switches(parts)]
    lines += [("switch", hex(call), hex(table), size, *map(hex, targets)) for call, table, size, targets in inline_switches(parts)]
    lines += [("arm_switch", hex(call), hex(table), size, *map(hex, targets)) for call, table, size, targets in arm_switches(main)]
    lines += [("call", hex(call), hex(end)) for call, end in CALLS.items() if inside(main, call)]
    lines += [("noreturn", hex(segments.split(m.address)[1]), int(kinds[m.address] == "thumb")) for m in marks
              if m.address in kinds]
    called = blocks.get(coverage.RAN_EXTRA, ()) if program.name == ledger.MAIN else ()
    lines += [("entry", hex(address), thumb) for address, thumb in entries(program, seeds, rows, called).items()]
    lines += [("target", hex(site), thumb, hex(target), to_thumb) for site, thumb, target, to_thumb in ran_calls(program, calls)]
    return "".join("\t".join(map(str, line)) + "\n" for line in lines)


def ran_calls(program, calls):
    """(site, 1 for Thumb, target, 1 for Thumb) of the computed calls of the
    runs (coverage.runs()) that went from the program to the program."""
    return sorted({(site, thumb, target, to_thumb) for name, site, thumb, to, target, to_thumb in calls
                   if name == to and here(program, name, site) and here(program, name, target)})


def logged(programs, stats, calls):
    """How many computed calls of the runs (coverage.runs()) went where:
    to a function start of the program that the project has a reference to
    from the site, with the Thumb bit the run had (made), or not (missing),
    and to another program (elsewhere, which no reference can name)."""
    found = collections.Counter()
    for program in programs:
        if program.name not in stats:
            continue
        mine = {key for key in calls if key[0] == program.name}
        built, targets = set(ran_calls(program, mine)), stats[program.name].targets
        for name, site, thumb, to, target, to_thumb in mine:
            if to != name or (site, thumb, target, to_thumb) not in built:
                found["elsewhere"] += 1
            else:
                found["made" if (target, 1, to_thumb) in targets.get(site, ()) else "missing"] += 1
    return dict(sorted(found.items()))


def apply_ledger(ghidra, program, folder, rows):
    """Apply the ledger's names to program inside an open headless.Session."""
    mine = [r for r in rows if r.program == program.name]
    asked, answer = folder / "ledger_read", folder / "ledger_state"
    asked.write_text(ledger.to_ghidra(r.address for r in mine))
    ghidra.run("Ledger.java", asked, answer, "read", answer=answer)
    state = ledger.from_ghidra(answer.read_text(), program.name)
    changes, found = ledger.plan_apply(mine, state, False)
    ledger.stop_on(found and [*found, "nothing applied: export first, or apply --force to lose these"])
    if changes:
        write_asked, write_answer = folder / "ledger_write", folder / "ledger_after"
        write_asked.write_text(ledger.to_ghidra(changes, changes))
        ghidra.run("Ledger.java", write_asked, write_answer, "write", answer=write_answer)
        after = ledger.from_ghidra(write_answer.read_text(), program.name)
        wrong = [a for a, symbol in changes.items() if not after[a].now == after[a].base == symbol]
        ledger.stop_on([f"{a}: Ghidra has {ledger.show(after[a].now)}" for a in wrong])
    print("\n".join([*ledger.kind_notes(mine, state), f"{len(changes)} names changed in Ghidra"]))


def build(project, programs, blocks, reads=(), calls=(), measure=False, shared=None, with_ledger=False):
    """Import each program, analyse it and add what Ghidra doesn't find
    alone, in one Ghidra for each (headless.Session). reads: what the runs
    read, calls: where their computed calls went, both as coverage.runs() has
    them. With measure the project is not kept, and this returns program ->
    what tools/ghidra/Stats.java says of it. With with_ledger the ledger's
    names are applied in the same session. shared: a Shared of builds with
    the same inputs."""
    if project.exists() or project.with_suffix(".rep").exists():
        raise SystemExit(f"{project} is already there")
    project.parent.mkdir(parents=True, exist_ok=True)
    rows = ledger.load()
    marks = ledger.load_noreturn(rows)
    found = {}
    for program in programs:
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp) / "parts"
            folder.mkdir()
            for s in program.parts[1:]:
                (folder / s.name).write_bytes(s.data)
            named = Path(tmp) / program.name        # the file names the program
            named.write_bytes(program.parts[0].data)
            planned = plan(program, blocks, folder, rows, calls, marks, measure=measure)
            (folder / "plan").write_text(planned)
            with headless.Session(project, "-import", named, "-loader", "BinaryLoader", "-processor", PROCESSOR,
                                  "-cspec", "default", "-preScript", "Build.java", folder / "plan", folder / "built",
                                  answer=folder / "built", write=not measure) as ghidra:
                if "\nnoreturn\t" in planned:
                    ghidra.run("Returns.java", folder / "returns", answer=folder / "returns")
                if program.name == ledger.MAIN:
                    ran = [(address, size) for address, _, size, _ in blocks[program.name]]
                    also = [(address, size) for address, _, size, _ in blocks.get(coverage.RAN_EXTRA, ())]
                    noreturn_addrs = {segments.split(m.address)[1] for m in marks
                                      if here(program, segments.split(m.address)[0] or ledger.MAIN, segments.split(m.address)[1])}
                    labels = {r.key[1] for r in rows if r.program == ledger.MAIN and r.kind == "label"}
                    grow(ghidra, program, folder, gaps.data_reads(reads, ran_blocks(blocks)), ran, shared, also,
                         gaps.copy_reads(gaps.Image(program.parts), reads, ran_blocks(blocks)),
                         noreturn=noreturn_addrs, far_jumps=labels)
                if with_ledger:
                    apply_ledger(ghidra, program, folder, rows)
                if measure:
                    ghidra.run("Stats.java", folder, answer=folder / program.name)
                    found[program.name] = (folder / program.name).read_text()
    return found


def ran_blocks(blocks):
    """The blocks of the main program that ran: in the scenarios, and in the
    extra runs, which are not counted as executed but are code that ran."""
    return [*blocks[ledger.MAIN], *blocks.get(coverage.RAN_EXTRA, ())]


class Shared:
    """What the builds of one run work out from a listing of Ghidra's, for
    each listing once: the builds of a program that agree reach the same
    listings at about the same time, and Python works out one thing at a
    time (#93). Only for builds of the same programs and runs."""

    def __init__(self):
        self.lock, self.found = threading.Lock(), {}

    def once(self, key, work):
        """What work() gives, from the first build that asked with key (a
        tuple of strings) while the others wait for it."""
        key = hashlib.sha256("\0".join(key).encode()).digest()
        with self.lock:
            future, mine = self.found.get(key), False
            if future is None:
                future, mine = self.found.setdefault(key, concurrent.futures.Future()), True
        if mine:
            try:
                future.set_result(work())
            except BaseException as e:
                future.set_exception(e)
        return future.result()


def grow(ghidra, program, folder, accesses=(), ran=(), shared=None, also=(), copies=(),
         noreturn=frozenset(), far_jumps=frozenset()):
    """Give the program the functions tools/gaps.py finds in its gaps, until it
    finds no more, then the data it finds in what is left. ghidra: the
    headless.Session of the program; accesses: (address, size) of what the runs
    read of it as data; ran: (address, size) of its blocks that ran; shared: a
    Shared of builds with the same inputs, which then work out what a listing
    of the same round holds once; also: (address, size) of the blocks that ran
    in the extra runs, which get no data either; copies: (address, size) of
    what the runs read by copies (gaps.copy_reads()). First it takes away
    what the runs contradict (gaps.contradicted())."""
    shared = shared or Shared()
    parts = program.parts
    image = gaps.Image(parts)
    read = {byte for address, size in accesses for byte in range(address, address + size)}
    helpers = {SWITCH8, *veneers(parts, SWITCH8)}
    cases = {call: (table, size, targets) for call, table, size, targets in [*switches(parts), *inline_switches(parts)]}
    noreturn_all = set(noreturn) | {v for a in noreturn for v in veneers(parts, a)}
    protected = [(a, a + sz) for a, sz in DATA.items() if inside(parts, a)] + boot_images(parts)
    sources = [s.name for s in parts if s.name != "rsrc"]
    found, tried, targets, made, to_clear, to_resume, resumed = {}, set(), [], set(), [], [], set()
    for n in range(ROUNDS + 1):
        places = [(place, function) for place, function in INSIDE.items() if inside(parts, place)] if n == 0 and program.name == ledger.MAIN else ()
        (folder / "grow").write_text(gaps.plan(found, targets=targets, inside=places, clear=to_clear, resume=to_resume))
        listing = folder / f"listing{n}"
        ghidra.run("Grow.java", folder / "grow", listing, "bin", answer=listing)
        raw = listing.read_bytes()
        digest = hashlib.sha256(raw).hexdigest()
        known = shared.once(("parse", program.name, str(n), digest), lambda: gaps.parse(raw))
        if n == 0:          # first what the runs contradict goes
            wrong = shared.once(("wrong", program.name, digest), lambda: gaps.contradicted(
                known, {b for a, size in [*ran, *also] for b in range(a, a + size)}, read))
            if wrong:
                (folder / "grow").write_text(gaps.plan({}, clear=wrong))
                listing = folder / "cleared"
                ghidra.run("Grow.java", folder / "grow", listing, "bin", answer=listing)
                raw = listing.read_bytes()
                digest = hashlib.sha256(raw).hexdigest()
                known = shared.once(("parse", program.name, "cleared", digest), lambda: gaps.parse(raw))

        def find_step():
            f = gaps.Finder(parts, known, helpers, images(parts), sources, read, cases, ran,
                            image=image, noreturn=noreturn_all, protected=protected, far_jumps=far_jumps)
            fns = f.functions()
            bclear, bresume = gaps.blocked_flows(image, known, f.clearable, helpers, read, cases, f.ran, f.avoid,
                                                 noreturn_all, far_jumps)
            return fns, f.cleared, bclear, bresume

        found, fn_clear, b_clear, b_resume = shared.once(("functions", program.name, str(n), digest), find_step)
        found = {address: v for address, v in found.items() if address not in tried}    # what Ghidra refused
        tried |= found.keys()
        to_resume = [r for r in b_resume if r not in resumed]
        resumed.update(to_resume)
        to_clear = sorted(set(fn_clear if found else ()) | set(b_clear if to_resume else ()))
        targets = []
        calls_file = folder / f"calls{n}" / program.name
        if not found and not to_resume and program.name == ledger.MAIN:
            targets = [t for t in code_targets(ghidra, program, folder / f"calls{n}", known, shared=shared,
                                               listing_text=digest, image=image, cases=cases) if t not in made]
        made.update(targets)
        if not found and not to_resume and not targets:
            leaf, leaf_clear = shared.once(
                ("leaf", program.name, str(n), digest),
                lambda: gaps.leaf_partitions(parts, known, helpers, images(parts), read, cases, ran,
                                             image=image, noreturn=noreturn_all, protected=protected,
                                             far_jumps=far_jumps))
            if leaf:
                (folder / "grow").write_text(gaps.plan(leaf, clear=leaf_clear))
                listing = folder / "leaf"
                ghidra.run("Grow.java", folder / "grow", listing, "bin", answer=listing)
                raw = listing.read_bytes()
                digest = hashlib.sha256(raw).hexdigest()
                known = shared.once(("parse", program.name, "leaf", digest), lambda: gaps.parse(raw))
            avoid = images(parts) + [(address, address + size) for address, size in [*ran, *also]]     # what ran is code
            bodies, jumps, copy_fns, descriptors, tagged, infunc = {}, {}, None, None, None, ()
            if program.name == ledger.MAIN and calls_file.exists():
                call_stats = parse_stats(calls_file.read_text())
                if call_stats.bodies:
                    bodies = call_stats.bodies
                    jumps = {**call_stats.jumps, **{call: targets_ for call, (_, _, targets_) in cases.items()},
                             **{call: targets_ for call, _, _, targets_ in arm_switches(parts)}}
                    copy_fns, descriptors, tagged = data_rules(parts, image)
                    infunc = shared.once(("infunc", program.name, str(n), digest),
                                         lambda: gaps.in_function_code(image, parts, known, bodies, helpers, read,
                                                                       cases, ran, images(parts), noreturn_all, far_jumps))
            def data_step():
                clear_loose = []
                items = gaps.data(parts, known, accesses, avoid, sources, image=image, copies=copies,
                                  bodies=bodies, jumps=jumps, copy_fns=copy_fns, descriptors=descriptors,
                                  tagged=tagged, clear_out=clear_loose, infunc=infunc)
                return items, clear_loose

            data, clear_loose = shared.once(("data", program.name, str(n), digest), data_step)
            if infunc:
                infunc_bytes = {b for a, sz, _, _ in infunc for b in range(a, a + sz)}
                data = [d for d in data if not infunc_bytes.intersection(range(d[0], d[0] + d[1]))]
                clear_loose = [c for c in clear_loose if not infunc_bytes.intersection(range(c[0], c[0] + c[1]))]
            (folder / "grow").write_text(gaps.plan({}, data, clear=clear_loose, infunc=infunc))
            ghidra.run("Grow.java", folder / "grow", folder / "data", "nodump", answer=folder / "data")
            return
    raise SystemExit(f"still more functions in the gaps after {ROUNDS} rounds")


def data_rules(parts, image):
    """(copy_fns, descriptors, tagged) for gaps.data() on the main program,
    built only for addresses present in parts."""
    from capstone import arm as A
    arg_regs = (A.ARM_REG_R0, A.ARM_REG_R1, A.ARM_REG_R2, A.ARM_REG_R3)
    copy_fns = {}
    for row in ledger.load():
        if row.program != ledger.MAIN or not inside(parts, row.key[1]):
            continue
        if row.name in COPY_LIBC:
            copy_fns[row.key[1]] = (A.ARM_REG_R1,)
        elif row.name in COMPARE_LIBC:
            copy_fns[row.key[1]] = (A.ARM_REG_R0, A.ARM_REG_R1)
    if inside(parts, MEMCPY_WRAPPER):
        copy_fns[MEMCPY_WRAPPER] = (A.ARM_REG_R1,)

    descriptors = {}
    for key, specs in (("commands", [COMMANDS]), ("shaping", [SHAPING]), ("quantizers", [QUANTIZERS]),
                       ("calendar", [CALENDAR]), ("clusters", CLUSTERS), ("transforms", TRANSFORMS),
                       ("scaler", [SCALER]), ("indexed_records", [RECORD_DIRECTORY]),
                       ("partial_tables", PARTIAL_TABLES),
                       ("rectangles", [(0x080b17de, 0x080b1848)]),
                       ("callback_slots", [(0x0828b6f4, 9, 2)]),
                       ("resource_runs", [(0x08210f58, 0x08211062, 0x08211328, 0x08115b5c)]),
                       ("id_triples", [(0x0800513e, 0x08119b70)]),
                       ("constant_copies", [(0x0801e624, 0x08139b24, 4), (0x08038d98, 0x082c4ebe, 2)]),
                       ("row_limits", [(0x080490ce, 4, 12)]),
                       ("comparison_strings", [(0x08258cd0, 4), (0x08274070, 4)]),
                       ("token_groups", [(0x082c7de4, 8)]),
                       ("vector_trailer", [(0x00010400, 0x040c486e)]),
                       ("state_trailer", [(0x00025336, 0x0002533a, 0x00015648)]),
                       ("payloads", [(0x081096c6, 36)]), ("vector_limits", [(0x04029bb4, 0x0800adfa)]),
                       ("halfword_maps", [(0x0825dbfe, 2153, 0x0822ce06)]), ("halfword_switch", [HALFWORD_SWITCH]),
                       ("shared_literals", [SHARED_LITERAL]), ("fixed_factors", [FIXED_FACTORS]),
                       ("address_pair", [ADI_WORDS]), ("relative_entry", [RELATIVE_ENTRY]),
                       ("pool_pointer", [POOL_POINTER]), ("pool_factor", [POOL_FACTOR]),
                       ("literal_tables", LITERAL_TABLES), ("literal_slices", LITERAL_SLICES),
                       ("tag_banks", [TAG_BANKS]), ("text_markers", [TEXT_MARKERS]),
                       ("shape_directory", [SHAPE_DIRECTORY]), ("drawing_masks", [DRAWING_MASKS]),
                       ("coefficient_banks", [COEFFICIENT_BANKS]),
                       ("mask_words", MASK_WORDS),
                       ("literal_pairs", LITERAL_PAIRS), ("literal_copies", LITERAL_COPIES),
                       ("zero_key", [COMBINING_MARKS]), ("power_config", [POWER_CONFIG]),
                       ("bidi", BIDI), ("input_maps", [INPUT_MAPS]), ("ram_menu_items", [RAM_MENU_ITEMS])):
        descriptors[key] = [spec for spec in specs if inside(parts, spec[0])]
    descriptors["module_records"] = [site for site in MODULE_RECORDS if inside(parts, site)]
    descriptors["replicas"] = [spec for spec in REPLICAS if inside(parts, spec[0]) and inside(parts, spec[2])]
    descriptors["empty_prefixes"] = [site for site in EMPTY_PREFIXES if inside(parts, site)]
    descriptors["short_names"] = [spec for spec in SHORT_NAMES if inside(parts, spec[0])]
    descriptors["end_pairs"] = [spec for spec in END_PAIRS if inside(parts, spec[0])]
    if inside(parts, POWER_LEVELS):
        descriptors["power_levels"] = [POWER_LEVELS]
    descriptors["format_prefixes"] = [sites for sites in FORMAT_PREFIXES if inside(parts, sites[0])]
    if inside(parts, COMPRESSED_HEADER):
        descriptors["compressed_stream"] = [COMPRESSED_HEADER]
    if inside(parts, EXTRA_WINDOW):
        descriptors["extra_window"] = [EXTRA_WINDOW]
    if inside(parts, FOUR_CHAR_TAGS):
        descriptors["four_char_tags"] = [FOUR_CHAR_TAGS]
    if inside(parts, INVERSE_ALPHABET[0]):
        descriptors["inverse_alphabet"] = [INVERSE_ALPHABET]
    if inside(parts, PROFILE_DIRECTORY):
        descriptors["profile_directory"] = [PROFILE_DIRECTORY]
    if inside(parts, DISPATCH_GROUP[0]):
        descriptors["dispatch_group"] = [DISPATCH_GROUP]
    if inside(parts, DIVISION_SEEDS):
        descriptors["division_seeds"] = [DIVISION_SEEDS]
    if inside(parts, DRIVER_DIRECTORY):
        descriptors["driver_directory"] = [DRIVER_DIRECTORY]
    if inside(parts, CLOCK_TABLES):
        descriptors["clock_tables"] = [CLOCK_TABLES]
    if inside(parts, MENU_LISTS):
        descriptors["menu_lists"] = [MENU_LISTS]
    registered = []
    if inside(parts, JPEG_HUFFMAN_LOAD):
        registered.append((JPEG_HUFFMAN_LOAD, A.ARM_REG_R0, A.ARM_REG_R1, 4))
    if inside(parts, NV_LEN_REG):
        registered.append((NV_LEN_REG, A.ARM_REG_R1, A.ARM_REG_R2, 2))
    if inside(parts, DECOMPRESS_FN):
        registered.append((DECOMPRESS_FN, A.ARM_REG_R0, A.ARM_REG_R1, 1))
    if registered:
        descriptors["registered"] = registered
    if all(inside(parts, a) for a in KEYMAP_LOOKUPS):
        descriptors["fixed_from_tables"] = [(KEYMAP_LOOKUPS, 4, KEYMAP_SIZE)]
    if inside(parts, KEYMAP_DISPATCH):
        descriptors["returned_fixed"] = [(KEYMAP_DISPATCH, KEYMAP_SIZE)]
    ro_ram = [spec for spec in RO_RAM_DESCRIPTORS if inside(parts, spec[0])]
    if ro_ram:
        descriptors["ro_ram"] = ro_ram
    if inside(parts, BITMAP_FN) and inside(parts, BITMAP_DATA):
        descriptors["bitmap"] = [(BITMAP_FN, BITMAP_DATA, 2)]
    if all(inside(parts, a) for a in (SUBTABLE_FN, SUBTABLE_INDEX, SUBTABLE_DATA)):
        descriptors["count_prefixed"] = [(SUBTABLE_FN, SUBTABLE_INDEX, 2, 2, SUBTABLE_DATA, 4)]
    if inside(parts, SOUNDBANK_HEADER):
        descriptors["headers"] = [(SOUNDBANK_HEADER, 0x38, SOUNDBANK_FIELDS)]
    if inside(parts, MENU_GROUP_REG):
        descriptors["menu_groups"] = [(MENU_GROUP_REG, A.ARM_REG_R1, 0x1c, 0, 4, 0x18, 0x28)]

    tagged = []
    if all(inside(parts, base) for _, base, _ in WINTAB_TABLES):
        word_counts = dict(WINTAB_INLINE)
        for tag0, base, count in WINTAB_TABLES:
            for i in range(count):
                w = image.word(base + 8 * i + 4)
                if w is not None:
                    word_counts[tag0 + i] = w
        descriptors["window_counts"] = word_counts
        for caller, reg_idx in WINTAB_CALLERS:
            if inside(parts, caller):
                tagged.append((caller, arg_regs[reg_idx], word_counts, WINTAB_END))
    return copy_fns, descriptors, tagged


def code_targets(ghidra, program, folder, listing, shared=None, listing_text=None, image=None, cases=None):
    """(site, 1 for Thumb, target, 1 for Thumb) of the computed calls of the
    program whose targets its code holds (indirect.from_the_code()), each
    where a function may start: not inside another function, data or an
    instruction, nor where code of the other mode is."""
    folder.mkdir(exist_ok=True)
    (folder / program.name).unlink(missing_ok=True)         # no answer from before
    ghidra.run("Stats.java", folder, "calls", answer=folder / program.name)
    calls_text = (folder / program.name).read_text()

    def solve():
        stats = parse_stats(calls_text)
        switch_jumps = {call: targets for call, (_, _, targets) in cases.items()} if cases is not None else {
            call: targets for call, _, _, targets in switches(program.parts)}
        jumps = {**stats.jumps, **switch_jumps}
        code, data = gaps.Units(listing.code), gaps.Units(listing.data)
        img = image if image is not None else gaps.Image(program.parts)

        def fits(address, thumb, size):
            if address in listing.code:
                return listing.code[address] == (size, thumb) and (
                    address in listing.functions or address in listing.loose or indirect.pushed(img, listing, address, thumb))
            return all(code.at(a) is None and data.at(a) is None for a in range(address, address + size))
        bounded = {call: n for call, (n, _) in ledger.load_bounds().items() if n}     # symbols/bounds.csv
        found = indirect.from_the_code(img, stats.calls, stats.targets, stats.code, stats.bodies, jumps, fits, bounded)
        spans = {(to, thumb): to + img.decode(to, thumb).size for _, _, to, thumb in found}
        clash = {a for a in spans for b in spans if a != b and a[0] < spans[b] and b[0] < spans[a]}
        return [t for t in found if t[2:] not in clash]         # no two instructions over each other

    if shared is not None and listing_text is not None:
        return shared.once(("targets", program.name, listing_text, calls_text), solve)
    return solve()


def images(parts):
    """(start, end) of what the first boot stage copies of the main program
    to run elsewhere: there, it is no code of the main program."""
    flash = next((s.data for s in parts if s.address == 0), b"")[BOOT_TABLE:BOOT_TABLE + 16 * ENTRIES]
    rows = struct.iter_unpack("<4I", flash) if len(flash) == 16 * ENTRIES else ()
    return sorted((source, source + size) for source, _, size, handler in rows if handler == COPY)


def boot_images(parts):
    """(start, end) of all that the first boot stage's table copies or
    decodes of the main program to run elsewhere: what images() has, and
    what UNPACK decodes, up to where its stream ends (flashmap.unpack()).
    In the main program it is data, the input of a copy or a decoder."""
    flash = next((s.data for s in parts if s.address == 0), b"")
    rows = struct.iter_unpack("<4I", flash[BOOT_TABLE:BOOT_TABLE + 16 * ENTRIES]) if len(flash) >= BOOT_TABLE + 16 * ENTRIES else ()
    packed = [(source, flashmap.unpack(flash, source, size)[1]) for source, _, size, handler in rows if handler == UNPACK]
    return sorted([*images(parts), *packed])


def keep(project, programs, blocks, reads=(), calls=()):
    """A project to work in: what is measured, with the ledger's names."""
    build(project, programs, blocks, reads, calls, with_ledger=True)


class Error(NamedTuple):
    """An error Ghidra noted."""
    address: int
    source: int | None      # the instruction whose flow failed
    after: int | None       # where it goes on after it, if it is a call
    at: str                 # what is at the address: function, data, code or none
    kind: str               # ERROR_KINDS
    source_thumb: int | None = None     # 1 for Thumb: the source,
    at_thumb: int | None = None         # the code at the address,
    owner_thumb: int | None = None      # the start of the source's function


class Stats(NamedTuple):
    segments: dict      # name -> [address, size, bytes of code, bytes of data, functions]
    bodies: dict        # function -> [(first, last address)]
    registers: dict     # register -> the functions that read or write it
    counts: dict
    calls: dict = {}    # computed call -> (1 for Thumb, its function or None)
    targets: dict = {}  # computed call -> [(target, 1 if a function starts there, 1 for Thumb)]
    code: dict = {}     # instruction of a function with a computed call -> (size, 1 for Thumb)
    jumps: dict = {}    # computed jump in such a function -> where it goes
    errors: list = []   # Error
    callers: dict = {}  # function with an Error's source -> the calls to it


def error_kind(words):
    return next((kind for text, kind in ERROR_KINDS if text in words), "other")


def parse_stats(text):
    """What tools/ghidra/Stats.java wrote."""
    stats = Stats({}, collections.defaultdict(list), collections.defaultdict(set), {}, {}, collections.defaultdict(list), {},
                  collections.defaultdict(list), [], collections.defaultdict(list))
    for line in text.splitlines():
        what, *f = line.split("\t")
        if what == "segment":
            stats.segments[f[0]] = [int(f[1], 16), *map(int, f[2:])]
        elif what == "body":
            entry, first, last = (int(x, 16) for x in f)
            stats.bodies[entry].append((first, last))
        elif what == "io":
            stats.registers[int(f[0], 16)].add(int(f[1], 16))
        elif what == "call":
            stats.calls[int(f[0], 16)] = int(f[1]), None if f[2] == "-" else int(f[2], 16)
        elif what == "target":
            stats.targets[int(f[0], 16)].append((int(f[1], 16), int(f[2]), int(f[3])))
        elif what == "code":
            stats.code[int(f[0], 16)] = int(f[1]), int(f[2])
        elif what == "jump":
            stats.jumps[int(f[0], 16)].append(int(f[1], 16))
        elif what == "error":
            stats.errors.append(Error(*(None if v == "-" else int(v, 16) for v in f[:3]), f[3], error_kind(f[7]),
                                      *(None if v == "-" else int(v) for v in f[4:7])))
        elif what == "caller":
            stats.callers[int(f[0], 16)].append(int(f[1], 16))
        else:
            stats.counts[f[0]] = int(f[1])
    return stats


def agreed(builds):
    """The first statistics that come out of two builds. 3 builds of 74 were
    different: a switch's cases were missing from a function's body in the two
    that were looked at, not the same function in both. The cause is open."""
    seen = []
    for stats in builds:
        if stats in seen:
            return stats
        seen.append(stats)
    raise SystemExit(f"no two of {len(seen)} builds agree")


def ask(project, needed=ledger.MAIN):
    """program -> Stats, of the programs in the project"""
    with tempfile.TemporaryDirectory() as tmp:
        folder = Path(tmp)
        headless.run(project, "-process", "-noanalysis", "-postScript", "Stats.java", folder, answer=folder / needed)
        return {path.name: parse_stats(path.read_text()) for path in folder.iterdir()}


# counting

def executed(bodies, blocks):
    """(functions a block starts in, how many blocks are in no function)"""
    ranges = sorted((first, last, entry) for entry, body in bodies.items() for first, last in body)
    starts = [first for first, _, _ in ranges]
    ran, outside = set(), 0
    for address, *_ in blocks:
        i = bisect.bisect(starts, address) - 1
        if i >= 0 and address <= ranges[i][1]:
            ran.add(ranges[i][2])
        else:
            outside += 1
    return ran, outside


def understood(bodies, rows, program=ledger.MAIN):
    """(level -> functions with a row of that level, rows that match no
    function), of the ledger's functions in a program."""
    levels, strays = dict.fromkeys(ledger.LEVELS, 0), []
    for row in rows:
        if row.program != program or row.kind == "label":
            continue
        if row.key[1] in bodies:
            levels[row.level] += 1
        else:
            strays.append(row.address)
    return levels, strays


class Recorded(NamedTuple):
    """A line of docs/errors.csv."""
    program: str        # the Ghidra program
    address: str        # of the error, 0x and eight digits
    kind: str           # ERROR_KINDS
    status: str         # cleared: the build took its cause away; explained: REASONS
    reason: str         # for cleared, the rule or ledger row that did
    note: str


def load_errors(path=ERRORS):
    """The lines of docs/errors.csv, checked."""
    lines = list(csv.reader(path.read_text().splitlines()))
    if not lines or tuple(lines[0]) != Recorded._fields:
        raise SystemExit(f"{path.name}:1: the first line must be {','.join(Recorded._fields)}")
    rows, found = [], []
    for n, fields in enumerate(lines[1:], 2):
        if len(fields) != len(Recorded._fields):
            raise SystemExit(f"{path.name}:{n}: {len(fields)} fields instead of {len(Recorded._fields)}")
        row = Recorded(*fields)
        if row.program not in ERROR_PROGRAMS:
            found.append(f"{path.name}:{n}: program {row.program!r} is not one of {', '.join(ERROR_PROGRAMS)}")
        if not ledger.ADDRESS.fullmatch(row.address) or ":" in row.address:
            found.append(f"{path.name}:{n}: address {row.address!r} is not 0x and eight lower-case digits")
        if row.kind not in {kind for _, kind in ERROR_KINDS} | {"other"}:
            found.append(f"{path.name}:{n}: kind {row.kind!r} is not one Ghidra's words give")
        if row.status not in ("cleared", "explained"):
            found.append(f"{path.name}:{n}: status {row.status!r} is not cleared or explained")
        elif row.status == "explained" and row.reason not in REASONS:
            found.append(f"{path.name}:{n}: reason {row.reason!r} is not one of {', '.join(REASONS)}")
        elif row.status == "cleared" and not row.reason.strip():
            found.append(f"{path.name}:{n}: a cleared error needs the rule or row that cleared it")
        rows.append(row)
    keys = [(r.program, r.address, r.kind) for r in rows]
    if len(set(keys)) != len(keys):
        found.append(f"{path.name}: an error is there twice")
    if keys != sorted(keys):
        found.append(f"{path.name}: not sorted by program, address and kind")
    ledger.stop_on(found)
    return rows


def _body_index(bodies):
    ranges = sorted((first, last, entry) for entry, body in bodies.items() for first, last in body)
    starts = [first for first, _, _ in ranges]

    def find(address):
        i = bisect.bisect(starts, address) - 1
        return ranges[i][2] if i >= 0 and address <= ranges[i][1] else None
    return find


def reason_holds(reason, error, stats, blocks, copied=(), find_owner=None):
    """Whether a reason of REASONS is true of an error, in the project
    (stats) and the runs (blocks of the program); copied: the program's
    images()."""
    if error.source is None:
        return False
    if reason == "image":
        return any(start <= error.source < end for start, end in copied)
    owner = find_owner(error.source) if find_owner is not None else containing(stats.bodies, error.source)
    if reason == "loose":
        return owner is None and not ran_at(blocks, error.source)
    if reason == "loose_caller":
        calls = stats.callers.get(owner, [])
        ran, _ = executed({owner: stats.bodies[owner]}, blocks) if owner is not None else (set(), 0)
        lookup = find_owner if find_owner is not None else lambda a: containing(stats.bodies, a)
        return owner is not None and not ran and bool(calls) and all(lookup(site) is None for site in calls)
    if reason == "mixed":
        if owner is None or error.source_thumb is None:
            return False
        ran = any(start <= last and first < start + size for start, _, size, _ in blocks
                  for first, last in stats.bodies[owner])
        other = error.owner_thumb is not None and error.source_thumb != error.owner_thumb
        at_owner = find_owner(error.address) if find_owner is not None else containing(stats.bodies, error.address)
        into = error.at_thumb is not None and error.at_thumb != error.source_thumb and at_owner == owner
        return not ran and (other or into)
    if reason == "after_call":
        return error.after == error.address and (error.at == "data" or error.at == "function" and error.address != owner)
    return False


def containing(bodies, address):
    """The function whose body has the address, or None."""
    return next((entry for entry, body in bodies.items() for first, last in body if first <= address <= last), None)


def ran_at(blocks, address):
    return any(start <= address < start + size for start, _, size, _ in blocks)


def errors(program, stats, blocks, recorded, copied=()):
    """What docs/errors.csv (recorded) says of the errors Ghidra noted in a
    program: their kinds, how many it has as cleared and as explained (by
    reason), those open, and its lines that are wrong. blocks: what ran
    there, also as another program (seen()); copied: its images(). A line
    is for the errors of its kind at its address."""
    mine = {(int(r.address, 16), r.kind): r for r in recorded if r.program == program}
    noted = {(e.address, e.kind) for e in stats.errors}
    found = dict(kinds=dict(sorted(collections.Counter(e.kind for e in stats.errors).items())), cleared=0,
                 explained={}, open=[], wrong=[])
    explained = collections.Counter()
    find_owner = _body_index(stats.bodies) if stats.errors else None
    for error in sorted(stats.errors, key=lambda e: e.address):
        address, row = error.address, mine.get((error.address, error.kind))
        if row is None or row.status == "cleared" or not reason_holds(row.reason, error, stats, blocks, copied, find_owner):
            found["open"].append(f"0x{address:08x}")
            if row is not None:
                found["wrong"].append(f"{program} 0x{address:08x} {error.kind}: " + (
                    "cleared, but Ghidra notes it again" if row.status == "cleared" else f"not {row.reason}"))
        else:
            explained[row.reason] += 1
    for key, row in sorted(mine.items()):
        if key in noted:
            continue
        if row.status == "cleared":
            found["cleared"] += 1
        else:
            found["wrong"].append(f"{program} {row.address} {row.kind}: explained, but Ghidra doesn't note it: it is cleared")
    found["explained"] = dict(sorted(explained.items()))
    return found


def seen(program, blocks):
    """The blocks that ran in a program: its own, and the main program's in
    the segments it shares with it, as plan() seeds them."""
    return [block for name in dict.fromkeys((program.name, ledger.MAIN)) for block in blocks.get(name, ())
            if here(program, name, block[0])]


def error_counts(found):
    """What docs/tracks.json keeps of errors(): counts. The addresses of the
    open ones are printed, not kept: they would be citations."""
    return dict(error_kinds=found["kinds"], errors_cleared=found["cleared"], errors_explained=found["explained"],
                errors_open=len(found["open"]))


def registers_in_code(registers):
    """block -> [registers, functions] of the code Ghidra found."""
    blocks = collections.defaultdict(lambda: (set(), set()))
    for address, functions in registers.items():
        if address not in progress.DSP_RAM:
            regs, users = blocks[progress.block_of(address)[0]]
            regs.add(address & ~3)
            users |= functions
    return {name: [len(regs), len(users)] for name, (regs, users) in sorted(blocks.items())}


def by_segment(stats, ran, shared=()):
    return {name: dict(size=size, code=code, data=data, functions=functions,
                       executed=sum(address <= entry < address + size for entry in ran))
            for name, (address, size, code, data, functions) in stats.segments.items() if name not in shared}


def own_functions(stats, shared):
    """The functions of a program that are in none of the shared segments."""
    ranges = [range(address, address + size) for name, (address, size, *_) in stats.segments.items() if name in shared]
    return {entry: body for entry, body in stats.bodies.items() if not any(entry in r for r in ranges)}


def count_program(program, stats, blocks, rows, checked=None):
    """The numbers of a program beside the main one, without the segments that
    are the main program's: those are in its numbers. checked: what errors()
    says of its errors."""
    bodies = own_functions(stats, program.shared)
    ran, outside = executed(bodies, blocks)
    levels, strays = understood(bodies, rows, program.name)
    parts = by_segment(stats, ran, program.shared)
    return dict(defined=sum(p["code"] + p["data"] for p in parts.values()), size=sum(p["size"] for p in parts.values()),
                functions=len(bodies), executed=len(ran), blocks=len(blocks), blocks_outside=outside,
                levels=levels, strays=strays, segments=parts, errors=len(stats.errors),
                **error_counts(checked or errors(program.name, stats, blocks, ())))


def away(program, calls):
    """The sites of the program whose computed calls of the runs
    (coverage.runs()) all went to another program."""
    home = collections.defaultdict(bool)
    for name, site, thumb, to, target, to_thumb in calls:
        if name == program.name:
            home[site] |= to == name
    return {site for site, there in home.items() if not there}


def computed_calls(stats, program, blocks, calls=()):
    """indirect.Call of each computed call of the main program; calls: where
    the computed calls of the runs went (coverage.runs())."""
    parts = program.parts
    jumps = {**stats.jumps, **{call: cases for call, _, _, cases in [*switches(parts), *inline_switches(parts), *arm_switches(parts)]}}
    memory = [(address, size) for _, address, size in program.blank] + IO
    ran = [(address, size) for address, _, size, _ in blocks]
    ran += [(site, 1) for name, site, _, to, _, _ in calls if name == to == program.name]    # a call the extra runs made ran
    return indirect.measure(gaps.Image(parts), stats.calls, stats.targets, stats.code, stats.bodies, ran, jumps, memory,
                            away(program, calls), ledger.load_bounds())


def count(stats, blocks, rows, dsp_words, flash_size, calls=(), checked=None):
    """What docs/tracks.json holds of the main program; calls: its computed
    calls (computed_calls()), checked: what errors() says of its errors."""
    ran, outside = executed(stats.bodies, blocks)
    levels, strays = understood(stats.bodies, rows)
    parts = by_segment(stats, ran)
    return dict(source=progress.tracks_digest(), flash=flash_size,
                defined=sum(parts[n]["code"] + parts[n]["data"] for n in CODE), size=sum(parts[n]["size"] for n in CODE),
                functions=len(stats.bodies), executed=len(ran), blocks=len(blocks), blocks_outside=outside,
                levels=levels, strays=strays, dsp_words=dsp_words, segments=parts,
                registers_in_code=registers_in_code(stats.registers), **stats.counts,
                **error_counts(checked or errors(ledger.MAIN, stats, blocks, ())), computed_calls=indirect.summary(calls))


# printing

def table(head, rows):
    rows = [[f"{v:,}" if isinstance(v, int) else v for v in row] for row in [head, *rows]]
    widths = [max(map(len, column)) for column in zip(*rows)]
    return ["  " + "  ".join(v.ljust(w) if i == 0 else v.rjust(w) for i, (v, w) in enumerate(zip(row, widths))).rstrip()
            for row in rows]


def report(found, data, now, opened=None):
    """opened: program -> the addresses of its open errors."""
    opened = opened or {}
    s = progress.summary(data, now)
    lines = []
    for row in progress.track_rows(found, s):
        lines.append(f"{row.track:15} {progress.track_number(row):>33}  {row.note or row.counts}")
    lines += ["", "Code discovery and execution, by segment"]
    lines += segment_table(found["segments"])
    elsewhere = found["functions"] - sum(p["functions"] for p in found["segments"].values())
    lines += [f"  functions in none of these: {elsewhere:,}",
              f"  executed blocks: {found['blocks']:,}, of them in no function: {found['blocks_outside']:,}",
              "  not counted as executed: the internal SRAM (iram0, iram2), which is the program iram below",
              f"  indirect calls: {found['indirect_calls']:,}; errors noted by Ghidra: {error_line(found, opened.get(ledger.MAIN, ()))}",
              f"  decompiler: {found['decompiled']:,} of a sample of {found['decompiler_sample']:,} functions came out, "
              f"{found['decompiled_warnings']:,} with warnings, {found['decompiled_bad_data']:,} with bad data",
              "", "Computed calls (the indirect calls), by kind and segment (tools/indirect.py)"]
    calls = found["computed_calls"]
    names = sorted({name for by in calls["kinds"].values() for name in by}, key=list(found["segments"]).index)
    lines += table(["", *names, "all"], [[k, *(by.get(n, 0) for n in names), sum(by.values())] for k, by in calls["kinds"].items()])
    lines += [f"  with targets in the project: {calls['targets']:,}",
              f"  with a reason: {sum(calls['reasons'].values()):,}" + "".join(
                  f"\n    {n:,} {indirect.ROOTS[why]}" for why, n in calls["reasons"].items()),
              f"  open: {sum(calls['open'].values()):,}" + "".join(f"\n    {n:,} {why}" for why, n in calls["open"].items()),
              "  where they went in the runs: " + (", ".join(f"{n:,} {how}" for how, n in calls.get("runs", {}).items()) or "nowhere"),
              "", "Understanding, by level"]
    lines += [f"  {level}: {n:,}" for level, n in found["levels"].items()]
    lines += [f"  rows of the ledger that match no function: {', '.join(found['strays']) or 'none'}", "",
              "Registers, by block"]
    blocks = progress.by_block(data, now)
    rows = []
    for name in [*blocks, *sorted(found["registers_in_code"].keys() - blocks.keys())]:
        states = collections.Counter(state for _, state, _ in blocks.get(name, []))
        rows.append([name, sum(states.values()), *(states[k] for k in progress.STATES),
                     *found["registers_in_code"].get(name, (0, 0))])
    lines += table(["", "touched", "modelled", "proven", "unseen", "in code", "by functions"], rows)
    enabled, driven = (data["interrupts"][k] for k in ("enabled", "driven"))
    lines += ["", "Interrupts enabled without a model: " + ", ".join(
        f"{n} {progress.IRQ_NAMES.get(n, '?')}" for n in enabled if n not in driven)]
    lines += ["", "Programs beside the main one, not added to the numbers above (iram: the main program's iram0 and iram2, with what ran)"]
    for name, p in found["programs"].items():
        lines += ["", f"{name}: defined {part_of(p['defined'], p['size'])}, executed {part_of(p['executed'], p['functions'])}"]
        lines += segment_table(p["segments"])
        elsewhere = p["functions"] - sum(s["functions"] for s in p["segments"].values())
        lines += [f"  functions in none of these: {elsewhere:,}",
                  f"  executed blocks: {p['blocks']:,}, of them in no function: {p['blocks_outside']:,}",
                  "  in the ledger: " + ", ".join(f"{level} {n:,}" for level, n in p["levels"].items()) +
                  f"; rows that match no function: {', '.join(p['strays']) or 'none'}",
                  f"  errors noted by Ghidra: {error_line(p, opened.get(name, ()))}"]
    return "\n".join(lines)


def error_line(found, opened=()):
    """The errors of a program and what docs/errors.csv says of them; opened:
    the addresses of the open ones."""
    explained = found["errors_explained"]
    return (f"{found['errors']:,} ({', '.join(f'{n:,} {kind}' for kind, n in found['error_kinds'].items()) or 'none'});"
            f" in docs/errors.csv {found['errors_cleared']:,} cleared, {sum(explained.values()):,} explained"
            + (f" ({', '.join(f'{n:,} {why}' for why, n in explained.items())})" if explained else "")
            + f", {found['errors_open']:,} open" + (f": {', '.join(opened)}" if opened else ""))


def part_of(part, whole):
    return f"{progress.percent(part, whole):.1f}% ({part:,} / {whole:,})"


def segment_table(parts):
    return table(["", "bytes", "code", "data", "defined", "functions", "executed"],
                 [[name, p["size"], p["code"], p["data"], f"{progress.percent(p['code'] + p['data'], p['size']):.1f}%",
                   p["functions"], p["executed"]] for name, p in parts.items()])


def jobs():
    """How many builds at once: TRACKS_JOBS, or as many as the machine's cores
    and memory hold, each Ghidra with its heap and what it needs beside."""
    if os.environ.get("TRACKS_JOBS"):
        return max(1, int(os.environ["TRACKS_JOBS"]))
    memory = os.sysconf("SC_PAGE_SIZE") * os.sysconf("SC_PHYS_PAGES")
    return max(1, min((os.cpu_count() or 2) // 2, int(memory * MEMORY_SHARE) // (headless.heap() + BESIDE_HEAP)))


def measured(programs, blocks, reads, calls, dump, env_future=None):
    """program -> Stats of two builds that agree, from the cache when no input
    of theirs changed (tools/buildcache.py). Each program is also cached on its
    own so changes that only affect main do not rebuild the boot programs."""
    name, pkeys, home, env = None, {}, None, None
    if buildcache.enabled():
        try:
            home = headless.ghidra_home()
            env = env_future.result() if env_future is not None else buildcache.ghidra_env(home)
            name = buildcache.key(programs, blocks, reads, calls, dump, ledger.SYMBOLS, home, env=env)
        except OSError as e:
            print(f"the builds are not kept (tools/buildcache.py): {e}", file=sys.stderr)
    texts = name and buildcache.load(name)
    try:
        if texts and texts.keys() == {p.name for p in programs} and all(texts.values()):
            found = {program.name: parse_stats(texts[program.name]) for program in programs}
            print("the builds are those of a run with the same inputs (tools/buildcache.py)", file=sys.stderr)
            return found
    except (ValueError, IndexError):
        pass        # not what Stats.java writes: built again
    if name:
        try:
            for p in programs:
                k = buildcache.program_key(p, blocks, reads, calls, dump, ledger.SYMBOLS, home, env=env)
                if k:
                    pkeys[p.name] = k
        except OSError as e:
            print(f"the builds are not kept (tools/buildcache.py): {e}", file=sys.stderr)
    cached_texts, parsed = {}, {}
    if texts is None:
        for program in programs:
            pkey = pkeys.get(program.name)
            text = pkey and buildcache.load_program(program.name, pkey)
            if text:
                try:
                    parsed[program.name] = parse_stats(text)
                    cached_texts[program.name] = text
                except (ValueError, IndexError):
                    pass
    missing = [p for p in programs if p.name not in parsed]
    if cached_texts and not missing:
        print("the builds are those of a run with the same inputs (tools/buildcache.py)", file=sys.stderr)
        if name:
            buildcache.save(name, cached_texts, {p.name: 0 for p in programs})
        return parsed
    if cached_texts:
        reused = ", ".join(p.name for p in programs if p.name in cached_texts)
        print(f"reusing cached builds for {reused} (tools/buildcache.py)", file=sys.stderr)
    built_texts, builds = build_all(missing, blocks, reads, calls)
    for program in missing:
        pkey = pkeys.get(program.name)
        if pkey:
            buildcache.save_program(program.name, pkey, built_texts[program.name], builds[program.name])
    all_texts = {**cached_texts, **built_texts}
    if name:
        buildcache.save(name, all_texts, {p.name: builds.get(p.name, 0) for p in programs})
    return {program.name: parsed[program.name] if program.name in parsed else parse_stats(built_texts[program.name])
            for program in programs}


def build_all(programs, blocks, reads, calls, n=None):
    """(program -> the text of Stats.java of the first build whose numbers an
    earlier one had, program -> how many builds that took): the builds of all
    programs side by side, the first two of each at once, each in a project of
    its own, the main program's first since they take longest. Any failing
    build is reported as soon as it finishes, stopping the rest."""
    n, shared = n or jobs(), Shared()
    headless.note(f"{n} builds at once")
    found, counts = {}, {}
    try:
        with concurrent.futures.ThreadPoolExecutor(n) as pool:
            def submit(program):
                return pool.submit(build_and_ask, program, blocks, reads, calls, shared)
            try:
                by_name = {p.name: p for p in programs}
                # per program: ordered list of submitted futures, next index to examine, seen (text, stats)
                queues = {}
                future_of = {}
                seen = {p.name: [] for p in programs}
                next_idx = {p.name: 0 for p in programs}
                for program in programs:
                    futs = [submit(program), submit(program)]
                    queues[program.name] = futs
                    for f in futs:
                        future_of[f] = program.name
                pending = set(future_of)
                while pending:
                    done, pending = concurrent.futures.wait(pending, return_when=concurrent.futures.FIRST_COMPLETED)
                    for fut in done:
                        if fut not in future_of:
                            continue
                        prog_name = future_of.pop(fut)
                        if prog_name in found:
                            continue
                        # surface an exception from any finished build immediately
                        fut.result()
                        q = queues[prog_name]
                        while next_idx[prog_name] < len(q) and q[next_idx[prog_name]].done():
                            i = next_idx[prog_name]
                            text = q[i].result()
                            stats = parse_stats(text)
                            prior = seen[prog_name]
                            if any(stats == prev_stats for _, prev_stats in prior):
                                found[prog_name] = text
                                counts[prog_name] = i + 1
                                headless.note(f"{prog_name}: {i + 1} builds")
                                # cancel any extra queued futures for this program
                                for extra in q[i + 1:]:
                                    extra.cancel()
                                    pending.discard(extra)
                                    future_of.pop(extra, None)
                                break
                            if i > 0:
                                print(f"{prog_name}: build {i + 1} differs from {'the one' if i == 1 else 'those'} before",
                                      file=sys.stderr)
                            prior.append((text, stats))
                            next_idx[prog_name] = i + 1
                            if next_idx[prog_name] == len(q):
                                if len(q) >= BUILDS:
                                    raise SystemExit(f"no two of {BUILDS} builds agree")
                                more = submit(by_name[prog_name])
                                q.append(more)
                                future_of[more] = prog_name
                                pending.add(more)
            except BaseException:
                pool.shutdown(wait=False, cancel_futures=True)
                headless.Session.stop_all()
                raise
    finally:
        headless.Session.stopping = False
    return {p.name: found[p.name] for p in programs}, {p.name: counts[p.name] for p in programs}


def build_and_ask(program, blocks, reads, calls, shared=None):
    """What tools/ghidra/Stats.java says of a new build of the program."""
    with headless.step(f"a build of {program.name}"), tempfile.TemporaryDirectory() as tmp:
        return build(Path(tmp) / "nokia.gpr", [program], blocks, reads, calls, measure=True, shared=shared)[program.name]


def function_list(stats):
    """The functions of every program, as the ledger writes addresses."""
    return [f"{ledger.prefix(name)}0x{entry:08x}" for name in sorted(stats, key=lambda n: (n != ledger.MAIN, n))
            for entry in sorted(own_functions(stats[name], segments.shared(name)))]


def main():
    p = argparse.ArgumentParser(description=__doc__.partition("\n\n")[0])
    p.add_argument("--project", type=Path, metavar="P.gpr", help="measure this project instead of a new one")
    sub = p.add_subparsers(dest="command")
    sub.add_parser("build", help="build the project to keep it").add_argument("out", type=Path, metavar="P.gpr")
    sub.add_parser("functions", help="list the functions").add_argument("out", type=Path, metavar="P.gpr")
    args = p.parse_args()
    if args.command and args.project:
        p.error("--project is for measuring")
    asked = args.out if args.command == "functions" else args.project
    if asked and not asked.exists():
        p.error(f"{asked} not found")
    headless.ghidra_home()
    headless.check_log()
    with headless.lock():
        work(args)


def cached_runs(dump, want_progress=False):
    """((blocks, reads, calls), progress_data or None), reused from
    tools/buildcache.py when nothing the emulator runs changed."""
    rkey = None
    if buildcache.enabled():
        try:
            rkey = buildcache.runs_key(dump)
        except OSError as e:
            print(f"the scenarios are not kept (tools/buildcache.py): {e}", file=sys.stderr)
    hit = rkey and buildcache.load_runs(rkey)
    if hit is not None:
        blocks, reads, ran, data = hit
        if not want_progress or data is not None:
            print("the scenarios are those of a run with the same inputs (tools/buildcache.py)", file=sys.stderr)
            return (blocks, reads, ran), data
        data = progress.measure_all()
        buildcache.save_runs(rkey, blocks, reads, ran, data)
        return (blocks, reads, ran), data
    if want_progress:
        runs, data = coverage.runs_with_progress()
    else:
        runs, data = coverage.runs(), None
    if rkey:
        buildcache.save_runs(rkey, *runs, data)
    return runs, data


def work(args):
    if args.command == "functions":
        stats = ask(args.out.resolve())
        print("\n".join(function_list(stats)))
        for name in segments.PROGRAMS.keys() - stats:
            print(f"{name} is not in this project", file=sys.stderr)
        return
    dump = options.default_dump()
    programs = every_program(dump)
    if args.command == "build":
        with headless.step("scenarios"):
            runs, _ = cached_runs(dump, want_progress=False)
        with headless.step("build"):
            keep(args.out.resolve(), programs, *runs)
        return
    with headless.step("flash map, registers and scenarios"):
        env_pool = concurrent.futures.ThreadPoolExecutor(max_workers=1) if (not args.project and buildcache.enabled()) else None
        env_fut = env_pool.submit(buildcache.ghidra_env, headless.ghidra_home()) if env_pool is not None else None
        try:
            named = flashmap.measure(dump)      # before Ghidra, which takes long
            (blocks, reads, ran), data = cached_runs(dump, want_progress=True)
            now = progress.handled_now()
            words, rows, recorded = len(dsp_extract.extract("--dump", str(dump))) // 2, ledger.load(), load_errors()
        except BaseException:
            if env_pool is not None:
                env_pool.shutdown(wait=False)
            raise
    with headless.step("builds"):
        try:
            stats = ask(args.project.resolve()) if args.project else measured(programs, blocks, reads, ran, dump, env_future=env_fut)
        finally:
            if env_pool is not None:
                env_pool.shutdown(wait=False)
    with headless.step("counting"):
        calls = computed_calls(stats[ledger.MAIN], programs[0], blocks[ledger.MAIN], ran)
        checked = {program.name: errors(program.name, stats[program.name], seen(program, blocks), recorded,
                                        images(program.parts))
                   for program in programs if program.name in stats}
        found = count(stats[ledger.MAIN], blocks[ledger.MAIN], rows, words, (dump / "flash.bin").stat().st_size, calls,
                      checked.get(ledger.MAIN))
        found["computed_calls"]["runs"] = logged(programs, stats, ran)
        found["named"] = named
        found["programs"] = {program.name: count_program(program, stats[program.name], blocks[program.name], rows,
                                                         checked[program.name])
                             for program in programs[1:] if program.name in stats}
        wrong = [w for found_here in checked.values() for w in found_here["wrong"]]
    print(report(found, data, now, {name: c["open"] for name, c in checked.items()}))
    marks = {m.address: m for m in ledger.load_noreturn(rows)}
    kinds = {row.address: int(row.kind == "thumb") for row in rows if row.address in marks}
    for program in programs:
        mine = {segments.split(a)[1]: kinds[a] for a in marks if here(program, segments.split(a)[0] or ledger.MAIN,
                                                                       segments.split(a)[1])}
        if program.name in stats and mine:
            print(f"\n{program.name}: {len(mine)} functions that don't return (symbols/noreturn.csv);"
                  " tools/returns.py checks that no run returns from them")
    if wrong:
        print("\nLines of docs/errors.csv that don't hold:\n" + "\n".join(f"  {w}" for w in wrong))
    for name in [p.name for p in programs if p.name not in stats]:
        print(f"{name} is not in this project")
    if not args.project:
        progress.TRACKS.write_text(json.dumps(found, indent=2) + "\n")
        COMPUTED.write_text(indirect.render(calls))


if __name__ == "__main__":
    main()
