# Symbol ledger

Our names for the firmware's functions and data. These files are the source of
truth; Ghidra and REA are views of them. They hold names, addresses and notes,
nothing of the firmware itself.

One CSV per module, `<module>.csv`, one line per address:

| Column | |
|---|---|
| `address` | `0x` and eight lower-case digits: where the thing starts, without the Thumb bit. Flash code is at `0x00000000`, as in the Ghidra program. Another program, for code that shares addresses with that one, has its Ghidra program name in front: `bootrom:0x00000000`. |
| `kind` | `arm` or `thumb`: a function, and how to decode it. `label`: anything else (data, a register, a place inside a function). |
| `name` | a C identifier, unique in the whole ledger. Empty only at L0. |
| `module` | the file's name; lower case. `unsorted` (L0 only) is for what has no module yet. |
| `level` | `L0` boundary confirmed, `L1` module and provisional name, `L2` purpose and signature written down, `L3` confirmed by execution |
| `evidence` | one line; required from L2 on. The firmware addresses, or the trace, behind the row, and whether it is observed or inferred. |

`tools/tracks.py` builds its projects with a function at every `arm` and `thumb`
row, so a row needs a reason that code starts there: it is called, or jumped
to from another function. A `label` is never made a function, and a Thumb
`bl` to one is taken for a jump (`docs/HARDWARE.md`, "Where functions start").

A file starts with the header line, is sorted by program and address and quotes
a field only when it has to. `make unit` checks all of this, and that no address
or name appears twice.

## Functions that don't return

`noreturn.csv` is no module. Its lines, `address,evidence`, name functions of
the ledger (rows of kind `arm` or `thumb`) that never return, sorted as the
rows are. The evidence says why: every path ends in a loop that doesn't end,
a reset, a fault handler or a call to another of them, and no run returned
from it. The build marks them before Ghidra disassembles anything, so that
nothing after a call to one is taken for code; Ghidra's own search for such
functions stays off (docs/HARDWARE.md, "Where functions start"). No module
may be called `noreturn`. `tools/returns.py` checks that no run returns from
one, and `tools/ledger.py check` checks the file.

## Bounds of tables

`bounds.csv` is no module either. Its lines, `address,entries,reason,evidence`,
are computed calls of the main program that read their target from a table in
code nothing writes, where the code near the call shows no bound of the index
(docs/HARDWARE.md, "Computed calls"), sorted by address. Each has either
`entries`, how many entries from the first its index can take, which the build
then makes targets as it does a bound the code shows, or a `reason`, one of
`tools/indirect.py`'s, for where the target begins when no bound is known. The
evidence says why, with the addresses behind it. A bound the code proves
comes first. `tools/ledger.py check` checks the file; `make tracks` stops on
a line whose call isn't such a table call, whose reason says nothing of where
an index begins, or whose bound the code already proves or doesn't give the
call as its targets.

## Veneers

`veneer.csv` is a module that a tool writes: `tools/veneers.py write` makes a row
at L2 for every jump stub of ps and kern from the firmware, and `check` (`make
veneers`, part of `make test`) compares them. Don't edit it. A name has the
veneer's address and its target's, `veneer_00027d10_to_040c3310`, never the
target's name, so naming a function doesn't change the file. The signature is
that of the function it goes to. A veneer can have a row at L2 or better in
another module instead.

Ghidra gives a veneer the name of the function it goes to, which says more in a
listing, so `apply` and `mkelf.py` leave these names out.

## Cited addresses

Every firmware address cited in this repository, in documentation, comments,
code and the ledger's own evidence, has a row. `python3 tools/citations.py`
lists those that have none, `--all` lists every one, and `make unit` fails on
them. A row for a cited address needs no more than `unsorted` at L0. A citation
is no evidence: say what was seen at the address.

`veneer.csv` is the exception: its evidence cites where each veneer goes, and
`tools/veneers.py check` compares every one with the firmware, so the targets
need no rows for it.

A hexadecimal number is a firmware address when it lies in a memory that holds
the firmware's code or data. Everything else is a register or a constant.

| Memory | Addresses | Called |
|---|---|---|
| flash | 4 MB at `0x00000000`, and the same at `0x10000000` | `flash` |
| PSRAM | 4 MB at `0x04000000` | `kern`, `kernel`, `ram` |
| paged in | 16 MB at `0x08000000` | `user` |
| internal SRAM | 64 KB at `0x40000000` | `iram` |

Two kinds of numbers in there are no addresses, unless the memory's name is
right before them (flash `0x988`):

- below `0x10000`, those not written with eight digits: sizes, offsets and
  register values look the same. Write such an address with eight digits or
  after the memory's name.
- the few in `NUMBERS` in `tools/citations.py`, each with what it is.

`docs/computed-calls.csv` is measured, not written: `make tracks` lists every
computed call there, and none of its addresses is a citation.

`bootrom:0x00000000` is an address in another program: `bootrom`, `boot1` (the
first boot stage) or `iram` (the firmware's internal SRAM). `docs/HARDWARE.md`,
"Boot stages", says what is in them; the flash they share with the main program
has no prefix. Write an address in full:
one with digits left out after a memory's name is an error. An address made from
a base and an offset isn't seen, so cite the sum. In `tests/test_units.py`, where
addresses are made up, only a number after a memory's name counts.

## Merging

`.gitattributes` makes git keep both sides' lines, so branches that add rows
merge without conflicts. Run `python3 tools/ledger.py fmt` after a merge or
rebase: it sorts the files and drops lines that came out twice. When two
branches changed the same row, both versions are left and it stops: delete one.
A row deleted on one branch can come back if the other changed the line beside
it.

## Ghidra

With `GHIDRA_HOME` set to Ghidra 12.1.4 and the project closed:

    python3 tools/ledger.py apply     # ledger -> Ghidra
    python3 tools/ledger.py export    # names given in Ghidra -> ledger

The project is `analysis/ghidra/nokia.gpr` unless `--project` says otherwise.
`--program bootrom` is for the rows with that prefix; `boot1` and `iram` are
the others. `tools/tracks.py build` makes a project that has all four programs
and their names.

- A module is a top-level namespace in Ghidra; `unsorted` is the global one.
- Only names and modules go to Ghidra. Kind, level and evidence are edited here.
- Only names you gave count: not Ghidra's own, nor labels local to a function.
- `export` adds a new name at L1, or at L0 in `unsorted` without a namespace.
  An existing row keeps its level.
- `apply` takes away a name whose row is gone, and leaves names the ledger
  doesn't know alone. It creates no functions; both commands note where the
  kind differs from Ghidra's.
- `apply` records in the program what it applied. A name changed on one side
  only is carried over; changed on both, or taken away in Ghidra, the command
  stops and changes nothing. `apply --force` takes the ledger's side.
