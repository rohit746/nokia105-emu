"""The registers proven to be plain storage: the rows of registers/*.csv.
registers/README.md has the format and what counts as a proof. tools/progress.py
counts them, and checks them with problems() here: `make unit` and `make test`."""
import re
import sys
from pathlib import Path
from typing import NamedTuple

sys.path.insert(0, str(Path(__file__).resolve().parent))
import ledger  # noqa: E402

REGISTERS = Path(__file__).resolve().parent.parent / "registers"
REGISTER = re.compile(r"0x[0-9a-f]{7}[048c]")   # a whole word


class Row(NamedTuple):
    register: str
    proof: str      # firmware addresses as in the ledger, with spaces between
    reason: str


def read(directory=REGISTERS):
    """The rows of all files as a list of (where, row)."""
    rows = []
    for path in sorted(directory.glob("*.csv")):
        lines = list(ledger.records(path, path.read_text(encoding="utf-8")))
        if not lines or tuple(lines[0][1]) != Row._fields:
            raise SystemExit(f"{path.name}:1: the first line must be {','.join(Row._fields)}")
        for n, fields in lines[1:]:
            if len(fields) != len(Row._fields):
                raise SystemExit(f"{path.name}:{n}: {len(fields)} fields instead of {len(Row._fields)}")
            rows.append((f"{path.name}:{n}", Row(*fields)))
    return rows


def addresses(rows):
    return {int(row.register, 16) for _, row in rows if REGISTER.fullmatch(row.register)}


def problems(rows, known, handled):
    """What is wrong with the rows. known: the addresses in the ledger; handled:
    register -> "modelled" or "stubbed", for those a model or stub handles."""
    found, seen = [], {}
    for where, row in rows:
        if not REGISTER.fullmatch(row.register):
            found.append(f"{where}: register {row.register!r} is not 0x and the eight lower-case digits of a whole word")
            continue
        if row.register in seen:
            found.append(f"{where}: {row.register} is already in {seen[row.register]}")
        seen.setdefault(row.register, where)
        if not row.proof.split():
            found.append(f"{where}: {row.register} has no firmware address that proves it")
        found += [f"{where}: {row.register}: the proof {address} has no row in the ledger"
                  for address in row.proof.split() if address not in known]
        if not row.reason.strip():
            found.append(f"{where}: {row.register} has no reason")
        elif not re.search(r"\b(observed|inferred)\b", row.reason):
            found.append(f"{where}: {row.register}: the reason doesn't say what is observed and what inferred")
        if how := handled.get(int(row.register, 16)):
            found.append(f"{where}: {row.register} is {how} already: delete the row, or the handler if it isn't needed")
    return found
