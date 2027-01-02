"""Ticks off what tools/crawl.py came by, against the tables of docs/interface/,
and says of the rest what is in the way.

What is in the way is worked out, not written by hand: Graph has who calls or
names which function, from the code of the firmware. From what ran in a crawl,
every way to a function that didn't run goes over one of the steps in
docs/crawl/barriers.csv, each with the reason why nobody can take it. A way
without such a step is a gap, which problems() tells.
"""
import bisect
import collections
import csv
import io
import pickle
import struct
import sys
from pathlib import Path
from typing import NamedTuple

ROOT = Path(__file__).resolve().parent.parent
sys.path[:0] = [str(ROOT), str(ROOT / "tools")]
import crawl  # noqa: E402
import interface  # noqa: E402
import ledger  # noqa: E402
import options  # noqa: E402
import screens  # noqa: E402
import segments  # noqa: E402
import uitables  # noqa: E402

FOLDER = ROOT / "docs" / "crawl"
NO_WINDOW = "no-window"         # the reason of an item whose menu no window shows (docs/INTERFACE.md, "Menus")
NOWHERE = "nothing-leads-there"     # nothing that the code calls or names comes to its window
MODULES = 0x40          # that a text can be of
NEAR = 0x800            # how far a table goes on from the address by which code names it, at most


class Place(NamedTuple):
    """A row of places.csv: a place that a crawl found, and the shortest way there."""
    start: str
    path: str           # steps, separated by ";"
    windows: str        # from the front: the ids of up to three
    function: str       # of the window in front
    holds: str          # what its menu, list or edit box is
    functions: str      # how many functions ran in the last step
    new: str            # how many of them no step before had run


class Target(NamedTuple):
    """A row of reached.csv: something of the tables that one can come to."""
    kind: str           # item, line, code
    what: str           # an item's group and number, a line's list and number, a code
    function: str       # what shows it: a window's function, or the one a line or a code calls
    start: str          # where the crawl reached it from, and how; empty for one it didn't reach
    path: str
    reason: str         # why not


class Barrier(NamedTuple):
    """A row of barriers.csv: something that nobody can have the phone do."""
    name: str           # a word for it: the reasons of reached.csv are these
    at: str             # the function where it doesn't go on; empty for any
    to: str             # what it would lead to: a function, or an item, all of a group (06:0003/*), a line or a code
    why: str
    evidence: str


def label(number):
    return uitables.label(number)


# ---- the code

class Graph:
    """Who calls or names which function: function -> those that it leads to, and the other way round."""

    def __init__(self, bodies, parts, ui):
        self.bodies, self.memory = bodies, [(p.address, p.address + len(p.data), p.data) for p in parts]
        self.ranges = sorted((first & ~1, last, entry) for entry, body in bodies.items() for first, last in body)
        self.starts = [first for first, *_ in self.ranges]
        self.windows = {int(r.table, 16): int(r.function, 16) for r in ui.tables["windows.csv"] if r.table and r.function}
        self.above = collections.defaultdict(set)
        self.named = collections.defaultdict(set)      # a word in a function's pool -> the functions
        for entry, body in bodies.items():
            for first, last in body:
                self.code(entry, first & ~1, last)
        for value, functions in list(self.named.items()):
            for target in (value & ~1 if value & 1 else None, self.windows.get(value)):
                if target in bodies:
                    self.above[target] |= functions
        for row in ui.tables["windows.csv"]:
            if row.function:
                self.above[int(row.function, 16)].update(int(f, 16) for f in row.opened_by.split())
        self.tables(parts)
        for target, functions in self.above.items():
            functions.discard(target)

    def read(self, address, size):
        for start, end, data in self.memory:
            if start <= address and address + size <= end:
                return data[address - start:address - start + size]
        return None

    def owner(self, address):
        n = bisect.bisect(self.starts, address) - 1
        return self.ranges[n][2] if n >= 0 and address <= self.ranges[n][1] else None

    def lead(self, function, target):
        if target in self.bodies:
            self.above[target].add(function)

    def name(self, function, address):
        raw = self.read(address, 4)
        if raw:
            self.named[struct.unpack("<I", raw)[0]].add(function)

    def code(self, function, first, last):
        """Its calls and jumps, and the words that it loads, whichever of the two sets of instructions it is in: one
        read in the wrong one gives a step too many now and then, never one too few."""
        data = self.read(first, last - first + 1)
        if not data:
            return
        half = struct.unpack(f"<{len(data) // 2}H", data[:len(data) & ~1])
        for n, x in enumerate(half):
            at = first + 2 * n
            if x >> 11 == 0x1e and n + 1 < len(half) and half[n + 1] >> 13 == 7:
                away = ((x & 0x7ff) << 12) - ((x & 0x400) << 13) + ((half[n + 1] & 0x7ff) << 1)
                self.lead(function, at + 4 + away & (~3 if half[n + 1] >> 11 == 0x1d else ~0))
            elif x >> 11 == 9:
                self.name(function, (at + 4 & ~3) + 4 * (x & 0xff))
            elif x >> 11 == 0x1c:
                self.lead(function, at + 4 + ((x & 0x7ff) << 1) - ((x & 0x400) << 2))
        for n, x in enumerate(struct.unpack(f"<{len(data) // 4}I", data[:len(data) & ~3]) if not first & 3 else ()):
            at = first + 4 * n
            if x >> 25 & 7 == 5 and x >> 28 in (0xe, 0xf):
                self.lead(function, at + 8 + ((x & 0xffffff) << 2) - ((x & 0x800000) << 3))
            elif x & 0x0f7f0000 == 0x051f0000:
                self.name(function, at + 8 + (x & 0xfff if x >> 23 & 1 else -(x & 0xfff)))

    def tables(self, parts):
        """Functions that a table has: whoever names the table leads to them."""
        named, windows = sorted(self.named), sorted(self.windows)
        for part in parts:
            for n, value in enumerate(struct.unpack(f"<{len(part.data) // 4}I", part.data[:len(part.data) & ~3])):
                at = part.address + 4 * n
                if value & 1 and value & ~1 in self.bodies and self.owner(at) is None:
                    i = bisect.bisect(windows, at) - 1
                    if i >= 0 and at - windows[i] < 0x40:
                        continue            # a window's own function
                    i = bisect.bisect(named, at) - 1
                    if i >= 0 and at - named[i] < NEAR:
                        self.above[value & ~1] |= self.named[named[i]]

    def ways(self, target, ran, barriers=()):
        """(the names of the barriers in the way to a function, a way without one or None): a way is a
        list of functions, from one that ran on."""
        after, waiting, met = {target: None}, collections.deque([target]), set()
        closed = collections.defaultdict(dict)
        for b in barriers:
            if b.to.startswith("0x"):
                closed[int(b.to, 16)][int(b.at, 16) if b.at else None] = b.name
        while waiting:
            at = waiting.popleft()
            if None in closed[at]:
                met.add(closed[at][None])
                continue
            if at in ran and at != target:
                way = []
                while at is not None:
                    way.append(at)
                    at = after[at]
                return met, way
            for function in sorted(self.above.get(at, ())):
                if function in closed[at]:
                    met.add(closed[at][function])
                elif function not in after:
                    after[function] = at
                    waiting.append(function)
        return met, None


# ---- ticking off

def item_key(row):
    return "item", interface.number(row.group), interface.number(row.item)


def is_line(row, chosen, only=False):
    """Whether what was chosen, as crawl.chosen() has it, is this row of lists.csv; only: no other row of its list calls
    this function. A text that code puts together isn't a number on the screen, and one that the table couldn't tell has
    none or one of no module."""
    _, ident, text, function, at = chosen
    if (ident, function) != (interface.number(row.list), int(row.function, 16)):
        return False
    if only:
        return True
    told = interface.number(row.text) if row.text else 0
    return text == told if text and told and told >> 16 < MODULES else not text and at == int(row.line) or told >> 16 >= MODULES or not told


def came_by(crawls):
    """What the crawls chose: (kind, ...) as crawl.chosen() has it -> (start, path) of the first time, and
    code -> [(functions, start, path)]."""
    first, codes = {}, collections.defaultdict(list)
    for start, (_, steps, _) in crawls.items():
        for path, result in steps:
            way = start, spelled(crawl.way(path, result))
            if result.chosen:
                first.setdefault(result.chosen, way)
                if result.chosen[0] == "code":
                    codes[result.chosen[1]].append((result.ran, way))
    return first, codes


def reached(ui, crawls, graph, barriers, ran):
    """The Targets: every item, line and code of the tables, and the problems: those without a reason, and reasons
    of what the crawls did reach. ran: the functions that ran in them."""
    first, codes = came_by(crawls)
    given = {b.to: b.name for b in barriers if not b.to.startswith("0x")}
    used, problems, found = set(), [], []

    def reason(whole, what, functions):
        """What is in the way: said of the thing itself, or of all of its kind, else on the ways to its functions."""
        for key in (what, whole):
            if key in given:
                used.add(key)
                return given[key]
        names = set()
        for function in functions:
            if function in ran:
                problems.append(f"{what}: {name(ui, function)} ran, but it wasn't chosen")
                return ""
            met, way = graph.ways(function, ran, barriers)
            if way:
                problems.append(f"{what}: nothing is in the way of " + " > ".join(name(ui, f) for f in way))
            names |= met or {NOWHERE}
        return " ".join(sorted(names))

    def add(kind, whole, what, function, way, functions):
        if way:
            wrong = [key for key in (what,) if key in given]
            problems.extend(f"{key}: has a reason, but was reached: {'; '.join(way)}" for key in wrong)
        found.append(Target(kind, what, function, *(way or ("", "")), "" if way else reason(whole, what, functions)))

    for row in ui.tables["menus.csv"]:
        shows = [int(f, 16) for f in row.windows.split()]
        if shows:
            add("item", f"{row.group}/*", f"{row.group}/{row.item}", row.windows, first.get(item_key(row)), shows)
        else:
            if item_key(row) in first:
                problems.append(f"{row.group}/{row.item}: reached, though no window is known to show it")
            found.append(Target("item", f"{row.group}/{row.item}", "", "", "", NO_WINDOW))
    calls = collections.Counter((row.list, row.function) for row in ui.tables["lists.csv"])
    for row in ui.tables["lists.csv"]:
        maker, only = int(row.made_by, 16), calls[row.list, row.function] == 1
        makers = [maker] if maker in graph.bodies else sorted(graph.named.get(maker, ()))
        way = next((way for what, way in first.items() if what[0] == "line" and is_line(row, what, only)), None)
        add("line", f"{row.list}/*", f"{row.list}/{row.line}/{row.made_by}", row.function, way, makers)
    for row in ui.codes:
        function = int(row.function, 16)
        way = next((way for ran_then, way in codes.get(row.code, ()) if function in ran_then), None)
        add("code", "", f"{row.code} {row.kind}", row.function, way, ())
        if not way and not found[-1].reason:
            problems.append(f"{row.code} {row.kind}: not reached, and no reason")
    problems += [f"{key}: has a reason, but there is no such thing to reach" for key in given.keys() - used]
    return found, problems


def name(ui, function):
    return ui.names.get(function) or f"0x{function:08x}"


def read(name, kind, folder=FOLDER):
    with (folder / name).open(newline="", encoding="utf-8") as f:
        reader = csv.reader(f)
        if tuple(next(reader)) != kind._fields:
            raise SystemExit(f"{folder / name}: not the columns {', '.join(kind._fields)}")
        return [kind(*row) for row in reader]


def render(kind, rows):
    out = io.StringIO()
    writer = csv.writer(out, lineterminator="\n")
    writer.writerow(kind._fields)
    writer.writerows(rows)
    return out.getvalue()


# ---- two crawls

def alike(bodies, others):
    """The functions that two builds have with the same body: what ran can be told by these in both. A build may give a piece
    of code that several functions share to another of them, or split one."""
    return {entry for entry, body in bodies.items() if sorted(body) == sorted(others.get(entry, ()))}


def differences(one, other, told=None):
    """How the results of two crawls differ. told: the functions to compare them by, if not all."""
    if one.keys() != other.keys():
        yield f"one has the starts {', '.join(one)}, the other {', '.join(other)}"

    def some(functions):
        return functions if told is None else functions & told

    def steps_of(steps):
        return [(path, result._replace(packed=crawl.packed(some(result.ran)))) for path, result in steps]
    for name in [name for name in one if name in other]:
        (places, steps, before), (places_2, steps_2, before_2) = one[name], other[name]
        if some(before) != some(before_2):
            yield f"{name}: other functions ran before the first step"
        for what, a, b in (("places", places, places_2), ("steps", steps_of(steps), steps_of(steps_2))):
            if a != b:
                first = next((n for n, (x, y) in enumerate(zip(a, b)) if x != y), min(len(a), len(b)))
                yield f"{name}: the {what} differ, {len(a)} and {len(b)}, from number {first} on"


def same(one, other):
    """Compare the crawls in two folders."""
    bodies, others = (pickle.loads((folder / "about.pkl").read_bytes())["bodies"] for folder in (one, other))
    told = alike(bodies, others)
    found, again = crawl.load(one), crawl.load(other)
    ledger.stop_on(list(differences(found, again, told)))
    print(f"both crawls found the same from {len(found)} starts: {sum(len(v) for v, *_ in found.values())} places and "
          f"{sum(len(s) for _, s, _ in found.values())} steps, the functions compared by {len(told)} of them"
          + f": {len(bodies.keys() | others.keys()) - len(told)} don't have the same body in both builds" * (told != bodies.keys() | others.keys()))


# ---- what a crawl found, as tables

class Ran(NamedTuple):
    """A row of functions.csv: a step, and the functions that ran in it and in none before."""
    start: str
    path: str           # empty for all until the first step
    functions: str      # addresses, without 0x


def held(screen):
    """What makes the window in front what it is, in a few words."""
    front, some = screen.front, []
    for kind, tell in ((screens.MENU, lambda m: f"menu {'made by code' if m.group is None else label(m.group)} with {len(m.shown)}"),
                       (screens.LIST, lambda x: f"list with {len(x.lines)}"),
                       (screens.EDIT, lambda e: f"box of kind {e.kind}{', filled' if e.filled else ''}")):
        found = front.held(kind)
        if found:
            some.append(tell(found))
    return ", ".join(some)


def spelled(path):
    return "; ".join(path)


def as_place(start, path, screen, functions="", new=""):
    return Place(start, path, " ".join(label(w.id) for w in screen.windows[:3]), f"0x{screen.front.function:08x}", held(screen),
                 str(functions), str(new))


def found_places(crawls):
    """The Places of the crawls that none before had, and the Ran of each step that ran something new."""
    places, ran_first, functions, seen = [], [], set(), set()

    def note(start, path, ran):
        new = ran - functions
        functions.update(new)
        if new:
            ran_first.append(Ran(start, path, " ".join(f"{f:08x}" for f in sorted(new))))
        return len(ran), len(new)

    for start, (visits, steps, before) in crawls.items():
        ran = {(): note(start, "", before)}
        for path, result in steps:
            way = crawl.way(path, result)
            ran[way] = note(start, spelled(way), result.ran)
        for visit in visits:
            place = crawl.place(visit.screen)
            if place not in seen:
                seen.add(place)
                places.append(as_place(start, spelled(visit.path), visit.screen, *ran[visit.path]))
    return places, ran_first


def all_of(rows):
    """The functions of some Ran."""
    return {int(f, 16) for row in rows for f in row.functions.split()}


def ran_in(crawls):
    ran = set()
    for _, steps, before in crawls.values():
        ran |= before
        for _, result in steps:
            ran |= result.ran
    return ran


def the_graph(ui):
    return Graph(crawl.build().bodies, segments.load(options.default_dump()), ui)


def tables(crawls):
    """file -> (its kind, its rows), and the problems."""
    ui = interface.load()
    places, functions = found_places(crawls)
    targets, problems = reached(ui, crawls, the_graph(ui), read("barriers.csv", Barrier), ran_in(crawls))
    return {"places.csv": (Place, places), "reached.csv": (Target, targets), "functions.csv": (Ran, functions)}, problems


def counted(targets):
    """The table of docs/CRAWL.md: how many of each kind were reached, and the reasons of the rest."""
    for kind in dict.fromkeys(t.kind for t in targets):
        some = [t for t in targets if t.kind == kind]
        yield f"{kind}: {sum(bool(t.path) for t in some)} of {len(some)} reached"
        for reason, count in collections.Counter(t.reason for t in some if not t.path).most_common():
            yield f"    {count:4} {reason}"


class Module(NamedTuple):
    """A row of modules.csv: how many functions of a module of the ledger ran."""
    module: str         # or a segment in brackets, for those without a module yet
    functions: str
    scenarios: str      # in tests/regress.py
    added: str          # in the crawl and in none of the scenarios


def by_module(functions, before, crawled, module_of):
    """The Modules, those with the most added first. functions: all of the build; before and crawled: those that ran."""
    found = collections.defaultdict(lambda: [0, 0, 0])
    for function in functions:
        row = found[module_of(function)]
        row[0] += 1
        row[1] += function in before
        row[2] += function in crawled and function not in before
    return [Module(module, *map(str, counts)) for module, counts in sorted(found.items(), key=lambda kv: (-kv[1][2], kv[0]))]


def modules(crawled, bodies):
    """The Modules of a crawl, by the functions of the build that its results are told by."""
    import tracks
    dump = options.default_dump()
    runs, _ = tracks.cached_runs(dump)
    before = crawl.Functions(bodies).of(address for address, *_ in runs[0][ledger.MAIN])
    named = {int(r.address, 16): r.module for r in ledger.load() if ":" not in r.address and r.module != "unsorted"}
    parts = segments.load(dump)

    def module_of(function):
        segment = next((p.name for p in parts if p.address <= function < p.address + len(p.data)), "elsewhere")
        return named.get(function) or f"({segment})"
    return by_module(bodies, before, crawled, module_of)


def write(args):
    crawls = crawl.load(args.out)
    found, problems = tables(crawls)
    found["modules.csv"] = Module, modules(ran_in(crawls), pickle.loads((args.out / "about.pkl").read_bytes())["bodies"])
    for file, (kind, rows) in found.items():
        (FOLDER / file).write_text(render(kind, rows), encoding="utf-8")
        print(f"docs/crawl/{file}: {len(rows)} rows")
    print("\n".join(counted(found["reached.csv"][1])))
    rows = found["modules.csv"][1]
    print(f"functions: {sum(int(r.scenarios) for r in rows)} ran in the scenarios, the crawl adds {sum(int(r.added) for r in rows)} of "
          f"{sum(int(r.functions) for r in rows)}")
    ledger.stop_on(problems)


def table_problems(ui, targets, barriers, functions):
    """What is wrong with docs/crawl/ beside docs/interface/: needs no dump. functions: those that ran."""
    rows = [("item", f"{r.group}/{r.item}") for r in ui.tables["menus.csv"]]
    rows += [("line", f"{r.list}/{r.line}/{r.made_by}") for r in ui.tables["lists.csv"]]
    rows += [("code", f"{r.code} {r.kind}") for r in ui.codes]
    if [(t.kind, t.what) for t in targets] != rows:
        yield "docs/crawl/reached.csv has other rows than docs/interface/"
    names = {b.name for b in barriers} | {NO_WINDOW, NOWHERE}
    for t in targets:
        if bool(t.path) == bool(t.reason):
            yield f"{t.what}: {'reached, and has a reason why not' if t.path else 'neither reached nor a reason'}"
        yield from (f"{t.what}: no reason is called {name!r}" for name in t.reason.split() if name not in names)
        if t.path and t.start not in crawl.STARTS:
            yield f"{t.what}: there is no start {t.start!r}"
    yield from (f"the barrier {name} is in the way of nothing" for name in sorted(
        names - {NO_WINDOW, NOWHERE} - {n for t in targets for n in t.reason.split()}))
    yield from (f"the barrier {b.name} at {b.at or b.to} has no evidence" for b in barriers if not b.why or not b.evidence)
    yield from (f"{b.to} ran, though the barrier {b.name} is in the way" for b in barriers
                if b.to.startswith("0x") and not b.at and int(b.to, 16) in functions)


def way_problems(ui, targets, barriers, functions):
    """What the code says of the reasons: every item that has one still has it, by who calls what now."""
    graph, asked = the_graph(ui), {}
    for t in targets:
        if t.path or t.kind != "item" or t.reason == NO_WINDOW or any(b.to in (t.what, t.what.split("/")[0] + "/*") for b in barriers):
            continue
        for function in t.function.split():
            if function not in asked:
                asked[function] = graph.ways(int(function, 16), functions, barriers)
            met, way = asked[function]
            if way:
                yield f"{t.what}: nothing is in the way of " + " > ".join(name(ui, f) for f in way)
            if not (met or {NOWHERE}) <= set(t.reason.split()):
                yield f"{t.what}: the way is closed by {' '.join(sorted(met)) or NOWHERE}, not {t.reason}"


SAMPLE = 25             # places that check() goes to again


def sample(places, count=SAMPLE):
    """Some of the places, spread over all of them and the same each time."""
    return places[::max(1, len(places) // count)][:count]


def gone_to(places, home, functions=None):
    """What is wrong with these Places when the phone takes the path again."""
    import tempfile
    with tempfile.TemporaryDirectory() as folder:
        found = crawl.side_by_side([lambda p=p: crawl.look_at(p.start, p.path, home) for p in places], folder)
    for place, (screen, end) in zip(places, found):
        now = as_place(place.start, place.path, screen, place.functions, place.new) if screen else None
        if now != place:
            yield f"{place.start}: {place.path}: comes to {now and (now.windows, now.holds) or end}, not {place.windows, place.holds}"


def check(args):
    ui, dump = interface.load(), crawl.dump_state()
    places, targets, functions = read("places.csv", Place), read("reached.csv", Target), all_of(read("functions.csv", Ran))
    barriers = read("barriers.csv", Barrier)
    problems = [*table_problems(ui, targets, barriers, functions), *way_problems(ui, targets, barriers, functions)]
    ledger.stop_on(problems)
    some = sample(places)
    problems = list(gone_to(some, crawl.made_up_home()))
    if crawl.dump_state() != dump:
        problems.append("the dump changed")
    ledger.stop_on(problems)
    print("\n".join(counted(targets)))
    print(f"{len(some)} of {len(places)} places are where docs/crawl/ says, and the dump is as it was")
