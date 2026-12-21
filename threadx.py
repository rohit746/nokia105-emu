"""What the phone's ThreadX kernel is doing: its tasks, queues, semaphores,
mutexes, event flags, timers and memory pools, read from the guest's RAM.

The kernel keeps a list of the objects of each kind that exist, with a count
(created() below), and each object starts with a word that says what it is.
A Snapshot is a copy of the RAM at one moment, so taking one changes nothing
in the phone, and it can be read at leisure from another thread. The layouts
come from the kernel's own code; docs/HARDWARE.md, "ThreadX", describes them
and the firmware code behind each.
"""
import struct
from typing import NamedTuple

import lzma_engine

RAM = 0x04000000
FLASH_SIZE = 0x00400000     # the flash, at 0
USER, PAGE = 0x08000000, 0x1000     # code that is paged in, 4 KB a stream
USER_PAGES = 0x00038390     # its pages in the flash: a header, the streams, a table of where each starts

# The kernel's own variables.
CURRENT = 0x042f8c74        # the task that runs, 0 while none does
SYSTEM_STATE = 0x042f8c94   # INITIALIZING until the scheduler starts, then how deep interrupts are nested
TICK_OFFSET = 0x042f8cb4    # deadlines are in ms: the system counter (0x8100300c) plus this
INITIALIZING = 0xf0f0f0f0
# (first object, how many there are) of each kind
THREADS = 0x042f8c7c, 0x042f8c80
TIMERS = 0x042f8ca8, 0x042f8cac
EVENT_FLAGS = 0x042f9ea4, 0x042f9ea8
MUTEXES = 0x042f9eac, 0x042f9eb0
SEMAPHORES = 0x042f9eb4, 0x042f9eb8
BYTE_POOLS = 0x042fc464, 0x042fc468
QUEUES = 0x042fc46c, 0x042fc470
HEAPS = 0x042f9ed0          # the list of the heaps that aren't inside another

# The first word of each object.
THREAD_ID, QUEUE_ID, SEMAPHORE_ID = 0x54485244, 0x51554555, 0x53454d41
TIMER_ID, EVENT_FLAGS_ID, BYTE_POOL_ID = 0x4154494d, 0x4456444e, 0x42595445
MUTEX_ID, HEAP_ID = 0x4d555445, 0x5045414b

# A task's state word, and what it waits for in the ones that wait for an object.
READY, COMPLETED, TERMINATED, SUSPENDED, SLEEPING = 0, 1, 2, 3, 4
WAITS = {5: "queue", 6: "semaphore", 7: "event flags", 9: "memory", 13: "mutex"}
STATES = {READY: "ready", COMPLETED: "completed", TERMINATED: "terminated", SUSPENDED: "suspended",
          SLEEPING: "sleeping", **{state: f"waits: {what}" for state, what in WAITS.items()}}

STACK_FILL = b"\x5a"        # what a stack holds where the task has never been
# the block of the layer above the kernel, which holds the task at +8
OS_THREAD, OS_THREAD_MAGIC = 8, (0x20021201, 0x20021202)
OS_THREAD_ID = 4
NONE_YET = 0xffffffff       # a pool's fewest free bytes before anything was taken from it
MAX_NAME = 32
MAX_OBJECTS = 1000          # a list longer than this is damaged


class Damaged(Exception):
    """The RAM doesn't hold what the kernel keeps there: it isn't running
    yet, or was stopped while it changed a list."""


class Task(NamedTuple):
    address: int
    name: str
    id: int | None          # the number the firmware's layer above the kernel knows it by
    priority: int           # 0 is the most urgent
    state: str
    waits_for: str          # the name of the object it waits for
    timeout_ms: int | None  # until it gives up waiting or ends its sleep; None: never
    runs: int               # how often it was given the CPU
    stack: int
    stack_used: int | None  # now; None while it runs, when only the CPU knows
    stack_most: int         # ever


class Queue(NamedTuple):
    address: int
    name: str
    message_bytes: int
    messages: int
    capacity: int
    waiting: list           # the names of the tasks that wait, first to last


class Semaphore(NamedTuple):
    address: int
    name: str
    count: int
    waiting: list


class Mutex(NamedTuple):
    address: int
    name: str
    count: int              # how often its owner has taken it
    owner: str
    waiting: list


class EventFlags(NamedTuple):
    address: int
    name: str
    flags: int
    waiting: list


class Timer(NamedTuple):
    address: int
    name: str
    due_ms: int | None      # None: not started
    period_ms: int          # 0: once


class Pool(NamedTuple):
    """Memory that is handed out in pieces: a byte pool of the kernel, or a
    heap of the layer above it."""
    address: int
    name: str
    kind: str
    size: int
    free: int
    most: int | None        # the most ever in use; None: a heap doesn't keep it
    pieces: int             # the kernel's count for a byte pool, the free pieces of a heap
    waiting: list


class Names:
    """The object names in the flash and in paged code, which stay the same."""

    def __init__(self, flash):
        self.flash = flash
        self.pages = {}

    def read(self, address, size):
        """Up to size bytes, less where the memory ends."""
        if address < FLASH_SIZE:
            return bytes(self.flash[address:min(address + size, FLASH_SIZE)])
        out = b""
        while len(out) < size and address >= USER:
            page, at = divmod(address + len(out) - USER, PAGE)
            part = self.page(page)[at:at + size - len(out)]
            if not part:
                break
            out += part
        return out

    def page(self, n):
        if n not in self.pages:
            self.pages[n] = self.decode(n)
        return self.pages[n]

    def decode(self, n):
        size, count = struct.unpack("<2I", self.flash[USER_PAGES + 8:USER_PAGES + 16])
        table = USER_PAGES + size
        if n >= count or table + 4 * count > len(self.flash):
            return b""
        start, = struct.unpack("<I", self.flash[table + 4 * n:table + 4 * n + 4])
        end = size
        if n + 1 < count:
            end, = struct.unpack("<I", self.flash[table + 4 * n + 4:table + 4 * n + 8])
        if not 0 < start < end <= size:
            return b""
        return lzma_engine.decode(bytes(self.flash[USER_PAGES + start:USER_PAGES + end]), PAGE)[2]


class Snapshot:
    """The kernel's objects in ram, a copy of the RAM made ms after reset;
    sp is the CPU's stack pointer then."""

    def __init__(self, ram, ms, names, sp=0):
        self.ram, self.ms, self.names, self.sp = ram, ms, names, sp
        self.problems = []      # what was wrong with the lists read so far

    # reading

    def words(self, address, count):
        at = address - RAM
        if at < 0 or at + 4 * count > len(self.ram) or address & 3:
            raise Damaged(f"no RAM at 0x{address:x}")
        return struct.unpack_from(f"<{count}I", self.ram, at)

    def word(self, address):
        return self.words(address, 1)[0]

    def name(self, pointer):
        """The text at pointer; its address when there is none to show."""
        if RAM <= pointer < RAM + len(self.ram):
            raw = self.ram[pointer - RAM:pointer - RAM + MAX_NAME]
        elif pointer:
            raw = self.names.read(pointer, MAX_NAME)
        else:
            return "-"
        text = raw.split(b"\0")[0].decode("latin-1")
        return text if text.isascii() and text.isprintable() and text else f"0x{pointer:08x}"

    def name_of(self, address):
        """The name of the object at address."""
        try:
            return self.name(self.word(address + (0x28 if self.word(address) == THREAD_ID else 4)))
        except Damaged:
            return f"0x{address:08x}"

    def chain(self, first, link):
        """The addresses of a circular list; link is where an object has the
        address of the next."""
        at, seen = first, []
        while at and len(seen) < MAX_OBJECTS:
            seen.append(at)
            at = self.word(at + link)
            if at == first:
                return seen
        if not first:
            return []
        raise Damaged("the list doesn't come back to its start")

    def created(self, kind, where, id, link):
        """The objects of a kind. A list that is damaged is cut off where it
        stops making sense, and noted in problems."""
        first, count = (self.word(a) for a in where)
        found = []
        try:
            for address in self.chain(first, link) if count else []:
                if self.word(address) != id:
                    raise Damaged(f"0x{address:08x} is none")
                found.append(address)
        except Damaged as e:
            self.problems.append(f"{kind}: {e}")
        else:
            if len(found) != count:
                self.problems.append(f"{kind}: {len(found)} in the list, {count} by the kernel's count")
        return found

    def waiting(self, first, count):
        """The names of the tasks waiting for an object: they are linked at +0x90."""
        if not count:
            return []
        try:
            return [self.name_of(a) for a in self.chain(first, 0x90)]
        except Damaged:
            return ["?"]

    def left(self, deadline):
        """How long until a deadline of the kernel's, in ms."""
        ms = deadline - self.ms - self.word(TICK_OFFSET) & 0xffffffff
        return 0 if ms >> 31 else ms    # past: it is about to be seen to

    # the objects

    @property
    def running(self):
        """Whether there is a kernel: False before it is set up."""
        try:
            return self.word(SYSTEM_STATE) != INITIALIZING and bool(self.word(THREADS[1]))
        except Damaged:
            return False

    def tasks(self):
        current = self.word(CURRENT)
        return [self.task(a, a == current) for a in self.created("tasks", THREADS, THREAD_ID, 0xa8)]

    def task(self, at, current):
        w = self.words(at, 0xbc // 4)
        state, start, size = w[0x30 // 4], w[0x0c // 4], w[0x14 // 4]
        sp = w[0x08 // 4]
        if current:     # its saved stack pointer is from when it last stopped
            sp = self.sp
        used = start + size - sp if start <= sp <= start + size else None
        waits_for, timeout = "", None
        if state in WAITS:
            waits_for = self.name_of(w[0x8c // 4])
        if (state in WAITS or state == SLEEPING) and w[0x78 // 4]:     # its timer is started
            timeout = self.left(w[0x68 // 4])
        return Task(at, self.name(w[0x28 // 4]), self.os_id(at), w[0x2c // 4],
                    "running" if current and state == READY else STATES.get(state, f"state {state}"),
                    waits_for, timeout, w[0x04 // 4], size, used, self.stack_most(start, size))

    def stack_most(self, start, size):
        """A stack is filled when its task is made, and used from its end
        down; what is left of the filling at the start was never used."""
        stack = self.ram[start - RAM:start - RAM + size] if start >= RAM else b""
        return len(stack.lstrip(STACK_FILL))

    def os_id(self, at):
        try:
            magic, id = self.words(at - OS_THREAD, 2)
        except Damaged:
            return None
        return id if magic in OS_THREAD_MAGIC else None

    def queues(self):
        for at in self.created("queues", QUEUES, QUEUE_ID, 0x30):
            w = self.words(at, 0x38 // 4)
            yield Queue(at, self.name(w[1]), 4 * w[2], w[4], w[3], self.waiting(w[10], w[11]))

    def semaphores(self):
        for at in self.created("semaphores", SEMAPHORES, SEMAPHORE_ID, 0x14):
            w = self.words(at, 0x1c // 4)
            yield Semaphore(at, self.name(w[1]), w[2], self.waiting(w[3], w[4]))

    def mutexes(self):
        for at in self.created("mutexes", MUTEXES, MUTEX_ID, 0x24):
            w = self.words(at, 0x2c // 4)
            yield Mutex(at, self.name(w[1]), w[2], self.name_of(w[3]) if w[2] else "", self.waiting(w[7], w[8]))

    def event_flags(self):
        for at in self.created("event flags", EVENT_FLAGS, EVENT_FLAGS_ID, 0x18):
            w = self.words(at, 0x20 // 4)
            yield EventFlags(at, self.name(w[1]), w[2], self.waiting(w[4], w[5]))

    def timers(self):
        for at in self.created("timers", TIMERS, TIMER_ID, 0x28):
            w = self.words(at, 0x30 // 4)
            yield Timer(at, self.name(w[1]), self.left(w[2]) if w[6] else None, w[3])

    def pools(self):
        for at in self.created("byte pools", BYTE_POOLS, BYTE_POOL_ID, 0x2c):
            w = self.words(at, 0x48 // 4)
            yield Pool(at, self.name(w[1]), "byte pool", w[7], w[2],
                       0 if w[14] == NONE_YET else w[7] - w[14], w[3], self.waiting(w[9], w[10]))
        try:
            for at in self.heads(HEAPS, 0x3c):
                yield self.heap(at, "heap")
                for child in self.heads(at + 0x34, 0x34):
                    yield self.heap(child, "heap in it")
        except Damaged as e:
            self.problems.append(f"heaps: {e}")

    def heads(self, head, link):
        """The heaps on a list whose head is linked in as they are."""
        return [a - link for a in self.chain(head, 0)[1:]] if self.word(head) else []

    def heap(self, at, kind):
        """A heap: a header, then the state and the pieces of an allocator of
        the dlmalloc family, whose pieces have their size at +4, with bit 1
        set while in use."""
        if self.word(at) != HEAP_ID:
            raise Damaged(f"0x{at:08x} is none")
        size, state = self.words(at + 4, 2)
        free = pieces = 0
        top, segment = self.word(state + 0x18), state + 0x1bc
        for _ in range(MAX_OBJECTS):
            base, length, segment_next = self.words(segment, 3)
            piece = base + (-(base + 8) & 7)
            while base <= piece < base + length:
                head = self.word(piece + 4)
                if not head & 2:
                    free, pieces = free + (head & ~7), pieces + 1
                if piece == top or head & ~7 < 8:       # the last, or the mark after it
                    break
                piece += head & ~7
            if not segment_next:
                break
            segment = segment_next
        name = self.ram[at + 0x0c - RAM:at + 0x30 - RAM].split(b"\0")[0].decode("latin-1")
        return Pool(at, name, kind, size, free, None, pieces, [])

    # showing

    def text(self):
        """Everything, as the lines of a listing."""
        when = f"ThreadX at {self.ms} ms"
        if not self.running:
            return f"{when}: the kernel isn't running yet\n"
        try:
            sections = [self.show_tasks(), *self.show_objects()]
        except Damaged as e:
            return f"{when}: can't be read: {e}\n"
        lines = [when]
        for title, columns, rows in sections:
            lines += ["", f"{title}: {len(rows)}", *table(columns, rows)]
        if self.problems:
            lines += ["", "stopped while a list was being changed, or it is damaged:",
                      *(f"  {p}" for p in self.problems)]
        return "\n".join(lines) + "\n"

    def show_tasks(self):
        tasks = sorted(self.tasks(), key=lambda t: (t.priority, t.address))
        return ("tasks", "id name >priority state waits_for >timeout_ms >runs >stack >used_now >most_used >%",
                [(show_id(t.id), t.name, t.priority, t.state, t.waits_for, dash(t.timeout_ms), t.runs, t.stack,
                  dash(t.stack_used), t.stack_most, percent(t.stack_most, t.stack)) for t in tasks])

    def show_objects(self):
        yield ("queues", "name >messages >capacity >bytes_each waiting_tasks",
               [(q.name, q.messages, q.capacity, q.message_bytes, ", ".join(q.waiting)) for q in self.queues()])
        yield ("semaphores", "name >count waiting_tasks",
               [(s.name, s.count, ", ".join(s.waiting)) for s in self.semaphores()])
        yield ("mutexes", "name >taken owner waiting_tasks",
               [(m.name, m.count, m.owner, ", ".join(m.waiting)) for m in self.mutexes()])
        yield ("event flags", "name flags waiting_tasks",
               [(e.name, f"{e.flags:08x}", ", ".join(e.waiting)) for e in self.event_flags()])
        yield ("timers", "name >due_ms >period_ms",
               [(t.name, "stopped" if t.due_ms is None else t.due_ms, t.period_ms or "once") for t in self.timers()])
        yield ("memory pools", "name kind >size >free >used_% >most_used >pieces waiting_tasks",
               [(p.name, p.kind, p.size, p.free, percent(p.size - p.free, p.size), dash(p.most), p.pieces,
                 ", ".join(p.waiting)) for p in self.pools()])


def show_id(id):
    return "-" if id is None else str(id) if id < 0x1000 else f"{id:x}"


def dash(value):
    return "-" if value is None else value


def percent(part, whole):
    return round(100 * part / whole) if whole else 0


def table(columns, rows):
    """Lines of aligned columns: > before a title is for numbers, and _ in
    one stands for a space."""
    titles = columns.split()
    right = [t.startswith(">") for t in titles]
    cells = [[t.lstrip(">").replace("_", " ") for t in titles], *([str(c) for c in row] for row in rows)]
    widths = [max(map(len, column)) for column in zip(*cells)]
    return ["  " + "  ".join(c.rjust(w) if r else c.ljust(w) for c, w, r in zip(row, widths, right)).rstrip()
            for row in cells] if rows else []
