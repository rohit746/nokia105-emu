"""The dictionaries of the resource image, by which the text input guesses a word
from one press for each letter. docs/RESOURCES.md has the format, tools/resources.py
uses this, and tools/dictionary_runs.py compares it with the firmware's own code.

Dictionary.decode(data) reads one and encode() makes its bytes again from the
letters, the states and the tables: every place, size and number is worked out anew.
words(keys) gives the words it has for some keys, in the order of the phone.

A dictionary is no list of words but a machine: each key leads from one state to
the next and says how the words so far go on. States lead back to earlier ones, so it
has words for keys of any length.
"""
import collections
import struct
from dataclasses import dataclass, field

from pictures import need, strict

PART = 0x3c00                       # a dictionary is cut into entries of this size (0x0827a004)
START = b"Copyright "
LANGUAGES = {0x109: "English", 0x139: "Hindi", 0x14b: "Bengali"}
MARK = 0xc36e                       # the firmware refuses a dictionary with another (0x08161258)
HEAD = struct.Struct("<32s9B3sIH4sH4BBHHI")
VERSION, KIND, FORMAT, CLASS = 3, 0, 3, 2       # what 0x08160820 asks for
WORDS = 32                          # as many words at most for some keys, and as many keys
ORDERED = 4                         # so many letters of a key change places by the letter before
LAST = 8                            # of the first four bits of a pair: the last of its list
SEEN = 64                           # so many of the pairs are left out once a list has had them


@dataclass
class Step:
    """What a key does in a state. pairs has the words that it leads to, the
    likeliest first: which letter of the key, and which of the words so far it
    goes behind. to is the number of the block of the next state, None if that is
    the one right behind this one."""
    pairs: list
    to: int


@dataclass
class Group:
    """Blocks that begin a multiple of step from the first one, so that a place in it is a small
    number. filled: whether the last one takes up its whole place though it is shorter."""
    step: int
    count: int
    filled: bool = False


@dataclass
class Dictionary:
    language: int
    keys: list              # for each key its (letter, capital), the likeliest first
    shown: list             # for each key ([letters], [capitals]) as they are listed
    orders: list            # which of the first letters of a key is the likeliest, by the letter before
    blocks: list            # lists of states, each a dict key -> Step; the first block begins the words
    near: int               # so many blocks behind the first have their place in a table of its own
    groups: list            # Group, for the other blocks
    key_sets: list          # what sets of keys states have, by number; None is the number of one that isn't here
    pairs: list             # the same for the pairs of a step
    steps: dict             # what decides how long the numbers of each kind are
    punctuation: dict = field(default_factory=dict)     # key -> its signs, for the keys that have no letters
    kinds: list = field(default_factory=list)           # (first character, [(key, kind) or None])
    stop: int = 0           # the sign at the end of a sentence
    copyright: str = "Copyright"
    mark: int = MARK
    features: int = 2
    alphabet: int = 0xf
    unknown_23: int = 4
    unknown_24: int = 5
    unknown_32: bytes = bytes(4)
    unknown_3a: int = 1
    unknown_41: int = 0

    # what it is for

    def order(self, key, before, letter):
        """The numbers of the first letters of a key, the likeliest first, behind a letter of another key."""
        plain = [k for k in range(len(self.keys)) if k not in self.punctuation]
        if key not in plain or before not in plain or letter >= ORDERED:
            return tuple(range(ORDERED))
        return self.orders[len(plain) * (ORDERED * plain.index(before) + letter) + plain.index(key)]

    def words(self, keys, capitals=()):
        """The words for some keys, numbers from 0 (the key 1) to 9 (the key 0), in the order in
        which the phone offers them. capitals: which places get a capital letter."""
        found, state, before = [()] * WORDS, (0, 0), None
        for key in keys:
            step = self.blocks[state[0]][state[1]].get(key)
            if step is None:
                return []
            longer = []
            for letter, parent in step.pairs:
                if parent >= len(found):
                    break
                word = found[parent]
                if word and letter < ORDERED:
                    letter = self.order(key, before, word[-1])[letter]
                longer.append((*word, letter))
            found, before = longer, key
            state = follow(state, step)
        return ["".join(chr(self.keys[key][letter][i in capitals]) for i, (key, letter) in enumerate(zip(keys, word)))
                for word in found] if keys else []

    def counts(self, longest):
        """[(how many rows of keys have words, how many words)] for rows of 1, 2 ... longest keys."""
        rows, found = {((0, 0), WORDS): 1}, []
        for _ in range(longest):
            after = collections.Counter()
            for (state, words), times in rows.items():
                for step in self.blocks[state[0]][state[1]].values():
                    longer = next((i for i, (_, parent) in enumerate(step.pairs) if parent >= words), len(step.pairs))
                    if longer:
                        after[follow(state, step), longer] += times
            rows = after
            found.append((sum(rows.values()), sum(words * times for (_, words), times in rows.items())))
        return found

    # building

    def encode(self):
        sets, pairs = numbered(self.key_sets), numbered(self.pairs)
        table = [pair for pair in self.pairs if pair is not None]
        places, coded, end = self.place(sets, pairs, table)
        starts = [places[1 + self.near + sum(group.count for group in self.groups[:i])] for i in range(len(self.groups))]
        parts = [
            letters_of([[a for a, _ in key] for key in self.keys], [[b for _, b in key] for key in self.keys], False),
            letters_of(*([key[i] for key in self.shown] for i in (0, 1)), True),
            struct.pack(f"<{self.near}I", *places[1:1 + self.near]),
            b"".join(struct.pack("<HI", group.step, start) for group, start in zip(self.groups, starts)),
            from_fours([four for i in range(len(self.key_sets)) for four in fours(self.key_sets[i] or (), 3)]),
            bytes(sum(letter << 2 * i for i, letter in enumerate(order)) for order in self.orders),
            b"".join(bytes(pair) for pair in table),
            bytes(len(signs) for _, signs in sorted(self.punctuation.items()))
            + b"".join(wide(signs) for _, signs in sorted(self.punctuation.items())),
            b"".join(struct.pack("<H2B", first, len(found) - 1, 0) for first, found in self.kinds)
            + bytes(0xff if one is None else one[0] << 4 | one[1] for _, found in self.kinds for one in found)]
        size = HEAD.size + 49 + 4 * bool(self.kinds)
        at = [size + sum(map(len, parts[:i])) for i in range(len(parts) + 1)]
        signs = sum(1 << key for key in self.punctuation)
        head = HEAD.pack(
            self.copyright.encode("latin-1").ljust(32), VERSION, KIND, 0, self.unknown_23, self.unknown_24, len(self.keys),
            len(self.shown), 1, len(self.kinds), bytes(3), self.features, FORMAT, self.unknown_32, self.language, CLASS,
            self.alphabet, self.unknown_3a, self.mark >> 8, 0, self.stop, signs, self.unknown_41)
        head += struct.pack("<6HBHBHI2H", at[0], at[1], at[2], at[3], at[4], at[5], len(parts[7]), at[7], self.mark & 0xff, at[6],
                            2 * at[9], len(parts[6]), len(parts[4]))
        head += b"".join(struct.pack("<2B2H", *self.steps[name], numbers.get(None, 0)) for name, numbers in
                         (("key_sets", sets), ("pairs", pairs)))
        head += struct.pack("<HB", len(self.groups), self.near)
        head += b"".join(struct.pack("<2BH", *self.steps[name]) for name in ("group", "place"))
        if self.kinds:
            head += struct.pack("<2H", at[8], at[8])
        need(len(head) == size, "a head of another size")
        out = []
        for place, states in zip(places, coded):
            out += [0] * (place - len(out)) + states
        out += [0] * (end - len(out))
        return head + b"".join(parts) + from_fours(out)

    def place(self, sets, pairs, table):
        """Where each block begins, in units of four bits, its states, and where all end. A place is written as a
        group and a number in it, and long blocks take up several numbers. So it starts with
        the smallest numbers and takes what comes out until that stays the same."""
        names = [None, *((0, i) for i in range(self.near))]
        names += [(1, g, i) for g, group in enumerate(self.groups) for i in range(group.count)]
        need(len(names) == len(self.blocks), "the groups have another number of blocks")
        while True:
            coded = [[four for state in block for four in self.encode_state(state, sets, pairs, table, names)]
                     for block in self.blocks]
            places, found, at = [0], [None], len(coded[0])
            for i, block in enumerate(coded[1:1 + self.near]):
                places.append(at)
                found.append((0, i))
                at += len(block)
            for g, group in enumerate(self.groups):
                first = at
                for block in coded[len(places):len(places) + group.count]:
                    number = -((first - at) // group.step)
                    places.append(first + number * group.step)
                    found.append((1, g, number))
                    at = places[-1] + len(block)
                if group.filled:
                    at = max(at, places[-1] + group.step)
            if found == names:
                return places, coded, at
            names = found

    def encode_state(self, state, sets, pairs, table, names):
        keys = tuple(sorted(state))
        out = split_number(sets[keys if keys in sets else None], self.steps["key_sets"])
        if keys not in sets:
            out += fours(keys, len(self.keys) + 3 >> 2)
        for key in keys:
            step, had = state[key], []
            for i, pair in enumerate(step.pairs):
                last = LAST * (i == len(step.pairs) - 1)
                if pair in pairs:
                    place = table.index(pair)
                    number = place - sum(one < place for one in had)
                    if place < SEEN:
                        had.append(place)
                    escape = pairs.get(None, len(self.pairs))
                    first, *rest = split_number(number + (number >= escape), self.steps["pairs"], LAST)
                else:
                    letter, parent = pair
                    first, *rest = split_number(pairs[None], self.steps["pairs"], LAST)
                    rest += [parent >> 4, parent & 15, letter]
                out += [first | last, *rest]
            if step.to is None:
                out.append(0)
            else:
                need(step.to, "a step to the first block, which has no place to write")
                kind, *numbers = names[step.to]
                if kind == 0:
                    out.append(1 + numbers[0])
                else:
                    first, *rest = split_number(numbers[0], self.steps["group"], 15 - self.near)
                    out += [1 + self.near + first, *rest, *split_number(numbers[1], self.steps["place"])]
        return out

    # parsing

    @classmethod
    @strict
    def decode(cls, data):
        (copyright_, version, kind, flags, unknown_23, unknown_24, keys, listed, trees, ranges, zero, features, format_, unknown_32,
         language, class_, alphabet, unknown_3a, mark, unknown_3c, stop, signs, unknown_41) = HEAD.unpack_from(data)
        need(copyright_.startswith(START), "no dictionary")
        need((version, kind, trees, format_, class_, flags) == (VERSION, KIND, 1, FORMAT, CLASS, 0) and keys == listed,
             "a dictionary of another kind")
        need(not any(zero) and not unknown_3c and ranges < 3, "a head with something more")
        at = HEAD.size
        (at_keys, at_shown, at_near, at_groups, at_sets, at_orders, signs_size, at_signs, low, at_pairs, tree, pairs_size,
         sets_size) = struct.unpack_from("<6HBHBHI2H", data, at)
        *set_steps, no_set, a, b, c, no_pair = struct.unpack_from("<2B2H2B2H", data, at + 26)
        groups, near, *place_steps = struct.unpack_from("<HB2BH2BH", data, at + 38)
        steps = {"key_sets": tuple(set_steps), "pairs": (a, b, c), "group": tuple(place_steps[:3]), "place": tuple(place_steps[3:])}
        need(tree % 2 == 0 and tree // 2 <= len(data), "the states are outside")
        small, capital, _ = read_letters(data, at_keys, keys, False)
        shown = read_letters(data, at_shown, keys, True)
        sets = [key_set(value) for value in read_threes(data[at_sets:at_sets + sets_size])]
        need(no_set < len(sets) and sets[no_set] == (), "a set of keys in the place of the one that says there is none")
        sets[no_set] = None
        pairs = [tuple(data[i:i + 2]) for i in range(at_pairs, at_pairs + pairs_size, 2)]
        pairs.insert(no_pair, None)
        counts = data[at_signs:at_signs + bin(signs).count("1")] if signs else b""
        punctuation, place = {}, at_signs + len(counts)
        for key, count in zip([k for k in range(keys) if signs >> k & 1], counts):
            punctuation[key] = "".join(map(chr, struct.unpack_from(f"<{count}H", data, place)))
            place += 2 * count
        need(place - at_signs == signs_size, "the signs of the keys have another size")
        kinds = []
        if ranges:
            wide_table, place = struct.unpack_from("<2H", data, at + 49)
            need(wide_table == place, "a table that no dictionary of this phone has")
            heads = [struct.unpack_from("<H2B", data, place + 4 * i) for i in range(ranges)]
            place += 4 * ranges
            for first, more, _ in heads:
                need(not _, "a range of characters of another kind")
                kinds.append((first, [None if one == 0xff else (one >> 4, one & 15) for one in data[place:place + more + 1]]))
                place += more + 1
        reader = States(data[tree // 2:], keys, sets, pairs, steps, struct.unpack_from(f"<{near}I", data, at_near),
                        [struct.unpack_from("<HI", data, at_groups + 6 * i) for i in range(groups)])
        blocks, found = reader.blocks()
        return cls(language, [list(zip(a, b)) for a, b in zip(small, capital)], list(zip(*shown[:2])),
                   [tuple(one >> 2 * i & 3 for i in range(ORDERED)) for one in data[at_orders:at_pairs]], blocks, near, found, sets,
                   pairs, steps, punctuation, kinds, stop, copyright_.decode("latin-1").rstrip(), mark << 8 | low, features,
                   alphabet, unknown_23, unknown_24, unknown_32, unknown_3a, unknown_41)


class States:
    """The states of a dictionary, which are numbers of four bits each."""

    def __init__(self, data, keys, sets, pairs, steps, near, groups):
        self.fours, self.at = [four for byte in data for four in (byte >> 4, byte & 15)], 0
        self.keys, self.sets, self.pairs, self.steps = keys, sets, pairs, steps
        self.table = [pair for pair in pairs if pair is not None]
        self.no_pair = pairs.index(None)
        self.near, self.groups = near, groups

    def four(self):
        self.at += 1
        return self.fours[self.at - 1]

    def number(self, name, first=None):
        """A number of one to four fours: 0x08161448."""
        steps = self.steps[name]
        value, more = self.four() if first is None else first, 0
        while more < len(steps) and value >= steps[more]:
            value = (value - steps[more] << 4) + self.four()
            more += 1
        return value + sum(steps[:more])

    def step_pairs(self):
        found, left, last = [], list(range(min(SEEN, len(self.table)))), 0
        while not last:
            first = self.four()
            last, number = first & LAST, self.number("pairs", first & ~LAST)
            if number == self.no_pair:
                parent = self.four() << 4 | self.four()
                need(parent < WORDS, "a pair with a word that can't be there")
                found.append((self.four(), parent))
                continue
            number -= number > self.no_pair
            found.append(self.table[left.pop(number) if number < len(left) else number + SEEN - len(left)])
        return found

    def state(self):
        """A state, whose steps have places instead of the numbers of blocks."""
        number = self.number("key_sets")
        keys = self.sets[number]
        if keys is None:
            value = 0
            for _ in range(self.keys + 3 >> 2):
                value = value << 4 | self.four()
            keys = key_set(value)
        state = {}
        for key in keys:
            pairs, first = self.step_pairs(), self.four()
            if first == 0:
                place = None
            elif first <= len(self.near):
                place = self.near[first - 1]
            else:
                step, start = self.groups[self.number("group", first - len(self.near) - 1)]
                place = start + step * self.number("place")
            state[key] = Step(pairs, place)
        return state

    def block(self):
        """States up to one that goes on elsewhere with every key."""
        block = [self.state()]
        while any(step.to is None for step in block[-1].values()):
            block.append(self.state())
        return block

    def blocks(self):
        """All blocks, and the groups."""
        blocks, places, groups = [self.block()], {0: 0}, []
        for place in self.near:
            need(place == self.at, "a block isn't right behind the one before")
            places[place] = len(blocks)
            blocks.append(self.block())
        size = len(self.fours)
        for i, (step, start) in enumerate(self.groups):
            need(start == self.at and step, "a group isn't right behind the one before")
            end, count = self.groups[i + 1][1] if i + 1 < len(self.groups) else size, 0
            while True:
                places[self.at], begin = len(blocks), self.at
                blocks.append(self.block())
                count += 1
                if end == self.at or end == size == self.at + 1:
                    groups.append(Group(step, count))
                    break
                if end == begin + step:
                    groups.append(Group(step, count, True))
                    break
                self.skip(start - (start - self.at) // step * step)
                need(self.at < end, "a group has another size")
            self.skip(end)
        for block in blocks:
            for state in block:
                for step in state.values():
                    if step.to is not None:
                        need(step.to in places, "a step to where no block begins")
                        step.to = places[step.to]
        return blocks, groups

    def skip(self, at):
        need(not any(self.fours[self.at:at]), "something between two blocks")
        self.at = at


def follow(state, step):
    """(block, number in it) of the state that a step leads to."""
    return (state[0], state[1] + 1) if step.to is None else (step.to, 0)


def split_number(value, steps, limit=16):
    """The fours of States.number(): the first is below limit."""
    more = 0
    while more < len(steps) and value >= steps[more]:
        value -= steps[more]
        more += 1
    # what is left goes into the last four, and what doesn't fit there is added to the step before
    out = []
    for step in reversed(steps[:more]):
        out.append(value & 15)
        value = (value >> 4) + step
    need(value < limit, "a number is too large for its steps")
    return [value, *reversed(out)]


def numbered(entries):
    """entry -> number, the first of equal ones."""
    return {entry: i for i, entry in reversed(list(enumerate(entries)))}


def fours(keys, count):
    value = sum(1 << key for key in keys)
    return [value >> 4 * i & 15 for i in reversed(range(count))]


def from_fours(values):
    values = values + [0] * (len(values) % 2)
    return bytes(a << 4 | b for a, b in zip(values[::2], values[1::2]))


def key_set(value):
    return tuple(key for key in range(16) if value >> key & 1)


def read_threes(data):
    """Numbers of 12 bits, two in three bytes."""
    values = [four for byte in data for four in (byte >> 4, byte & 15)]
    return [a << 8 | b << 4 | c for a, b, c in zip(values[::3], values[1::3], values[2::3])]


def wide(text):
    return b"".join(struct.pack("<H", ord(c)) for c in text)


def letters_of(small, capital, both):
    """How many letters each key has, for capitals too if both, and the letters."""
    counts = bytes(map(len, small)) + (bytes(map(len, capital)) if both else b"")
    return counts + b"".join(struct.pack(f"<{len(key)}H", *key) for key in (*small, *capital))


def read_letters(data, at, keys, both):
    counts = data[at:at + keys], data[at + keys * both:at + keys * both + keys]
    at, found = at + keys + keys * both, []
    for part in counts:
        found.append([])
        for count in part:
            found[-1].append(list(struct.unpack_from(f"<{count}H", data, at)))
            at += 2 * count
    return *found, at


# in the resource image

def parts(entries):
    """The dictionaries among a module's entries of type 5: (the number of the first part, how many, the data).
    A part of the full size goes on in the next entry. The other entries have one byte."""
    found = []
    for i, entry in enumerate(entries):
        if entry.data.startswith(START):
            found.append([i + 1, 1, entry.data])
        elif len(entry.data) > 1 and found and found[-1][0] + found[-1][1] == i + 1 and len(found[-1][2]) % PART == 0:
            found[-1][1] += 1
            found[-1][2] += entry.data
    return [tuple(one) for one in found]


def cut(data):
    """The parts of a dictionary, as the entries have them."""
    return [data[i:i + PART] for i in range(0, len(data), PART)]
