"""The saved phone (--state): its flash, kept between runs.

  FILE           the flash as the phone last left it
  FILE.source    SHA-256 of the dump it was made from
  FILE.battery   battery voltage in mV

A saved phone is only used with the dump it was made from. When a different
dump is booted, the old saved phone stays where it is until the first save,
which moves it to FILE.from-XXXXXXXX (the start of its dump's SHA-256, or
"unknown") instead of overwriting it; rename it back to FILE, and FILE's tag
with it, to use it again.
"""
import hashlib


class SavedPhone:
    def __init__(self, path, dump, log=print):
        self.path = path            # None: nothing is kept
        self.dump = dump            # the dump's flash.bin
        self.log = log
        self.dump_hash = hashlib.sha256(dump.read_bytes()).hexdigest()
        self.saved_hash = None      # of the flash as loaded or last saved
        self.foreign = False        # the file there is from another dump

    def beside(self, suffix):
        return self.path.with_name(self.path.name + suffix)

    def tag(self):
        """Hash of the dump the saved phone was made from, or None."""
        try:
            return self.beside(".source").read_text().strip() or None
        except OSError:
            return None

    def load(self):
        """The flash to boot: the saved phone if it was made from this dump,
        else the dump."""
        source = self.dump
        if self.path and self.path.exists():
            self.foreign = self.tag() != self.dump_hash
            if self.foreign:
                self.log(f"flash: {self.path} was saved from a different dump, starting from the dump")
            else:
                self.log(f"flash: saved state {self.path}")
                source = self.path
        data = source.read_bytes()
        self.saved_hash = hashlib.sha256(data).digest()
        return data

    def save(self, data):
        """Write the flash if the firmware changed it since the last save
        (its settings, contacts and messages live in flash)."""
        digest = hashlib.sha256(data).digest()
        if not self.path or digest == self.saved_hash:
            return
        self.path.parent.mkdir(parents=True, exist_ok=True)
        if self.foreign:
            self.keep_aside()
        # the tag goes first: a flash without its tag would look like one
        # from a different dump
        if self.tag() != self.dump_hash:
            tmp = self.beside(".source.tmp")
            tmp.write_text(self.dump_hash + "\n")
            tmp.replace(self.beside(".source"))
        tmp = self.beside(".tmp")
        tmp.write_bytes(data)
        tmp.replace(self.path)
        self.saved_hash = digest
        self.log(f"flash: saved state to {self.path}")

    def keep_aside(self):
        tag = self.tag()
        name = ".from-" + (tag[:8] if tag else "unknown")
        aside, n = self.beside(name), 2
        while aside.exists():
            aside, n = self.beside(f"{name}-{n}"), n + 1
        # last, so that a save that fails here can be tried again
        if tag:
            aside.with_name(aside.name + ".source").write_text(tag + "\n")
        self.path.rename(aside)
        self.foreign = False
        self.log(f"flash: kept the other dump's saved state as {aside}")

    def battery(self):
        """The battery voltage when the saved phone last ran, if known."""
        if self.path is None:
            return None
        try:
            return float(self.beside(".battery").read_text())
        except (OSError, ValueError):
            return None

    def save_battery(self, mv):
        if self.path:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            self.beside(".battery").write_text(f"{mv:.0f}\n")
