"""The two UARTs: 0x83000000 (INTC line 18) and 0x84000000 (line 19), and what
plugs into them on the computer: files, scripted bytes and terminals.

The driver (kern 0x402a1e8..0x402a8f8) shows the registers, and Linux's sprd_serial
driver has the same layout; what only that one says is marked:
  +0x00 a byte to send    +0x04 the next byte that came
  +0x08 interrupts, enabled or not    +0x10 enable    +0x14 write 1 to clear
  +0x2c those of +0x08 that are enabled
        bit 0  as many bytes came as +0x20 says    bit 1  room to send
        bit 7  a break (Linux): never comes here
        bit 13 bytes came, but fewer than that, and no more follow
  +0x0c bits 0 to 7 bytes that came, bits 8 to 15 bytes that wait to be sent
  +0x18 bit 1 parity    bits 2, 3 data bits, from 5    bits 4, 5 stop bits: 1 is one, 3 two (Linux)
  +0x1c bits 7, 8 the lines for flow control    bits 9 to 13 how long nothing has to come
        for bit 13 of +0x08 (the names of both: Linux)    bit 15 the DMA is asked
  +0x20 bits 0 to 6 bytes that make bit 0 of +0x08 come, bits 8 to 14 how many
        may still wait when bit 1 does
  +0x24, +0x28 (5 bits more) what 26 MHz is divided by, for the bits' rate
Each FIFO has 128 bytes (kern 0x402a802).

A byte takes its time, both ways: the code waits for it at the boot (boot1:0x40003a10).
What the code leaves open, and the model decides (inferred):
  - +0x0c counts a byte until all of it is out: the driver takes 0 for that,
    before it changes the rate or switches the clock off;
  - bits 0 and 1 of +0x08 say how it is and can't be cleared, bit 13 comes again
    while bytes are left;
  - bit 1 comes at the level, not one below it;
  - the time in +0x1c is in bits;
  - the DMA is asked to send when the FIFO is empty, as a request moves what fits
    into it at the start (0x000205e4), and to receive from the level on.

The other end waits when the phone's FIFO is full, whether or not the flow control
is on: what is typed isn't lost. Not modelled, as nothing shows or needs them: errors of a
byte, a break, the loop back (bit 14 of +0x1c), the kind of coding that +0x30 to +0x38
set up, and that a UART whose clock is off gets nothing: it hears all here.
"""
import ast
import collections
import contextlib
import os
import select
import threading
import tty

import dma

BASES = 0x83000000, 0x84000000
IRQ_LINES = 18, 19
DMA_LINES = (dma.UART0_SEND, dma.UART0_RECEIVE), (dma.UART1_SEND, dma.UART1_RECEIVE)
RESETS = 1 << 2, 1 << 3         # in the APB's reset register: 0x0001cf7a, 0x0001cfb2
SEND, RECEIVE, STATUS, COUNTS, ENABLE, CLEAR = 0x00, 0x04, 0x08, 0x0c, 0x10, 0x14
FRAME, CONTROL, LEVELS, DIVIDER, DIVIDER_HIGH, MASKED = 0x18, 0x1c, 0x20, 0x24, 0x28, 0x2c
RECEIVED, ROOM, QUIET = 1 << 0, 1 << 1, 1 << 13     # interrupts
BY_DMA = 1 << 15                # of CONTROL
FIFO_BYTES = 128
SOURCE_HZ = 26_000_000

# Where the firmware opens its serial ports: 0 for AT commands, 1 for the log and
# the diagnostic packets, each with the number of a device in r1. 0 and 1 are the UARTs
SERIAL_OPEN = 0x04005c7e
NO_DEVICE = 0xff


def script(text):
    """--uart-send MS:N:TEXT -> (ms, UART, bytes); TEXT has the escapes of Python."""
    ms, number, what = text.split(":", 2)
    ms, number = int(ms, 0), int(number, 0)
    if ms < 0 or number not in range(len(BASES)):
        raise ValueError(text)
    quoted = what.replace('"', '\\"')
    return ms, number, ast.literal_eval(f'b"{quoted}"')


class Terminal:
    """A pseudo-terminal of the computer's for a UART, which any terminal
    program opens. A thread of its own passes on what is typed."""

    def __init__(self, number):
        self.number = number
        self.typed = None               # function(bytes), of the machine that runs now
        self.ours, self.theirs = os.openpty()
        tty.setraw(self.theirs)         # nothing is echoed or changed on the way
        os.set_blocking(self.ours, False)
        self.path = os.ttyname(self.theirs)
        self.closing, self.wake = os.pipe()
        self.thread = threading.Thread(target=self.listen, daemon=True)
        self.thread.start()

    def listen(self):
        while True:
            ready, _, _ = select.select([self.ours, self.closing], [], [])
            if self.closing in ready:
                return
            with contextlib.suppress(BlockingIOError):
                data = os.read(self.ours, 1024)
                if self.typed:
                    self.typed(data)

    def show(self, data):
        # nobody reads, and the terminal's buffer is full: lost, as on an open plug
        with contextlib.suppress(BlockingIOError):
            os.write(self.ours, data)

    def close(self):
        os.write(self.wake, b"x")
        self.thread.join()
        for end in (self.ours, self.theirs, self.closing, self.wake):
            os.close(end)


class Uart:
    def __init__(self, machine, number, sent):
        """sent(byte) gets what the phone sends, as soon as it is in the FIFO."""
        self.m, self.number, self.sent = machine, number, sent
        self.base = BASES[number]
        self.coming = collections.deque()       # what the other end has yet to send
        self.arriving = None                    # the events of Machine.schedule
        self.watching = self.quieting = None
        self.on_rate(0)
        self.clear_state()

    def clear_state(self):
        self.sending = collections.deque()      # by when each byte that waits is out, in blocks
        self.received = collections.deque()
        self.last = 0                           # the last byte that was read
        self.latched = 0                        # QUIET, until it is cleared
        self.quieting = self.stop(self.quieting)
        self.watching = self.stop(self.watching)

    def reg(self, off):
        return self.m.regs.get(self.base + off, 0)

    def registers(self):
        reads = {RECEIVE: self.on_read, STATUS: self.status, COUNTS: self.counts, CLEAR: lambda: 0,
                 MASKED: lambda: self.status() & self.reg(ENABLE)}
        writes = {SEND: self.on_send, CLEAR: self.on_clear,
                  **dict.fromkeys((FRAME, DIVIDER, DIVIDER_HIGH), self.on_rate),
                  **dict.fromkeys((ENABLE, CONTROL, LEVELS), lambda _: self.update())}
        return ({self.base + off: handler for off, handler in reads.items()},
                {self.base + off: handler for off, handler in writes.items()})

    def on_reset(self):
        for off in (ENABLE, FRAME, CONTROL, LEVELS, DIVIDER, DIVIDER_HIGH):
            self.m.regs[self.base + off] = 0
        self.on_rate(0)
        self.clear_state()
        self.update()

    # time

    def on_rate(self, _):
        """How long a byte takes from now on."""
        self.divider = (self.reg(DIVIDER_HIGH) & 0x1f) << 16 | self.reg(DIVIDER) & 0xffff
        frame = self.reg(FRAME)
        stops = 2 if frame >> 4 & 3 == 3 else 1
        self.byte_time = self.blocks(1 + 5 + (frame >> 2 & 3) + (frame >> 1 & 1) + stops)

    def blocks(self, bits):
        return max(1, bits * self.divider * 1000 * self.m.blocks_per_ms // SOURCE_HZ)

    def stop(self, event):
        if event:
            self.m.cancel(event)

    # sending

    def waiting(self):
        while self.sending and self.sending[0] <= self.m.nblocks:
            self.sending.popleft()
        return len(self.sending)

    def on_send(self, value):
        if self.waiting() < FIFO_BYTES:
            before = self.sending[-1] if self.sending else self.m.nblocks
            self.sending.append(before + self.byte_time)
            self.sent(value & 0xff)
        self.update()

    def level(self):
        return self.reg(LEVELS) >> 8 & 0x7f

    # receiving

    def give(self, data):
        """Bytes from the other end."""
        self.coming.extend(data)
        self.go_on()

    def go_on(self):
        if self.coming and not self.arriving and len(self.received) < FIFO_BYTES:
            self.arriving = self.m.schedule(self.byte_time, self.arrived)

    def arrived(self):
        self.arriving = None
        self.received.append(self.coming.popleft())
        self.go_on()
        self.wait_for_quiet()
        self.update()

    def wait_for_quiet(self):
        self.quieting = self.stop(self.quieting)
        bits = self.reg(CONTROL) >> 9 & 0x1f
        if self.received and bits:
            self.quieting = self.m.schedule(self.blocks(bits), self.on_quiet)

    def on_quiet(self):
        self.quieting = None
        self.latched |= QUIET
        self.update()

    def on_read(self):
        if self.received:
            self.last = self.received.popleft()
            if not self.received:
                self.quieting = self.stop(self.quieting)
            self.go_on()
            self.update()
        return self.last

    # interrupts and the DMA

    def counts(self):
        return len(self.received) | self.waiting() << 8

    def enough(self):
        return len(self.received) >= max(1, self.reg(LEVELS) & 0x7f)

    def status(self):
        return self.latched | (RECEIVED if self.enough() else 0) | (ROOM if self.waiting() <= self.level() else 0)

    def on_clear(self, value):
        self.latched &= ~value
        if value & QUIET and not self.quieting:
            self.wait_for_quiet()       # what is still there comes up again
        self.update()

    def update(self):
        left, by_dma = self.waiting(), self.reg(CONTROL) & BY_DMA
        self.m.intc.set_line(IRQ_LINES[self.number], self.status() & self.reg(ENABLE))
        # when enough is out for someone to be told; else nobody looks but the CPU
        due = [self.sending[left - level - 1] for level, wanted in ((self.level(), self.reg(ENABLE) & ROOM), (0, by_dma))
               if wanted and left > level]
        self.watching = self.stop(self.watching)
        if due:
            self.watching = self.m.schedule(min(due) - self.m.nblocks, self.watched)
        send, receive = DMA_LINES[self.number]
        self.m.dma.request(receive, by_dma and self.enough())
        self.m.dma.request(send, by_dma and not left)

    def watched(self):
        self.watching = None
        self.update()


class Uarts:
    """Both of them, with what is at the other end. OUT/uart0.log and OUT/uart1.log
    get every byte the phone sends, as it is."""

    def __init__(self, machine, folder, terminals=()):
        self.m = machine
        self.logs = [open(folder / f"uart{n}.log", "wb") for n in range(len(BASES))]
        self.terminals = {terminal.number: terminal for terminal in terminals}
        for terminal in terminals:
            terminal.typed = lambda data, n=terminal.number: machine.inject("uart", (n, data))
        self.ports = [Uart(machine, n, lambda byte, n=n: self.sent(n, byte)) for n in range(len(BASES))]

    def registers(self):
        reads, writes = {}, {}
        for port in self.ports:
            for table, new in zip((reads, writes), port.registers()):
                table.update(new)
        return reads, writes

    def on_reset(self, bits):
        for port, bit in zip(self.ports, RESETS):
            if bits & bit:
                port.on_reset()

    def sent(self, number, byte):
        self.logs[number].write(bytes([byte]))
        if number in self.terminals:
            self.logs[number].flush()
            self.terminals[number].show(bytes([byte]))

    def give(self, number, data):
        self.ports[number].give(data)

    def close(self):
        for log in self.logs:
            log.close()
