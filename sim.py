"""The SIM interface (0x89000000, INTC line 17): its registers, and the place
where a card plugs in.

What the driver does with the registers (kern 0x4006d78..0x4007a7e) gives their
meaning, together with the order in which ISO 7816-3 has a card switched on and
off, which the driver follows step by step:
  +0x00 a byte to send    +0x04 the next byte that came
  +0x08 interrupts    +0x10 enable    +0x14 write 1 to clear
        bit 0  as many bytes came as +0x3c says     bit 1  no more bytes to send
        bit 2  a byte came with a wrong parity      bit 3  the card refused a byte
        bit 4  the card is silent                   bit 7, 8 (see below)
        bit 9  bytes came, but fewer than that, and no more follow
  +0x18 bits 0, 1  how bits stand for a byte (coding)     bit 2  parity
        bit 4  empties the FIFO of what came      bit 5  the one of what is sent
        bit 6  the card's reset contact, 1 = the card runs
        bit 10 waits for the card, which bit 4 of +0x08 ends (with bit 9)
        bit 15 holds the contacts low, while the card is off
  +0x1c bits 8 to 10 divide the clock      bit 11  the card's clock runs
  +0x20 how long a bit lasts, in periods of 26 MHz
  +0x24 bits 0 to 7  which waits run      bits 8, 9  receive, send through the DMA
  +0x3c bytes that make bit 0 of +0x08 come, bits 8 to 15 the same for bit 1
  +0x40 bytes that came, bits 8 to 14 bytes that wait to be sent
The DMA carries the bytes when a card has agreed to a faster rate: one for each
that came, and the next 16 at most when all before are sent (kern 0x40078c0,
0x400790c, user 0x80c76fc). When the real block asks for those isn't known.
Each FIFO has 64 bytes (kern 0x40074fe). registers/sim.csv has the other registers.

Card: anything with these three, given to Sim.insert(). A byte is an int, and
what a card sends is bytes; an answer takes its time, byte by byte.
  inverse         whether it uses the inverse convention
  reset()         the reset contact went up: gives the answer to reset
  receive(byte)   a byte came: gives what the card sends now, b"" for nothing
simcard.py has a small one. The card sees its clock and its reset contact, not
its supply, which the driver has on by then. A card that stays silent makes the
block interrupt (bit 4).

Not in the model, as nothing shows what they do or how they look to the driver:
  - parity: every byte comes right, and bits 2 and 3 of +0x08 never come;
  - bits 7 and 8 of +0x08: the driver's handler only clears them (kern 0x4006f46),
    but for bit 7 with bit 8 of +0x18 set, which is a card taken out. Nothing
    sets that bit.
How long the block waits for a silent card isn't known. Here it is the longest
wait that ISO 7816-3 gives a card that asks for no other, 960 * 10 bits. The
firmware has a timer for the same (user 0x80c7da2), 10 ms longer.

A phone with two cards has one block for both and turns it to one of them with
bits 2 and 3 of 0x8b0001e0 (kern 0x4007970).
"""
import collections

import dma

SIM_BASE = 0x89000000
SEND, RECEIVE, STATUS, ENABLE, CLEAR, CONTROL, CLOCK, BIT_TIME, WAITS, LEVELS, COUNTS = (
    SIM_BASE + off for off in (0x00, 0x04, 0x08, 0x10, 0x14, 0x18, 0x1c, 0x20, 0x24, 0x3c, 0x40))
IRQ_LINE = 17
RECEIVED, SENT, SILENT, LEFT_OVER = 1 << 0, 1 << 1, 1 << 4, 1 << 9     # interrupts
CODING, CODING_DIRECT = 3, 3
EMPTY_RECEIVED, EMPTY_SENT = 1 << 4, 1 << 5
RUN, WAIT = 1 << 6, 1 << 10
CLOCK_ON = 1 << 11
BY_DMA = {dma.SIM_RECEIVE: 1 << 8, dma.SIM_SEND: 1 << 9}
FIFO_BYTES = 64
SOURCE_HZ = 26_000_000
BYTE_BITS = 12          # start, 8 bits, parity and a pause of 2
TURN_BITS = 16          # from the last byte one way to the first the other way, at least
LEFT_OVER_BITS = 2 * BYTE_BITS      # how long nothing came: a guess
ANSWER_CLOCKS = 4000    # until the answer to reset; ISO 7816-3 has 400 to 40,000
SILENT_BITS = 960 * 10


def turned(byte):
    """A byte as the other convention reads it: the bits in the other order,
    and 1 for 0."""
    return int(f"{byte:08b}"[::-1], 2) ^ 0xff


class Sim:
    def __init__(self, machine):
        self.m = machine
        self.card = None
        self.running = False            # the card has a clock and isn't held in reset
        self.latched = 0                # interrupts that stay until they are cleared
        self.received = collections.deque()
        self.sending = collections.deque()
        self.coming = collections.deque()       # what the card has yet to send
        self.last = 0                   # the last byte that was read
        self.bit_time = 0               # in periods of SOURCE_HZ
        # what is to happen, each an event of Machine.schedule or None
        self.to_card = self.from_card = self.leaving = self.waiting = None

    def reg(self, addr):
        return self.m.regs.get(addr, 0)

    def registers(self):
        return ({RECEIVE: self.on_read, STATUS: self.status, COUNTS: self.counts},
                {SEND: self.on_send, ENABLE: lambda _: self.update(), CLEAR: self.on_clear,
                 CONTROL: self.on_control, CLOCK: lambda _: self.on_contacts(), BIT_TIME: self.on_bit_time,
                 WAITS: lambda _: self.on_waits(), LEVELS: lambda _: self.update()})

    # the card

    def insert(self, card):
        """Put a card in, or take it out with None."""
        self.running = False
        self.card = card
        self.on_contacts()

    def on_contacts(self):
        """The clock or the reset contact may have changed. Stopping the clock
        lets the card sleep; only its reset contact makes it start again."""
        reset = not self.reg(CONTROL) & RUN
        if self.card and not reset and not self.running and self.reg(CLOCK) & CLOCK_ON:
            self.running = True
            self.answer(self.card.reset(), max(1, ANSWER_CLOCKS // self.clocks_per_bit()))
        elif self.running and (reset or not self.card):
            self.running = False
        if not self.running:
            self.coming.clear()
            self.from_card = self.stop(self.from_card)
        self.on_waits()

    def clocks_per_bit(self):
        """372 until something else is agreed."""
        divider = 1 << (self.reg(CLOCK) >> 8 & 7) + 1
        return max(1, self.bit_time // divider)

    def answer(self, data, bits):
        """What the card sends, the first of it after some bits' time."""
        self.coming.extend(data)
        if self.coming and not self.from_card:
            self.from_card = self.after(bits + BYTE_BITS, self.arrived)

    def convert(self, byte):
        """A byte between the block and a card that may use the other
        convention."""
        same = bool(self.reg(CONTROL) & CODING == CODING_DIRECT) != self.card.inverse
        return byte if same else turned(byte)

    # time

    def after(self, bits, callback):
        blocks = bits * self.bit_time * 1000 * self.m.blocks_per_ms // SOURCE_HZ
        return self.m.schedule(max(1, blocks), callback)

    def stop(self, event):
        if event:
            self.m.cancel(event)

    def arrived(self):
        self.from_card = None
        if len(self.received) < FIFO_BYTES:
            self.received.append(self.convert(self.coming.popleft()))
        else:
            self.coming.popleft()       # no place for it: lost
        self.answer(b"", 0)
        self.restart_left_over()
        self.restart_wait()
        self.update()

    def was_sent(self):
        """A byte has left for the card, if one listens."""
        self.to_card = None
        byte = self.sending.popleft()
        if self.running:
            self.answer(self.card.receive(self.convert(byte)), TURN_BITS)
        self.send_next()
        self.restart_wait()
        self.update()

    def send_next(self):
        if self.sending and not self.to_card:
            self.to_card = self.after(BYTE_BITS, self.was_sent)

    def restart_left_over(self):
        self.leaving = self.stop(self.leaving)
        if self.received:
            self.leaving = self.after(LEFT_OVER_BITS, self.on_left_over)

    def on_left_over(self):
        self.leaving = None
        self.latched |= LEFT_OVER
        self.update()

    def waits(self):
        """Without a card the driver gives up long before the block would, so
        the model doesn't wait then."""
        return bool(self.card and self.reg(CONTROL) & WAIT and self.reg(WAITS) & 0xff)

    def on_waits(self):
        self.ask_dma()
        if self.waits() != bool(self.waiting):
            self.restart_wait()

    def restart_wait(self):
        self.waiting = self.stop(self.waiting)
        if self.waits():
            self.waiting = self.after(SILENT_BITS, self.on_silent)

    def on_silent(self):
        self.waiting = None
        self.latched |= SILENT
        self.update()

    # registers

    def status(self):
        levels = self.reg(LEVELS)
        return (self.latched | (RECEIVED if len(self.received) >= max(1, levels & 0xff) else 0)
                | (SENT if len(self.sending) <= levels >> 8 & 0xff else 0))

    def counts(self):
        return len(self.received) | len(self.sending) << 8

    def on_read(self):
        if self.received:
            self.last = self.received.popleft()
            if not self.received:
                self.latched &= ~LEFT_OVER
                self.leaving = self.stop(self.leaving)
            self.update()
        return self.last

    def on_send(self, value):
        if len(self.sending) < FIFO_BYTES:
            self.sending.append(value & 0xff)
            self.send_next()
            self.update()

    def on_clear(self, value):
        self.latched &= ~value
        if value & LEFT_OVER and not self.leaving:
            self.restart_left_over()    # what is still there comes up again
        self.update()

    def on_bit_time(self, value):
        self.bit_time = value

    def on_control(self, value):
        if value & EMPTY_RECEIVED:
            self.received.clear()
            self.latched &= ~LEFT_OVER
            self.leaving = self.stop(self.leaving)
        if value & EMPTY_SENT:
            self.sending.clear()
            self.to_card = self.stop(self.to_card)
        self.on_contacts()
        self.update()

    def ask_dma(self):
        for line, wanted in ((dma.SIM_RECEIVE, self.received), (dma.SIM_SEND, not self.sending)):
            self.m.dma.request(line, bool(wanted and self.reg(WAITS) & BY_DMA[line]))

    def update(self):
        self.ask_dma()
        self.m.intc.set_line(IRQ_LINE, self.status() & self.reg(ENABLE))
