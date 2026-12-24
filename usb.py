"""The USB device controller (0x90000000, INTC line 37), and where a computer
plugs in: attach(). usbhost.py has a simulated one.

Four pieces of the firmware drive the block, and between them they show what the
registers do: the phone's own driver (kern 0x4007b36..0x4009608), the calibration
tool's (kern 0x402a92c..0x402b1f0), the boot ROM's (0x169c..0x1ba2) and the first
boot stage's (flash 0x20cc..0x25e8). The last three work without interrupts.

  +0x00 bit 0  the block runs      bit 1  not known (docs/HARDWARE.md, "USB")
  +0x0c write 1 to empty a FIFO, bits 0 to 5
  +0x14 enable    +0x18 interrupts    +0x1c write 1 to clear
        bit 1  suspended    bit 2  resumed    bit 3  the computer resets the bus
        bits 8 to 12  an endpoint has an interrupt that is enabled there; the
        calibration tool gets these without writing +0x14
Endpoint 0:
  +0x40 bits 0 to 16  bytes to send, in as many packets as it takes
  +0x5c, +0x60  the eight bytes of the last request
  +0x64 bits 12 to 22  bytes in a packet    bit 27  send    bit 28  receive
  +0x68 enable    +0x6c interrupts    +0x70 write 1 to clear
Endpoints 1 (sends), 2 (receives), 3 (sends) and 4 (receives), at 0x900000c0 and
0x40 further each:
  +0x00 as +0x64, and when it receives bits 0 to 10: bytes in the last packet
        bits 23, 24  0 for bulk    bit 25  set up
  +0x04 bytes that came in this transfer    +0x08 bits 0 to 16  bytes in a transfer
  +0x0c enable    +0x10 interrupts    +0x14 write 1 to clear
  +0x1c bits 0 to 15  400 for the DMA: storage here
Interrupts of an endpoint:
        bit 0  a packet is through    bit 8  a request came (endpoint 0)
        bit 9  the transfer is through: all bytes, or a short packet came
        bit 12  the computer sends, but bit 28 of the endpoint isn't set
        bit 13  the computer wants data, but bit 27 isn't set
FIFOs, a word at a time with the first byte in the highest bits:
  0x90080000, +0x04, +0x08 to send at endpoints 0, 1 and 3
  0x9008000c, +0x10, +0x14 what came at 0, 2 and 4
The firmware numbers these six from 0 in the order 0 sends, 0 receives, 1, 2, 3, 4:
so do the bits of +0x0c, the DMA's request lines from 12 on (kern 0x4007b74), the
ledger's names, and the code here.

What the code leaves open, and the model decides (inferred):
  - bits 27 and 28 go off when the transfer is through. The driver switches 28
    off itself then (kern 0x40085ca), but by then a second packet could have come.
  - a request without data, or whose data went to the phone, is acknowledged by
    the block itself, once the firmware has cleared bit 8: the phone's driver
    sends no empty answer (kern 0x402578e). So is the address: nothing writes it
    to a register, and no code looks at the request that sets it.
  - endpoint 0 takes a request's data without bit 28, which the phone's driver
    doesn't set again after the first.
  - each FIFO holds one packet of 64 bytes, the most the drivers put in at once.
Errors of the bus (bits 2, 3 and 5 of an endpoint) never come.

The computer sees the phone when the cable has power, the supply of the lines is on
(bit 0 of 0x8200147c clear), the block runs and bit 5 of 0x8b000220 is set: the
boot ROM starts USB with no more than the last two, that one last, and the
others take it away through the supply.
"""
from functools import partial

import dma

USB_BASE = 0x90000000
CONTROL, EMPTY, ENABLE, STATUS, CLEAR = (USB_BASE + off for off in (0x00, 0x0c, 0x14, 0x18, 0x1c))
LENGTH_0, REQUEST, REQUEST_2, CONTROL_0 = (USB_BASE + off for off in (0x40, 0x5c, 0x60, 0x64))
CAME, TRANSFER, INT_ENABLE, INT_STATUS, INT_CLEAR = 0x04, 0x08, 0x0c, 0x10, 0x14
# FIFO -> where its endpoint's registers are; endpoint 0 has the three for
# interrupts in the same order
ENDPOINTS = {0: USB_BASE + 0x68 - INT_ENABLE, **{fifo: USB_BASE + 0x40 + 0x40 * fifo for fifo in range(2, 6)}}
# What the model uses of what the firmware writes. A reset clears it
KEPT = (CONTROL, ENABLE, LENGTH_0, REQUEST, REQUEST_2, CONTROL_0, ENDPOINTS[0] + INT_ENABLE,
        *(ENDPOINTS[fifo] + off for fifo in range(2, 6) for off in (0, TRANSFER, INT_ENABLE)))
FIFOS = tuple(0x90080000 + off for off in (0x00, 0x0c, 0x04, 0x10, 0x08, 0x14))
IRQ_LINE = 37
RUN = 1 << 0                    # of CONTROL
RESET = 1 << 3                  # of STATUS
ENDPOINT_INT = 8                # its first bit for an endpoint
SEND, RECEIVE = 1 << 27, 1 << 28
LENGTH, PACKET = 0x1ffff, 0x7ff
PACKET_SHIFT = 12
PACKET_DONE, REQUEST_CAME, DONE, NOT_TAKEN, NOT_READY = 1 << 0, 1 << 8, 1 << 9, 1 << 12, 1 << 13
FIFO_BYTES = 64
DMA_BYTES = 32                  # the least that a request line asks to send: kern 0x4007c9c
SET_ADDRESS = 0x0500            # the first two bytes of the request

SUPPLY, SUPPLY_OFF = 0x8200147c, 1 << 0         # kern 0x402a92c
PADS, PULL_UP = 0x8b000220, 1 << 5
BLOCK_RESET = 1 << 4            # in the AHB's reset register: 0x0001d256


def sends(fifo):
    return not fifo & 1


def fifo_of(endpoint, sending):
    """The number of the FIFO of an endpoint as the computer counts them, or None."""
    fifo = endpoint + 1 if endpoint else 0 if sending else 1
    return fifo if fifo < len(FIFOS) and sends(fifo) == sending else None


class Usb:
    def __init__(self, machine):
        self.m = machine
        self.host = None            # the computer at the other end
        self.shown = False          # it sees the phone
        self.clear_state()

    def clear_state(self):
        self.address = 0
        self.new_address = None     # comes into force with the acknowledgement
        self.events = 0             # the block's own interrupts
        self.interrupts = [0] * len(FIFOS)      # each endpoint's; 1 isn't used, as 0 has those of both
        self.fifos = [bytearray() for _ in FIFOS]
        self.left = [0] * len(FIFOS)            # bytes the transfer has yet to send
        self.came = [0] * len(FIFOS)            # bytes that came in it
        self.through = [True] * len(FIFOS)      # the next packet starts a transfer
        self.last = [0] * len(FIFOS)            # bytes in the last packet
        self.expected = 0           # bytes that a request says will come at endpoint 0
        for fifo in range(len(FIFOS)):
            self.ask_dma(fifo)

    # registers

    def reg(self, addr):
        return self.m.regs.get(addr, 0)

    def control(self, fifo):
        """The address of the register with an endpoint's bits 27 and 28."""
        return ENDPOINTS[fifo] if fifo > 1 else CONTROL_0

    def registers(self):
        reads = {STATUS: self.status, CLEAR: lambda: 0, EMPTY: lambda: 0}
        writes = {CLEAR: self.on_clear, EMPTY: self.on_empty, ENABLE: lambda _: self.update_line(),
                  LENGTH_0: partial(self.on_length, 0)}
        for address in (CONTROL, SUPPLY, PADS):
            writes[address] = lambda _: self.update()
        for fifo, base in ENDPOINTS.items():
            reads[base + INT_STATUS] = lambda n=fifo: self.interrupts[n]
            reads[base + INT_CLEAR] = lambda: 0
            writes[base + INT_CLEAR] = partial(self.on_interrupts_clear, fifo)
            writes[base + INT_ENABLE] = lambda _: self.update_line()
            if fifo and sends(fifo):
                writes[base + TRANSFER] = partial(self.on_length, fifo)
            elif fifo:
                reads[base] = lambda n=fifo: self.reg(self.control(n)) & ~PACKET | self.last[n]
                reads[base + CAME] = lambda n=fifo: self.came[n]
        for fifo, address in enumerate(FIFOS):
            if sends(fifo):
                writes[address] = partial(self.on_fifo_write, fifo)
            else:
                reads[address] = partial(self.on_fifo_read, fifo)
        return reads, writes

    def status(self):
        found = self.events
        for bit, (fifo, base) in enumerate(ENDPOINTS.items()):
            if self.interrupts[fifo] & self.reg(base + INT_ENABLE):
                found |= 1 << ENDPOINT_INT + bit
        return found

    def update_line(self):
        self.m.intc.set_line(IRQ_LINE, self.status() & (self.reg(ENABLE) | 0x1f << ENDPOINT_INT))

    def on_clear(self, value):
        self.events &= ~value
        self.update_line()

    def on_interrupts_clear(self, fifo, value):
        self.interrupts[fifo] &= ~value
        self.update_line()

    def interrupt(self, fifo, kinds):
        self.interrupts[fifo if fifo > 1 else 0] |= kinds
        self.update_line()

    def on_length(self, fifo, value):
        self.left[fifo] = value & LENGTH

    def on_empty(self, value):
        for fifo in range(len(FIFOS)):
            if value >> fifo & 1:
                self.fifos[fifo].clear()
                self.ask_dma(fifo)

    def on_fifo_write(self, fifo, value):
        if len(self.fifos[fifo]) < FIFO_BYTES:
            self.fifos[fifo] += value.to_bytes(4, "big")
        if not self.has_room(fifo):
            self.ask_dma(fifo)

    def on_fifo_read(self, fifo):
        held = self.fifos[fifo]
        word = bytes(held[:4]).ljust(4, b"\0")
        del held[:4]
        if not held:
            self.ask_dma(fifo)
        return int.from_bytes(word, "big")

    def has_room(self, fifo):
        return len(self.fifos[fifo]) + DMA_BYTES <= FIFO_BYTES

    def ask_dma(self, fifo):
        self.m.dma.request(dma.USB_ENDPOINT_0 + fifo, self.has_room(fifo) if sends(fifo) else bool(self.fifos[fifo]))

    def on_reset(self, bits):
        """The AHB's reset register: the clock's functions reset the block through it."""
        if bits & BLOCK_RESET:
            for address in KEPT:
                self.m.regs[address] = 0
            self.clear_state()
            self.update_line()
            self.update()

    # the cable

    def attach(self, host):
        """Put a computer at the other end of the cable, or take it away with
        None. The power is the battery's part (Battery.plug)."""
        if self.shown:
            self.shown = False
            self.host.gone()
        self.host = host
        self.update()

    def update(self):
        """Whether the computer sees the phone may have changed."""
        shown = bool(self.host and self.m.battery.plugged and not self.reg(SUPPLY) & SUPPLY_OFF
                     and self.reg(CONTROL) & RUN and self.reg(PADS) & PULL_UP)
        if shown != self.shown:
            self.shown = shown
            (self.host.came if shown else self.host.gone)()

    # what the computer does on the bus; address is whom it means

    def bus_reset(self):
        self.address, self.new_address = 0, None
        self.events |= RESET
        self.update_line()

    def request(self, address, data):
        """The eight bytes of a request at endpoint 0; whether they came."""
        if not self.shown or address != self.address:
            return False
        for fifo in (0, 1):
            self.fifos[fifo].clear()
            self.ask_dma(fifo)
        self.left[0], self.came[1], self.through[1] = 0, 0, True
        self.m.regs[CONTROL_0] = self.reg(CONTROL_0) & ~SEND
        self.m.regs[REQUEST], self.m.regs[REQUEST_2] = (int.from_bytes(data[at:at + 4], "little") for at in (0, 4))
        self.expected = data[6] | data[7] << 8
        self.new_address = data[2] if data[:2] == SET_ADDRESS.to_bytes(2, "big")[::-1] else None
        self.interrupt(0, REQUEST_CAME)
        return True

    def acknowledged(self, address):
        """The end of a request: whether the phone has taken note of it."""
        if not self.shown or address != self.address or self.interrupts[0] & REQUEST_CAME:
            return False
        if self.new_address is not None:
            self.address, self.new_address = self.new_address, None
        self.m.regs[CONTROL_0] = self.reg(CONTROL_0) & ~SEND        # an empty answer, if there was one
        return True

    def take(self, address, endpoint):
        """A packet from the phone, or None if it has none."""
        fifo = fifo_of(endpoint, True)
        if not self.shown or address != self.address or fifo is None:
            return None
        control = self.reg(self.control(fifo))
        if not control & SEND:
            self.interrupt(fifo, NOT_READY)
            return None
        size = min(control >> PACKET_SHIFT & PACKET, self.left[fifo])
        held = self.fifos[fifo]
        if len(held) < size:
            return None
        data = bytes(held[:size])
        del held[:size]
        self.left[fifo] -= size
        if not self.left[fifo]:
            held.clear()        # what filled up the last word
            self.m.regs[self.control(fifo)] = control & ~SEND
        self.ask_dma(fifo)
        self.interrupt(fifo, PACKET_DONE if self.left[fifo] else PACKET_DONE | DONE)
        return data

    def give(self, address, endpoint, data):
        """A packet for the phone; whether it took it."""
        fifo = fifo_of(endpoint, False)
        if not self.shown or address != self.address or fifo is None or self.fifos[fifo]:
            return False
        control = self.reg(self.control(fifo))
        if endpoint and not control & RECEIVE:
            self.interrupt(fifo, NOT_TAKEN)
            return False
        if self.through[fifo]:
            self.came[fifo] = 0
        self.fifos[fifo] += data
        self.last[fifo] = len(data)
        self.came[fifo] += len(data)
        wanted = self.reg(self.control(fifo) + TRANSFER) & LENGTH if endpoint else self.expected
        self.through[fifo] = len(data) < FIFO_BYTES or self.came[fifo] >= wanted
        if self.through[fifo] and endpoint:
            self.m.regs[self.control(fifo)] = control & ~RECEIVE
        self.interrupt(fifo, PACKET_DONE | DONE if self.through[fifo] else PACKET_DONE)
        if data:
            self.ask_dma(fifo)
        return True
