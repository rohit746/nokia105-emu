"""The chip's global registers, of the AHB (0x20500000) and the APB bus
(0x8b000000): resets, clock gates, the memory's power, the panel's reset line
and the USB data lines. docs/HARDWARE.md, "Clocks, resets and sleep", says what
the others are for; most need no model (registers/clock.csv).

Resets and gates: four registers have two more each. Writing 1s 0x1000 further
on sets those bits, 0x2000 further on clears them, and 0s change nothing:
  0x20500040 resets, 0x20500080 clocks of AHB blocks
  0x8b000068 resets, 0x8b0000a8 clocks of APB blocks
Each clock's functions show it (0x0001ca42 writes a keypad's bits to 0x8b0010a8
to switch it on, 0x0001ca50 the same bits to 0x8b0020a8 to switch it off), and
so does the sleep (0x0001fb20): it keeps what 0x8b0000a8 and 0x20500080 read,
clears bits, and gets all back by setting what it kept. The two others read 0.
Inferred: the code that opens the converter (0x04058f38) reads 0x20502080, adds
its own bit and writes it back, which would switch off every clock that is on if
that read gave them; for the one that sets, either would do.

Of the resets, those of the picture block (0x04058f38), the card slot
(0x04080392), the USB (0x0001d256), the keypad (bit 0, 0x0001ca5e), the UARTs (bits 2 and 3,
0x0001cf7a, 0x0001cfb2), the digital EIC (bit 20, 0x0001cd86), the FM tuner (bit 23, 0x040175f8)
and the DSP (bit 16, 0x0001dbf0) reach a model. With the keypad's each stage of the boot finds a key
that is held anew.

Memory's analogue part (0x0001f6fe): bit 25 of 0x8b000274 has it sleep, and
bits 10 to 14 of 0x8b000278 say when it does (7) and when it is awake (0).
0x8b000274 also has how long the hardware waits: bits 16 to 23 before it sleeps,
bits 0 to 2 and 8 to 15 until it is awake. In ms: inferred from the driver, which
gives up after twice as many and 4 more. The firmware sets them all to 0.

USB data lines (0x000212ca): bits 0 and 1 of 0x8b000240, while bit 0 of
0x8b000220 makes their pads plain inputs. A wall charger joins the two, so they
read the same, and high while the pads pull one up. Equal lines are a charger
for the firmware, different ones something else, and bit 1 low at first a
computer: it has a resistor of 15 kOhm to ground on each line (USB 2.0, 7.1.5),
which wins against the pull. So they read 0 with a computer plugged in (usb.py), as
they do with an empty socket, for which that isn't known from a phone.
"""
from functools import partial

import dsp
import tuner

RESETS_AHB, GATES_AHB = 0x20500040, 0x20500080
RESETS_APB, GATES_APB = 0x8b000068, 0x8b0000a8
SET, CLEAR = 0x1000, 0x2000
RESET_KEYPAD, RESET_EIC = 1 << 0, 1 << 20      # of RESETS_APB

MEMORY_POWER, MEMORY_STATE = 0x8b000274, 0x8b000278
MEMORY_SLEEP = 1 << 25
AWAKE, ASLEEP = 0, 7

USB_PADS, USB_LINES = 0x8b000220, 0x8b000240
PLAIN_INPUTS = 1 << 0
JOINED = 3

PANEL_RESET = 0x8b000224
PANEL_RUN = 1 << 0          # 0 holds the panel in reset (0x04001ba0, 0x00021dee)


class Syscon:
    def __init__(self, machine):
        self.m = machine
        self.memory, self.memory_before = AWAKE, AWAKE
        self.memory_due = 0         # the block from which it is in that state

    def reg(self, addr):
        return self.m.regs.get(addr, 0)

    def registers(self):
        reads = {MEMORY_STATE: self.memory_state, USB_LINES: self.usb_lines}
        writes = {MEMORY_POWER: self.on_memory_power, PANEL_RESET: self.on_panel_reset,
                  RESETS_APB: self.on_reset}      # as the boot ROM does (bootrom:0x1fdc)
        for register in (RESETS_AHB, GATES_AHB, RESETS_APB, GATES_APB):
            for alias, on in ((register + SET, True), (register + CLEAR, False)):
                reads[alias] = lambda: 0
                writes[alias] = partial(self.change, register, alias, on)
        return reads, writes

    def change(self, register, alias, on, value):
        self.m.regs[alias] = 0
        old = self.reg(register)
        self.m.regs[register] = old | value if on else old & ~value
        if register == RESETS_AHB and on:
            self.m.jpeg.on_reset(value)
            self.m.sdio.on_reset(value)
            self.m.usb.on_reset(value)
            self.m.rotator.on_reset(value)
        if register == RESETS_APB:
            if on:
                self.on_reset(value)
            if value & dsp.RESET_APB:
                self.m.dsp.hold(on)

    def on_reset(self, value):
        if value & RESET_KEYPAD:
            self.m.keypad.reset()
        if value & RESET_EIC:
            self.m.eic.reset()
        if value & tuner.RESET_APB:
            self.m.tuner.reset()
        self.m.uarts.on_reset(value)

    def on_memory_power(self, value):
        state = ASLEEP if value & MEMORY_SLEEP else AWAKE
        if state == self.memory:
            return
        self.memory_before, self.memory = self.memory, state
        wait = value >> 16 & 0xff if state == ASLEEP else (value & 7) + (value >> 8 & 0xff)
        self.memory_due = self.m.nblocks + wait * self.m.blocks_per_ms

    def memory_state(self):
        state = self.memory if self.m.nblocks >= self.memory_due else self.memory_before
        return self.reg(MEMORY_STATE) & ~(0x1f << 10) | state << 10

    def usb_lines(self):
        charger = self.m.battery.plugged and not self.m.usb.host
        return JOINED if charger and self.reg(USB_PADS) & PLAIN_INPUTS else 0

    def on_panel_reset(self, value):
        self.m.panel.hold(not value & PANEL_RUN)
