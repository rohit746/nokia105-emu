#!/usr/bin/env python3
"""Emulator for the Nokia 105 TA-1423 (UNISOC SC6531E).

Runs the boot ROM (or the flash image directly) on an ARM926 core in
Unicorn. The device models (one module each) bring their own registers;
any other peripheral register is plain storage that reads back the last
value written, or a known value. Every register touched is listed in
report.txt. The run stops with a report on an unmapped access, a register
polling loop, a CPU exception, an error in the emulator itself, or when
the block budget runs out.
"""
import collections
import contextlib
import copy
import ctypes
import datetime
import signal
import struct
import sys
import threading
import time
import traceback
from pathlib import Path

import capstone
from unicorn import (UC_ARCH_ARM, UC_HOOK_BLOCK, UC_HOOK_CODE, UC_HOOK_INTR,
                     UC_HOOK_MEM_UNMAPPED, UC_MEM_FETCH_UNMAPPED,
                     UC_MEM_WRITE_UNMAPPED, UC_MODE_ARM,
                     UC_PROT_READ, UC_PROT_EXEC, Uc, UcError)
from unicorn.arm_const import UC_CPU_ARM_926
import unicorn.arm_const as arm
from unicorn.unicorn_py3.unicorn import uc_hook_h, uclib

sys.path.insert(0, str(Path(__file__).resolve().parent))
import adi  # noqa: E402
import arm_exc  # noqa: E402
import audio  # noqa: E402
import battery  # noqa: E402
import busmon  # noqa: E402
import calls  # noqa: E402
import cell  # noqa: E402
import counter  # noqa: E402
import dma  # noqa: E402
import dsp  # noqa: E402
import efuse  # noqa: E402
import eic  # noqa: E402
import faults  # noqa: E402
import gpio  # noqa: E402
import irq  # noqa: E402
import jpeg_hw  # noqa: E402
import keypad  # noqa: E402
import lcd  # noqa: E402
import lights  # noqa: E402
import lzma_engine  # noqa: E402
import pmic  # noqa: E402
import psram  # noqa: E402
import rotator  # noqa: E402
import savedphone  # noqa: E402
import sdcard  # noqa: E402
import sdio  # noqa: E402
import sfc  # noqa: E402
import sim  # noqa: E402
import simcard  # noqa: E402
import sms  # noqa: E402
import speech  # noqa: E402
import syscon  # noqa: E402
import threadx  # noqa: E402
import tuner  # noqa: E402
import uart  # noqa: E402
import usb  # noqa: E402
import usbhost  # noqa: E402
import ussd  # noqa: E402
import watchdog  # noqa: E402
from options import BLOCKS_PER_MS, DEFAULT_BATTERY_MV, NO_BLOCKS, ROOT, SWITCHES, parse_args  # noqa: E402

CLOCK_LIB = ROOT / ("libblockclock.dylib" if sys.platform == "darwin" else "libblockclock.so")
TRACE_LIB = ROOT / ("libtracehook.dylib" if sys.platform == "darwin" else "libtracehook.so")


class Clock(ctypes.Structure):
    """struct clock in blockclock.c, shared with the native block hook."""
    _fields_ = [("nblocks", ctypes.c_uint64), ("deadline", ctypes.c_uint64),
                ("last_addr", ctypes.c_uint64), ("pending", ctypes.c_uint32),
                ("reason", ctypes.c_uint32), ("spin", ctypes.c_uint32),
                ("spin_limit", ctypes.c_uint32), ("cpsr_id", ctypes.c_int32),
                ("blocks_per_ms", ctypes.c_uint32), ("emu_stop", ctypes.c_void_p),
                ("reg_read", ctypes.c_void_p)]


class RecLast(ctypes.Structure):
    _fields_ = [("addr", ctypes.c_uint32), ("end", ctypes.c_uint32), ("lr", ctypes.c_uint32),
                ("valid", ctypes.c_uint8), ("thumb", ctypes.c_uint8),
                ("lone", ctypes.c_uint8), ("called", ctypes.c_uint8)]


class CallLast(ctypes.Structure):
    _fields_ = [("start", ctypes.c_uint32), ("end", ctypes.c_uint32),
                ("valid", ctypes.c_uint8), ("prog", ctypes.c_uint8),
                ("thumb", ctypes.c_uint8), ("pad", ctypes.c_uint8)]


class Trace(ctypes.Structure):
    """struct trace in tracehook.c, shared with the native recording hooks."""
    _fields_ = [("clock", ctypes.POINTER(Clock)),
                ("rom_at_zero", ctypes.c_uint32), ("first_stage", ctypes.c_uint32),
                ("flash_size", ctypes.c_uint32), ("skip_once", ctypes.c_uint32),
                ("skip_addr", ctypes.c_uint32),
                ("record_blocks", ctypes.c_uint32), ("record_calls", ctypes.c_uint32),
                ("record_reads", ctypes.c_uint32), ("oom", ctypes.c_uint32),
                ("cpsr_id", ctypes.c_int32), ("lr_id", ctypes.c_int32), ("pc_id", ctypes.c_int32),
                ("cp_reg_id", ctypes.c_int32),
                ("r_ids", ctypes.c_int32 * 13),
                ("check_computed", ctypes.c_void_p), ("map_frames", ctypes.c_void_p),
                ("mem_read", ctypes.c_void_p),
                ("paged_first", ctypes.c_uint32), ("paged_end", ctypes.c_uint32),
                ("frames_min_idx", ctypes.c_uint32), ("frames_max_idx", ctypes.c_uint32),
                ("n_direct", ctypes.c_uint32),
                ("direct_start", ctypes.c_uint32 * 32), ("direct_end", ctypes.c_uint32 * 32),
                ("frames", ctypes.c_uint32 * 4096),
                ("rec_last", RecLast * 32), ("call_last", CallLast * 32),
                ("blocks", ctypes.c_void_p), ("blocks_cap", ctypes.c_uint32), ("blocks_len", ctypes.c_uint32),
                ("sites", ctypes.c_void_p), ("sites_cap", ctypes.c_uint32), ("sites_len", ctypes.c_uint32),
                ("calls", ctypes.c_void_p), ("calls_cap", ctypes.c_uint32), ("calls_len", ctypes.c_uint32),
                ("reads", ctypes.c_void_p), ("reads_cap", ctypes.c_uint32), ("reads_len", ctypes.c_uint32),
                ("read_l1", ctypes.c_void_p), ("block_l1", ctypes.c_void_p)]


class Register:
    """Reads a 32-bit ARM register through Unicorn's C API: what
    uc.reg_read(reg) gives, without the binding's work on each call, which
    costs more than the read; only for registers of 32 bits. The hooks of a
    run that sees every block read registers for each, millions of times
    (#93)."""

    def __init__(self, uc):
        self.value = ctypes.c_uint32()
        self.ref, self.handle = ctypes.byref(self.value), uc._uch

    def __call__(self, reg):
        err = uclib.uc_reg_read(self.handle, reg, self.ref)
        if err:
            raise UcError(err)
        return self.value.value


STOP_DEADLINE, STOP_IRQ, STOP_SPIN = 1, 2, 4
PROGRESS_BLOCKS = 2_000_000
PACE_BLOCKS = 10 * 4000   # real-time mode: check the wall clock every 10 ms
# fast boot: unpaced until the boot has drawn this many screens (the third
# is the home screen), a key press, or this much emulated time
FAST_BOOT_SCREENS, FAST_BOOT_MAX_MS = 3, 20_000
AUTOSAVE_MS = 2000        # --state: save this long after the flash was last written

BOOTROM_SIZE = 0x16000
FLASH_BASE = 0x10000000   # memory-mapped SPI flash (custom FDL: FW_ADDR)
PSRAM_BASE = 0x04000000   # 4 MB (fphelper: RAM size = 4MB)
PSRAM_SIZE = 0x00400000
IRAM_BASE = 0x40000000    # internal SRAM (FDL bss/text/stack live here)
IRAM_SIZE = 0x00010000
FIRST_STAGE_END = 0x00010400    # flash the first boot stage ends by jumping to (observed)
CPSR_MODE = 0x1f
MAIN_PROGRAM = "ps.bin"         # the main program's name, as tools/ledger.py has it
TRACE_PROGRAMS = (MAIN_PROGRAM, "bootrom", "boot1", "iram")

# Bit 0 is the remap: the boot ROM's last act is writing 0 here, which puts
# flash at address 0. Bit 1 must be set for a normal boot: with it clear
# both the boot ROM and the bootloader (flash 0x988) skip the boot-key
# check and go to download mode. Bit 2 is an unknown strap.
REMAP_REG = 0x205000e0

MMIO_REGIONS = [
    (0x20000000, 0x01000000),  # AHB peripherals (SFC at 0x20a00000)
    (0x30000000, 0x00010000),  # 16-bit stores (0x16868); shared with the DSP (dsp.py)
    (0x69000000, 0x00001000),  # SPI1, drives the LCD (fpdoom sys_data.spi = 0x69 << 24)
    (0x80000000, 0x10000000),  # APB peripherals (global regs at 0x8b000000)
    (0x90000000, 0x00100000),  # USB controller
    (0x98000000, 0x00001000),  # image rotator (0x00022b72)
]

# Values from real hardware, taken from the custom FDL's chip detection.
KNOWN_REGS = {
    0x205003fc: 0x00000000,  # SC6530/SC6531DA chip ID; zero on SC6531E
    0x8b00035c: 0x36320000,  # SC6531E chip ID words
    0x8b000360: 0x53433635,
    0x8b000364: 0x00000001,
    REMAP_REG: 0x00000002,   # bit 0 is filled in by set_remap()
}

EIC_POWER_KEY = 1 << 1
EIC_BATTERY = 1 << 8  # inferred, see Machine.eic_inputs
EXC_STORM = 1000        # the same exception this often in a row ends the run
POWERED_OFF = "powered off"     # stop reason when the phone switches itself off
RESTARTED = "restarted by the watchdog"     # and when the PMIC's watchdog restarts it

ARM_EXCEPTIONS = {1: "undefined instruction", 2: "SWI", 3: "prefetch abort",
                  4: "data abort", 5: "IRQ", 6: "FIQ", 7: "BKPT"}


class Machine:
    def __init__(self, args, boot=1, base_out=None, terminals=None, sim_card=None, network=None, centre=None):
        """boot counts the times the phone was switched on in this session, and
        terminals, sim_card, network and centre (its short messages) are those of the boot before; see successor().
        A network that is given has the services that it came with."""
        self.boot = boot
        self.base_out = base_out or args.out
        if boot > 1:
            args.out = self.base_out / f"boot{boot}"
        self.args = args
        self.uc = Uc(UC_ARCH_ARM, UC_MODE_ARM)
        self.reg = Register(self.uc)
        self.uc.ctl_set_cpu_model(UC_CPU_ARM_926)
        self.md = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_ARM)

        self.regs = dict(KNOWN_REGS)
        # address -> handler for the registers that are more than storage:
        # () -> word, and (word as written) -> None
        self.read_handlers = {}
        self.write_handlers = {}
        self.stats = collections.defaultdict(lambda: [0, 0, None, None, None])
        self.polls = {}
        self.blocks = collections.deque(maxlen=48)
        self.coverage = set()
        self.region = None
        self.clock = Clock()      # nblocks lives here, see the property
        self._trace = None        # Trace in tracehook.c when recording natively
        self._record_blocks = getattr(self, "_record_blocks", False)
        # the native block hook (blockclock.c, or tracehook.c with --calls /
        # Recorder) unless per-block Python work is asked for (--slow, -v, --trace-blocks)
        self.fast = not (args.slow or args.verbose or args.trace_blocks != NO_BLOCKS)
        for _, addr, _ in args.force:
            self.check_force(addr)
        # where computed branches go, with --calls
        self.calls = calls.CallLog(lambda address, size: arm_exc.read_mapped(self.uc, address, size)) \
            if getattr(args, "calls", None) else None
        self.first_stage = True     # the flash's first boot stage runs, until it jumps to FIRST_STAGE_END
        self.spin = 0
        self.next_progress = PROGRESS_BLOCKS
        self.next_pace = None
        self.stop_reason = None
        self.restarted = False  # the run ended with a restart by the watchdog
        self.failed = False     # the run ended on a Python error
        args.out.mkdir(parents=True, exist_ok=True)
        self.trace = open(args.out / "mmio_trace.log", "w")
        self.trace_lines = 0
        self.errors = open(args.out / "errors.log", "w")
        self.unmodelled_log = open(args.out / "unmodelled.log", "w")
        self.unmodelled_seen = set()
        self.saved = savedphone.SavedPhone(args.state, args.dump / "flash.bin")
        self._map_memory()
        self.flash_log = open(args.out / "flash.log", "w")
        self.sfc = sfc.Sfc(self, sfc.SpiFlash(
            memoryview(self.flash).cast("B"), self.flash_size,
            log=lambda line: self.flash_log.write(f"{self.nblocks:10d} {line}\n"),
            on_change=self.on_flash_change))
        # the MMIO trace and --slow see every access in Python instead
        if self.fast and not args.trace_limit:
            self.sfc.use_native(self.uc, self._guard)
        self.lzma = lzma_engine.LzmaEngine(self)
        self.blocks_per_ms = BLOCKS_PER_MS
        self.counter = counter.Counter(self)
        if self.fast:
            self.counter.use_native(self.uc, self._guard(lambda uc, offset, size, _: self._mmio_read(uc, offset, size, counter.BASE), 0),
                                    self._guard(lambda uc, offset, size, value, _: self._mmio_write(uc, offset, size, value, counter.BASE)))
        self.intc = irq.Intc(self)
        self.timers = [irq.Timer(self, i) for i in range(len(irq.TIMER_BASES))]
        self.next_timer = None
        self.events = []        # (block, callback) scheduled by device models
        # looks at the kernel: blocks to take one at, and whether another
        # thread waits for one (request_look), which is kernel then
        self.looks = collections.deque(ms * BLOCKS_PER_MS for ms in args.tasks)
        self.look_wanted = False
        self.kernel = None
        self.kernel_names = threadx.Names(self.flash)
        self.listings = []
        # why the phone hangs (faults.py)
        self.waits = faults.WaitWatch()
        self.waiting = None     # what stop_waiting() was called with
        self.explain = faults.Explainer(faults.Code(self.read_code), ROOT / "symbols", args.out / "fault.txt")
        self.wfi_count = 0      # wait-for-interrupt sleeps skipped over
        self.wfi_blocks = 0     # emulated time skipped while asleep, in blocks
        self.network, self.centre = network, centre
        if not network and args.cell is not None:
            self.network = cell.made_up(args.cell)
            self.centre = sms.Centre(self.network)
            ussd.Services(self.network)
        self.network_log = self.message_log = None
        self.dsp = self.make_dsp()
        if self.network:
            if network:
                network.phone_is_on_again()
            self.network_log = open(args.out / "network.log", "w")
            self.network.log = lambda line: self.network_log.write(f"{self.nblocks // BLOCKS_PER_MS:8d} ms  {line}\n")
            self.dsp.cells.update({its.channel: its for its in self.network.cells})
        if self.centre:
            self.message_log = open(args.out / "messages.log", "w", encoding="utf-8")
            self.centre.clock, self.centre.changed = lambda: self.pmic.clock(), self.message_changed
        if self.sfc.page:
            self.dsp.use_native(self.uc, self._guard, ctypes.addressof(self.sfc.page) + sfc.Page.epoch.offset)
        self.busmon = busmon.BusMonitor(self)
        self.pmic = pmic.Pmic(self, args.rtc_time)
        # the power key is let go after --power-key-ms: the EIC sees the change
        self.schedule(args.power_key_ms * BLOCKS_PER_MS, self.pmic.update)
        self.eic = eic.DigitalEic(self, args.headset)
        self.vbc = audio.Vbc(self, args.out / "audio.wav")
        self.dma = dma.Dma(self)
        self.vbc.connect(self.dma)
        self.dsp.speech = speech.Phone(args.microphone, self.vbc.hear, self.vbc.listens)
        self.heard = speech.Recording(args.out / "heard.wav")       # by the other party of a call
        if self.network:
            self.network.calls.voice, self.network.calls.heard = args.voice, self.heard.add
        for at_ms, number in args.ring:
            self.schedule(at_ms * BLOCKS_PER_MS, lambda n=number: self.ring(n))
        self.aud = audio.AudCtl(self)
        self.keypad = keypad.Keypad(self, args.dump / "unpacked" / "keymap.bin",
                                    log=lambda line: print(f"[block {self.nblocks}] {line}"))
        self.gpio = gpio.Gpio(self, changed=lambda: self.lights.on_write())
        self.sim = sim.Sim(self)
        self.sim_log = None
        if args.sim_card is not None:
            self.sim_log = open(args.out / "sim.log", "w")
            self.sim.insert(sim_card or simcard.Card(args.sim_card if args.sim_card.name else None))
            self.sim.card.log = lambda line: self.sim_log.write(f"{self.nblocks // BLOCKS_PER_MS:8d} ms  {line}\n")
        self.sdio = sdio.Sdio(self)
        if args.memory_card:
            self.sdio.insert(sdcard.TestCard())
        self.lights = lights.Lights(self, log=lambda line: print(f"[block {self.nblocks}] {line}"))
        self.terminals = [uart.Terminal(n) for n in args.terminal] if terminals is None else terminals
        for terminal in self.terminals if boot == 1 else ():
            print(f"UART {terminal.number}: {terminal.path}")
        self.uarts = uart.Uarts(self, args.out, self.terminals)
        for at_ms, sender, text in args.sms:
            self.schedule(at_ms * BLOCKS_PER_MS, lambda s=sender, t=text: self.centre.send(s, t))
        for at_ms, number, data in args.uart_send:
            self.schedule(at_ms * BLOCKS_PER_MS, lambda n=number, d=data: self.uarts.give(n, d))
        self.usb_log = open(args.out / "usb.log", "w")
        self.usb = usb.Usb(self)
        mv = args.battery_mv or self.saved.battery() or DEFAULT_BATTERY_MV
        self.battery = battery.Battery(self, mv, args.charger or args.computer, args.charge_minutes,
                                       log=lambda line: print(f"[block {self.nblocks}] {line}"))
        if args.computer:
            self.usb.attach(self.computer())
        for at_ms, name, hold_ms in args.keys:
            if name in SWITCHES:        # plugged in for HOLD ms
                self.schedule(at_ms * BLOCKS_PER_MS, lambda n=name: self.switch(n, True))
                self.schedule((at_ms + hold_ms) * BLOCKS_PER_MS, lambda n=name: self.switch(n, False))
                continue
            if name not in self.keypad.names():
                raise SystemExit(f"--keys: unknown key {name!r}; known: "
                                 f"{' '.join(self.keypad.names() + list(SWITCHES))}")
            self.schedule(at_ms * BLOCKS_PER_MS, lambda n=name: self.keypad.press(n))
            self.schedule((at_ms + hold_ms) * BLOCKS_PER_MS, lambda n=name: self.keypad.release(n))
        # input from another thread (live.py): (press|release, key name)
        # or (headset, plugged)
        self.inputs = collections.deque()
        self.input_ready = threading.Event()
        # pace emulated time to the wall clock while the guest sleeps
        self.realtime = False
        self.polls_epoch = 0            # the native flash controller page's, when polls was last checked
        self.wall_start = None
        # real-time mode: run the boot unpaced while it is silent
        self.fast_boot = False
        self.fast_boot_input = False    # a key was pressed: the boot is over
        self.was_pacing = False
        self.run_start = None   # wall time the run started
        self.lcd_log = open(args.out / "lcd.log", "w")
        self.g2d_log = open(args.out / "g2d.log", "w")
        self.jpeg = jpeg_hw.JpegDecoder(self, log=lambda line: self.g2d_log.write(
            f"{self.nblocks:10d} {line}\n"))
        self.rotator = rotator.Rotator(self, log=lambda line: self.g2d_log.write(f"{self.nblocks:10d} {line}\n"))
        self.tuner = tuner.Tuner(self, log=lambda line: print(f"[block {self.nblocks}] {line}"))
        self.panel = lcd.Panel(args.lcd_id, log=lambda line: self.lcd_log.write(
            f"{self.nblocks:10d} {line}\n"))
        self.spi1 = lcd.Spi1(self, self.panel)
        self.lcdc = lcd.Lcdc(self, self.spi1, args.out / "frames")
        self.efuse = efuse.Efuse(self)
        self.adi = adi.Adi(self, args.adc)
        self.watchdog = watchdog.Watchdog(self)
        self.psram = psram.Psram(self)
        for device in (self.pmic, self.battery, self.watchdog):
            self.adi.readers.update(device.analog_reads())
        self._connect(self.sfc, self.lzma, self.intc, *self.timers, self.counter, self.dsp, self.busmon, self.pmic, self.eic,
                      self.vbc, self.dma, self.aud, self.keypad, self.gpio, self.lights, self.battery, self.efuse, self.jpeg,
                      self.rotator, self.sim, self.sdio, self.uarts, self.usb, self.spi1, self.lcdc, self.adi, self.watchdog,
                      self.tuner, self.psram, syscon.Syscon(self))
        for at_ms, addr, value in args.force:
            self.schedule(at_ms * BLOCKS_PER_MS, lambda a=addr, v=value: self.force(a, v))
        self.exc_log = open(args.out / "exceptions.log", "w")
        self.exc = arm_exc.ExceptionEntry(self.uc, log=print)
        # the latest exception and how many times in a row it has repeated
        self.last_exc, self.exc_repeats = None, 0
        self.last_fault = None      # the faults.Fault of the latest that wasn't an SWI
        if self.fast:
            if self.calls is not None or self._record_blocks:
                self._install_trace()
            else:
                self._install_clock()
            for addr in args.breaks:
                self.uc.hook_add(UC_HOOK_CODE, self._guard(self._on_break), begin=addr, end=addr)
        else:
            self.uc.hook_add(UC_HOOK_BLOCK, self._guard(self._on_block))
        # a block hook, unlike a code hook, leaves the blocks and so the clock as they are
        self.uc.hook_add(UC_HOOK_BLOCK, self._guard(self._on_assert), begin=faults.ASSERT, end=faults.ASSERT)
        if args.serial_ports:
            self.uc.hook_add(UC_HOOK_BLOCK, self._guard(self._on_serial_open), begin=uart.SERIAL_OPEN, end=uart.SERIAL_OPEN)
        self.update_deadline()
        self.uc.hook_add(UC_HOOK_MEM_UNMAPPED, self._guard(self._on_unmapped, False))
        self.uc.hook_add(UC_HOOK_INTR, self._guard(self._on_intr))

    def make_dsp(self):
        """The DSP of this phone; tools/dspplay.py has one of its own."""
        return dsp.Dsp(self)

    def _connect(self, *devices):
        """Collect the registers each device handles."""
        self.write_handlers[REMAP_REG] = self.on_remap
        for device in devices:
            for table, new in zip((self.read_handlers, self.write_handlers), device.registers()):
                clash = table.keys() & new.keys()
                assert not clash, f"{type(device).__name__}: {[hex(a) for a in clash]} handled twice"
                table.update(new)

    @property
    def nblocks(self):
        """Emulated time in translation blocks (BLOCKS_PER_MS per ms)."""
        return self.clock.nblocks

    @nblocks.setter
    def nblocks(self, value):
        self.clock.nblocks = value

    def _init_clock_fields(self):
        c = self.clock
        c.spin_limit = self.args.poll_limit
        c.cpsr_id = arm.UC_ARM_REG_CPSR
        c.blocks_per_ms = BLOCKS_PER_MS
        c.emu_stop = ctypes.cast(uclib.uc_emu_stop, ctypes.c_void_p).value
        c.reg_read = ctypes.cast(uclib.uc_reg_read, ctypes.c_void_p).value
        return c

    def _install_clock(self):
        """Register blockclock.c's hook through Unicorn's C API."""
        if not CLOCK_LIB.exists():
            raise SystemExit(f"{CLOCK_LIB.name} not found: run `make` in {ROOT} first")
        self._clock_lib = ctypes.CDLL(str(CLOCK_LIB))
        c = self._init_clock_fields()
        self._clock_hook = uc_hook_h()
        err = uclib.uc_hook_add(self.uc._uch, ctypes.byref(self._clock_hook), UC_HOOK_BLOCK,
                                ctypes.cast(self._clock_lib.clock_block_hook, ctypes.c_void_p),
                                ctypes.c_void_p(ctypes.addressof(c)), 1, 0)
        if err:
            raise SystemExit(f"uc_hook_add failed: error {err}")

    def _check_computed(self, site, width, thumb):
        code = arm_exc.read_mapped(self.uc, site, width)
        return int(len(code) == width and calls.computed(int.from_bytes(code, "little"), thumb))

    def _install_trace(self):
        """Register tracehook.c's block hook for --calls and tools/coverage.py."""
        if not TRACE_LIB.exists():
            raise SystemExit(f"{TRACE_LIB.name} not found: run `make` in {ROOT} first")
        lib = ctypes.CDLL(str(TRACE_LIB))
        lib.trace_struct_size.restype = ctypes.c_size_t
        if ctypes.sizeof(Trace) != lib.trace_struct_size():
            raise SystemExit(f"{TRACE_LIB.name}: struct trace size mismatch")
        self._trace_lib = lib
        self._init_clock_fields()
        t = Trace()
        t.clock = ctypes.pointer(self.clock)
        t.rom_at_zero = int(self.rom_at_zero)
        t.first_stage = int(self.first_stage)
        t.flash_size = self.flash_size
        t.record_blocks = int(self._record_blocks)
        t.record_calls = int(self.calls is not None)
        t.cpsr_id = arm.UC_ARM_REG_CPSR
        t.lr_id = arm.UC_ARM_REG_LR
        t.pc_id = arm.UC_ARM_REG_PC
        t.cp_reg_id = arm.UC_ARM_REG_CP_REG
        t.mem_read = ctypes.cast(uclib.uc_mem_read, ctypes.c_void_p).value
        t.frames_min_idx = 4096
        t.frames_max_idx = 0
        for i in range(13):
            t.r_ids[i] = getattr(arm, f"UC_ARM_REG_R{i}")
        if self.calls is not None:
            self._check_computed_cb = ctypes.CFUNCTYPE(ctypes.c_int, ctypes.c_uint32, ctypes.c_uint32, ctypes.c_uint32)(
                self._guard(self._check_computed, 0))
            t.check_computed = ctypes.cast(self._check_computed_cb, ctypes.c_void_p).value
        self._trace = t
        self._clock_hook = uc_hook_h()
        err = uclib.uc_hook_add(self.uc._uch, ctypes.byref(self._clock_hook), UC_HOOK_BLOCK,
                                ctypes.cast(lib.trace_block_hook, ctypes.c_void_p),
                                ctypes.c_void_p(ctypes.addressof(t)), 1, 0)
        if err:
            raise SystemExit(f"uc_hook_add failed: error {err}")

    def _flush_trace(self):
        """Copy recorded blocks, reads and computed calls out of tracehook.c and free its tables."""
        t = self._trace
        if t is None:
            return
        self._trace = None
        try:
            self.first_stage = bool(t.first_stage)
            if self.calls is not None and t.calls_cap:
                buf = ctypes.string_at(t.calls, t.calls_cap * 24)
                found = self.calls.found
                for site, target, count, fp, ft, tp, tt, used in struct.iter_unpack("<IIQBBBBBxxx", buf):
                    if used:
                        found[TRACE_PROGRAMS[fp], site, ft, TRACE_PROGRAMS[tp], target, tt] += count
            if self._record_blocks and t.blocks_cap:
                buf = ctypes.string_at(t.blocks, t.blocks_cap * 12)
                executed = self.executed
                for addr, size, prog, thumb, called, used in struct.iter_unpack("<IIBBBB", buf):
                    if used:
                        executed.add((TRACE_PROGRAMS[prog], addr, thumb, size, called))
            if t.record_reads and t.reads_cap:
                buf = ctypes.string_at(t.reads, t.reads_cap * 12)
                reads = self.reads
                for pc, addr, prog, size in struct.iter_unpack("<IIBBxx", buf):
                    if size:
                        reads.add((TRACE_PROGRAMS[prog], pc, addr, size))
        finally:
            for hh in (getattr(self, "_clock_hook", None), *getattr(self, "_read_hooks", ())):
                if hh is not None:
                    uclib.uc_hook_del(self.uc._uch, hh)
            self._clock_hook = None
            if hasattr(self, "_read_hooks"):
                self._read_hooks = []
            self._trace_lib.trace_free(ctypes.byref(t))

    def next_work(self):
        """The block of the next timer expiry, device event, progress line,
        pacing check or the end of the budget."""
        due = [self.next_progress, self.args.max_blocks]
        if self.next_timer is not None:
            due.append(self.next_timer)
        if self.events:
            due.append(self.events[0][0])
        if self.next_pace is not None:
            due.append(self.next_pace)
        return min(due)

    def update_deadline(self):
        """Tell the native hook when Python next has work."""
        due = self.next_work()
        self.clock.deadline = min(due, self.looks[0]) if self.looks else due

    def _guard(self, fn, default=None):
        """Wrap a Unicorn callback so a Python error stops the run with its
        traceback in errors.log (the binding would otherwise swallow it)."""
        def wrapper(*args):
            try:
                return fn(*args)
            except Exception:
                if self.stop_reason is None:
                    self.python_error(fn.__name__)
                return default
        return wrapper

    def python_error(self, where):
        """Log the exception being handled and end the run."""
        self.failed = True
        self.stop(f"python error in {where}, see errors.log")
        self.log_error(f"block {self.nblocks} pc {self._pc():08x}\n{traceback.format_exc()}\n")

    def log_error(self, text):
        """Write to errors.log, unless that fails too (a full disk, say)."""
        try:
            self.errors.write(text)
            self.errors.flush()
        except (OSError, ValueError):
            with contextlib.suppress(OSError, ValueError):
                print(text, file=sys.stderr)

    def unmodelled(self, what):
        """Note hardware the firmware uses that isn't emulated, once each."""
        if what not in self.unmodelled_seen:
            self.unmodelled_seen.add(what)
            self.unmodelled_log.write(f"{self.nblocks:10d} pc {self._pc():08x} {what}\n")

    # memory

    def on_flash_change(self):
        self.flash_changed_at = self.nblocks

    def autosave(self):
        """With --state, save once the firmware has left the flash alone for
        AUTOSAVE_MS (it writes a settings change at once, in a burst of
        programs and erases), so a crash or force-quit loses at most that."""
        if (self.args.state and self.flash_changed_at is not None
                and self.nblocks - self.flash_changed_at >= AUTOSAVE_MS * BLOCKS_PER_MS):
            self.flash_changed_at = None
            try:
                self.save_state()
            except OSError as e:        # the disk is full, say: try again later
                print(f"flash: saving failed: {e}")
                self.flash_changed_at = self.nblocks

    def save_state(self):
        self.saved.save(bytes(self.flash)[:self.flash_size])

    def _map_memory(self):
        data = self.saved.load()
        self.flash_size = (len(data) + 0xfff) & ~0xfff
        self.flash = ctypes.create_string_buffer(data, self.flash_size)
        self.uc.mem_map_ptr(FLASH_BASE, self.flash_size, UC_PROT_READ | UC_PROT_EXEC,
                            ctypes.addressof(self.flash))
        self.flash_changed_at = None    # block count of the latest unsaved flash write
        self.bootrom = ctypes.create_string_buffer(
            (self.args.dump / "bootrom.bin").read_bytes(), BOOTROM_SIZE)
        self.rom_at_zero = None
        self.set_remap(self.args.start == "bootrom")
        self.uc.mem_map(PSRAM_BASE, PSRAM_SIZE)
        self.uc.mem_map(IRAM_BASE, IRAM_SIZE)
        # pages whose registers C answers for, mapped by their models (use_native);
        # accesses() has to count what doesn't come to _mmio_read and _mmio_write
        holes = []
        if self.fast:
            holes.append((counter.BASE, counter.SIZE))
            if not self.args.trace_limit:
                holes += [(sfc.SFC_BASE, sfc.SIZE), (dsp.SHARED, dsp.SIZE)]
        regions = []
        for base, size in MMIO_REGIONS:
            end = base + size
            for hole, length in sorted(holes):
                if base <= hole < end:
                    if hole > base:
                        regions.append((base, hole - base))
                    base = hole + length
            regions.append((base, end - base))
        for base, size in regions:
            self.uc.mmio_map(base, size, self._guard(self._mmio_read, 0), base,
                             self._guard(self._mmio_write), base)

    def set_remap(self, rom_at_zero):
        """Bit 0 of REMAP_REG: 1 = boot ROM at address 0, 0 = flash at 0."""
        if rom_at_zero == self.rom_at_zero:
            return
        if self.rom_at_zero is not None:
            self.uc.mem_unmap(0, BOOTROM_SIZE if self.rom_at_zero else self.flash_size)
            print(f"[block {self.nblocks}] remap: "
                  f"{'boot ROM' if rom_at_zero else 'flash'} now at address 0")
        if rom_at_zero:
            self.uc.mem_map_ptr(0, BOOTROM_SIZE, UC_PROT_READ | UC_PROT_EXEC,
                                ctypes.addressof(self.bootrom))
        else:
            self.uc.mem_map_ptr(0, self.flash_size, UC_PROT_READ | UC_PROT_EXEC,
                                ctypes.addressof(self.flash))
        self.rom_at_zero = rom_at_zero
        if self._trace is not None:
            self._trace.rom_at_zero = int(rom_at_zero)
        self.regs[REMAP_REG] = (self.regs.get(REMAP_REG, 0) & ~1) | int(rom_at_zero)

    def on_remap(self, value):
        """Only the remap bit is writable; the boot straps are read-only."""
        self.regs[REMAP_REG] = KNOWN_REGS[REMAP_REG] & ~1 | value & 1
        self.set_remap(bool(value & 1))

    def schedule(self, delay_blocks, callback):
        """Have callback called then; gives the event, for cancel()."""
        event = self.nblocks + delay_blocks, callback
        self.events.append(event)
        self.events.sort(key=lambda e: e[0])
        self.update_deadline()
        return event

    def cancel(self, event):
        """Take back what schedule() gave, unless it has happened."""
        self.events = [e for e in self.events if e is not event]
        self.update_deadline()

    def run_events(self):
        while self.events and self.events[0][0] <= self.nblocks:
            _, callback = self.events.pop(0)
            callback()
        self.update_deadline()

    def timer_ctl(self, i, value):
        self.timers[i].on_ctl(value)
        self.reschedule_timers()

    def reschedule_timers(self):
        due = [t.expiry_block() for t in self.timers]
        due = [d for d in due if d is not None]
        self.next_timer = min(due) if due else None
        self.update_deadline()

    def run_timers(self):
        for t in self.timers:
            due = t.expiry_block()
            if due is not None and due <= self.nblocks:
                t.tick()
        self.reschedule_timers()

    def inject(self, action, arg):
        """Queue a key press/release, a headset or charger plug change, a
        battery voltage, bytes for a UART, a message (sender, text) or a call from a number; safe to call from another
        thread."""
        self.inputs.append((action, arg))
        self.input_ready.set()
        self.clock.deadline = 0     # stop at the next block to take it
        if action == "press":
            self.fast_boot_input = True

    def take_inputs(self):
        while self.inputs:
            action, arg = self.inputs.popleft()
            if action in SWITCHES:
                self.switch(action, arg)
            elif action == "battery":
                self.battery.set_mv(arg)
            elif action == "uart":
                self.uarts.give(*arg)
            elif action == "message":
                self.centre.send(*arg)
            elif action == "ring":
                self.ring(arg)
            else:
                (self.keypad.press if action == "press" else self.keypad.release)(arg)

    def message_changed(self, message):
        """OUT/messages.log has the short messages both ways, a line each time that one's state changes."""
        if not self.message_log.closed:         # the live window can send one while the phone is off
            self.message_log.write(f"{self.nblocks // BLOCKS_PER_MS:8d} ms  {message}\n")
            self.message_log.flush()

    def ring(self, number):
        """Somebody calls the phone."""
        if not self.network:
            print(f"[block {self.nblocks}] nobody can call: there is no network (--cell)")
        else:
            why = self.network.calls.ring(number)
            if why:
                print(f"[block {self.nblocks}] {number} calls, but the phone {why}")

    # looking at the kernel (threadx.py)

    def request_look(self):
        """Have kernel replaced by a look at the kernel as it is now; safe to
        call from another thread."""
        self.look_wanted = True
        self.input_ready.set()
        self.clock.deadline = 0

    def look(self, block):
        """The kernel's objects now, which are those at block when nothing
        has run since."""
        return threadx.Snapshot(bytes(self.uc.mem_read(PSRAM_BASE, PSRAM_SIZE)), block // BLOCKS_PER_MS,
                                self.kernel_names, self.uc.reg_read(arm.UC_ARM_REG_SP))

    def take_looks(self, until):
        """Take the looks that are due by the block until. They only read, so
        the phone does the same with them as without."""
        if self.look_wanted:
            self.look_wanted = False
            self.kernel = self.look(until)
        while self.looks and self.looks[0] <= until:
            self.listings.append(self.look(self.looks.popleft()).text())
            print(self.listings[-1])

    def only_a_look(self, reason):
        """Whether the native hook stopped for nothing but a look."""
        return (reason == STOP_DEADLINE and (self.look_wanted or self.looks and self.looks[0] <= self.nblocks)
                and self.nblocks < self.next_work() and not self.inputs)

    def save_listings(self):
        missed = [f"not reached: {block // BLOCKS_PER_MS} ms\n" for block in self.looks]
        self.kernel = self.look(self.nblocks)
        (self.args.out / "threadx.txt").write_text(
            "\n".join([*self.listings, *missed, "At the end of the run:\n" + self.kernel.text()]))

    # why the phone hangs (faults.py)

    def check_force(self, addr):
        ram = any(base <= addr < base + size for base, size in ((PSRAM_BASE, PSRAM_SIZE), (IRAM_BASE, IRAM_SIZE)))
        register = any(base <= addr < base + size for base, size in MMIO_REGIONS)
        # those whose reads don't come to Python
        native = self.fast and (addr in counter.COUNTERS
                                or not self.args.trace_limit and (addr & ~0xfff == sfc.SFC_BASE
                                                                  or dsp.SHARED <= addr < dsp.SHARED + dsp.SIZE))
        if addr & 3 or native or not (ram or register):
            raise SystemExit(f"--force: 0x{addr:08x} isn't a word of the RAM or a peripheral register that can be forced")

    def force(self, addr, value):
        """--force: store value in the RAM once, or have a peripheral register
        read as value from now on."""
        print(f"[block {self.nblocks}] forced: 0x{addr:08x} = 0x{value:x}")
        if any(base <= addr < base + size for base, size in MMIO_REGIONS):
            readers = self.adi.readers if addr in faults.PMIC else self.read_handlers
            readers[addr] = lambda: value
        else:
            self.uc.mem_write(addr, struct.pack("<I", value))

    def read_code(self, addr, size):
        """The code at addr, or as much of it as there is; paged code comes
        from the flash, so that it needn't be in the RAM."""
        if not self.rom_at_zero and (addr < self.flash_size or threadx.USER <= addr < FLASH_BASE):
            return self.kernel_names.read(addr, size)
        return arm_exc.read_mapped(self.uc, addr, size)

    def where(self, pc):
        """What a report starts from: the kernel, the time and the CPU at pc."""
        return self.look(self.nblocks), self.nblocks, self.cpu(pc)

    def cpu(self, pc):
        thumb = int(bool(self.reg(arm.UC_ARM_REG_CPSR) & arm_exc.CPSR_T))
        return faults.Cpu(pc & ~1 | thumb, self.reg(arm.UC_ARM_REG_SP), self.reg(arm.UC_ARM_REG_LR))

    def program_prefix(self):
        """What the ledger puts before an address of the program at 0."""
        return "bootrom:" if self.rom_at_zero else ""

    def _on_assert(self, uc, addr, size, _):
        # the boot ROM has other code at that address
        if self.rom_at_zero or not self.explain.wanted(self.nblocks, uc.reg_read(arm.UC_ARM_REG_SP)):
            return
        self.explain.assertion(*self.where(addr), *(self.reg(getattr(arm, f"UC_ARM_REG_R{i}")) for i in range(3)),
                               self.last_fault)

    def _on_serial_open(self, uc, addr, size, _):
        """--serial-ports: a port that is to get no device gets a UART, 0 or 1 as itself."""
        if not self.rom_at_zero and self.reg(arm.UC_ARM_REG_R1) == uart.NO_DEVICE:
            uc.reg_write(arm.UC_ARM_REG_R1, self.reg(arm.UC_ARM_REG_R0))

    def explain_stop(self, reason, pc=None, cpu=None):
        """End the run where the phone got stuck, and report it: at pc, or
        with the CPU as it was at some time before."""
        if self.stop_reason is None:
            look, block, now = self.where(self._pc() if pc is None else pc)
            reason = self.explain.stopped(look, block, cpu or now, reason, self.program_prefix())
        self.stop(reason)

    def sample_wait(self, addr, value):
        """A read of a peripheral register, which counts now and then."""
        if self.clock.nblocks >= self.waits.next:
            self.watch_wait(addr, value)

    def watch_wait(self, addr, value):
        """A sampled read of a peripheral register."""
        register, value = self.behind_adi(addr, value)
        loop = self.waits.sample(self.nblocks, faults.Read(register, value, self._pc(), self.reg(arm.UC_ARM_REG_SP)))
        if loop:
            self.stop_waiting(faults.waited_for(loop), (self.nblocks - self.waits.start) // BLOCKS_PER_MS)

    def behind_adi(self, addr, value):
        """The PMIC register and value that a read of the ADI's data register is about."""
        if addr == adi.RD_DATA:
            return adi.ANA_BASE + (value >> 16 & 0xfff), value & 0xffff
        return addr, value

    def stop_waiting(self, registers, ms):
        """The phone waits for these registers. While one is read, pc is only
        where the block starts, though the block may have moved sp since: so
        stop, and have loop() report where that was."""
        if self.waiting is None:
            self.waiting = registers, ms
        self.uc.emu_stop()

    def explain_wait(self):
        if self.stop_reason is None:
            self.stop(self.explain.wait(*self.where(self._pc()), *self.waiting, self.program_prefix()))

    def explain_end(self):
        """The run is over: report the wait it ended in, if it did. Whether
        that would have ended too can't be told."""
        loop = self.waits.unfinished(self.nblocks) if self.waiting is None and self.stop_reason != POWERED_OFF else None
        if loop:
            ms = (self.nblocks - self.waits.start) // BLOCKS_PER_MS
            self.explain.wait(*self.where(self._pc()), faults.waited_for(loop), ms, self.program_prefix(), ended=True)

    def stop_spinning(self, addr, times):
        self.explain_stop(f"spinning: block {addr:08x} re-entered itself {times} times", addr)

    def switch(self, name, plugged):
        """Plug the headset, the charger or a computer in or out: the last two
        go into the same socket."""
        if name in ("charger", "computer"):
            self.usb.attach(self.computer() if plugged and name == "computer" else None)
            self.battery.plug(plugged)
        else:
            self.eic.set_headset(plugged)
            print(f"[block {self.nblocks}] headset {'plugged in' if plugged else 'unplugged'}")

    def computer(self):
        return usbhost.Computer(self, self.usb, lambda line: self.usb_log.write(f"{self.nblocks:10d} {line}\n"))

    def wall_blocks(self):
        """Wall-clock time since the run started, in blocks."""
        return int((time.monotonic() - self.wall_start) * 1000 * BLOCKS_PER_MS)

    def sleep_until(self, due):
        """Real-time mode: wait while the emulated clock is ahead of the wall
        clock. Returns early (with the clock moved to now) on queued input."""
        if self.wall_start is None:
            self.wall_start = time.monotonic() - self.nblocks / (1000 * BLOCKS_PER_MS)
        # time lost while the guest was busy is not made up later
        behind = self.wall_blocks() - self.nblocks
        if behind > 100 * BLOCKS_PER_MS:
            self.wall_start += (behind - 100 * BLOCKS_PER_MS) / (1000 * BLOCKS_PER_MS)
        while not self.inputs and self.stop_reason is None:
            ahead = due - self.wall_blocks()
            if ahead <= 0:
                return due
            self.take_looks(self.wall_blocks())
            self.input_ready.wait(min(ahead / (1000 * BLOCKS_PER_MS), 0.25))
            self.input_ready.clear()
        return min(due, max(self.nblocks, self.wall_blocks()))

    def pacing(self):
        """Whether emulated time is held to the wall clock now: in real-time
        mode, except during a fast boot while no sound is playing (sound
        has to play at its own pace). Each return to pacing starts the wall
        clock from here, so that time skipped is not waited for."""
        if not self.realtime:
            return False
        if self.fast_boot and (self.fast_boot_input or self.lcdc.refreshes >= FAST_BOOT_SCREENS
                or self.nblocks >= FAST_BOOT_MAX_MS * BLOCKS_PER_MS):
            self.end_fast_boot()
        pacing = not self.fast_boot or self.vbc.sounding()
        if pacing and not self.was_pacing:
            self.wall_start = time.monotonic() - self.nblocks / (1000 * BLOCKS_PER_MS)
        self.was_pacing = pacing
        return pacing

    def end_fast_boot(self):
        """The boot ran ahead of the wall clock: set the RTC back by as much,
        so that it shows the real time again."""
        self.fast_boot = False
        emulated = self.nblocks / (1000 * BLOCKS_PER_MS)
        wall = time.monotonic() - self.run_start
        self.pmic.shift(-round(emulated - wall))
        print(f"[block {self.nblocks}] fast boot: {emulated:.1f} s in {wall:.1f} s")

    def power_key_held(self):
        return self.nblocks // BLOCKS_PER_MS < self.args.power_key_ms

    def eic_inputs(self):
        """EIC debounce data (0x82001200). Bit 1 is the power key (fpdoom
        keypad_read_pb; the power-on reason check at flash 0x1f0c6 reads it).
        Bit 8 is kernel input 8, on line 0x18 (table at kern 0x4098b48): a
        normal boot powers off if it reads 0 (kern 0x4000b5a), so it is taken
        to be battery detect. Bit 0 is the charger (battery.py)."""
        bits = 0
        if self.power_key_held() or self.keypad.power_held:
            bits |= EIC_POWER_KEY
        if self.battery.plugged:
            bits |= battery.EIC_CHARGER
        if not self.args.no_battery:
            bits |= EIC_BATTERY
        return bits

    def read_span(self, addr, length=None):
        """Read length bytes, or up to the end of the mapping holding addr."""
        if length is None:
            end = next(e for b, e, _ in self.uc.mem_regions() if b <= addr <= e)
            length = end + 1 - addr
        return bytes(self.uc.mem_read(addr, length))

    def region_of(self, addr):
        if addr < 0x400000:
            if self.rom_at_zero:
                return "bootrom" if addr < BOOTROM_SIZE else "?"
            return "flash@0"
        for name, base, size in (("flash", FLASH_BASE, 0x400000),
                                 ("psram", PSRAM_BASE, PSRAM_SIZE),
                                 ("iram", IRAM_BASE, IRAM_SIZE)):
            if base <= addr < base + size:
                return name
        return "?"

    # hooks

    def _pc(self):
        return self.reg(arm.UC_ARM_REG_PC)

    def _tracing(self, addr):
        lo, hi = self.args.trace_addrs
        return (self.trace_lines < self.args.trace_limit and lo <= addr <= hi
                and self.nblocks >= self.args.trace_after)

    def _log(self, line):
        self.trace.write(line + "\n")
        self.trace_lines += 1

    def _mmio_read(self, uc, offset, size, base):
        addr = base + offset
        handler = self.read_handlers.get(addr & ~3)
        word = handler() & 0xffffffff if handler else self.regs.get(addr & ~3, 0)
        value = word >> (8 * (addr & 3))
        value &= (1 << (8 * size)) - 1
        st = self.stats[addr]
        st[0] += 1
        if st[2] is None:
            st[2] = self._pc()
        st[4] = value
        if self._tracing(addr):
            self._log(f"{self.nblocks:10d} {self._pc():08x} R{size} {addr:08x} -> {value:08x}")
        # a poll only counts while the value stays the same (timers move) and
        # nothing is written, also not to the native flash controller page
        page = self.sfc.page
        if page and page.epoch != self.polls_epoch:
            self.polls_epoch = page.epoch
            self.polls.clear()
        count, last = self.polls.get(addr, (0, None))
        count = count + 1 if value == last else 1
        self.polls[addr] = (count, value)
        if count == self.args.poll_limit:
            self.stop_polling(addr, value)
        else:
            self.sample_wait(addr, value)
        return value

    def stop_polling(self, addr, value):
        """One register read again and again, with nothing written between."""
        self.stop_waiting([self.behind_adi(addr, value)], None)

    def _mmio_write(self, uc, offset, size, value, base):
        addr = base + offset
        self.polls.clear()  # a poll only counts reads with no writes between
        if self.sfc.page:
            self.sfc.page.epoch += 1
        word = addr & ~3
        shift = 8 * (addr & 3)
        mask = ((1 << (8 * size)) - 1) << shift
        old = self.regs.get(word, 0)
        self.regs[word] = (old & ~mask) | ((value << shift) & mask)
        handler = self.write_handlers.get(word)
        if handler:
            handler(self.regs[word])
        if addr in self.busmon.watched:
            self.busmon.wrote(addr, value & mask >> shift)
        st = self.stats[addr]
        st[1] += 1
        if st[2] is None:
            st[2] = self._pc()
        st[3] = value
        if self._tracing(addr):
            self._log(f"{self.nblocks:10d} {self._pc():08x} W{size} {addr:08x} <- {value:08x}")

    def running(self, addr):
        """The program a block that starts now belongs to (docs/HARDWARE.md,
        "Boot stages")."""
        if addr == FIRST_STAGE_END and not self.rom_at_zero:
            self.first_stage = False
        return self.program_of(addr)

    def program_of(self, addr):
        if self.rom_at_zero:
            return "bootrom"
        if self.first_stage:
            return MAIN_PROGRAM if addr < self.flash_size else "boot1"
        return MAIN_PROGRAM if addr < IRAM_BASE else "iram"

    def _on_block(self, uc, addr, size, _):
        # runs for every block: what it reads more than once it keeps in a
        # local, and reads the clock again after a call that may move it (#93)
        reg, calls, clock, args = self.reg, self.calls, self.clock, self.args
        if calls is not None:
            cpsr = reg(arm.UC_ARM_REG_CPSR)
            calls.block(cpsr & CPSR_MODE, self.running(addr), addr, int(bool(cpsr & arm_exc.CPSR_T)), size,
                        reg(arm.UC_ARM_REG_LR))
        clock.nblocks += 1
        n = clock.nblocks
        if n >= args.max_blocks:
            self.stop(f"block budget ({args.max_blocks}) used up")
            n = clock.nblocks
        if self.next_timer is not None and n >= self.next_timer:
            self.run_timers()
            n = clock.nblocks
        if self.events and n >= self.events[0][0]:
            self.run_events()
            n = clock.nblocks
        if self.inputs:
            self.take_inputs()
            n = clock.nblocks
        if self.look_wanted or self.looks and n >= self.looks[0]:
            self.take_looks(n)
        if clock.pending:
            mode = self.take_interrupt(addr)
            if mode is not None:
                if calls is not None:
                    calls.interrupted(mode)
                return
        lo, hi = args.trace_blocks
        if lo <= n <= hi:
            r = [uc.reg_read(getattr(arm, f"UC_ARM_REG_R{i}")) for i in range(4)]
            cpsr = uc.reg_read(arm.UC_ARM_REG_CPSR)
            print(f"  blk {n} {addr:08x}{' T' if cpsr & 0x20 else ' A'} "
                  f"lr={uc.reg_read(arm.UC_ARM_REG_LR):08x} "
                  f"r0-r3={' '.join(f'{v:08x}' for v in r)}")
        blocks = self.blocks
        if blocks and blocks[-1] == addr:
            self.spin += 1
            if self.spin == args.poll_limit:
                self.stop_spinning(addr, self.spin)
            return
        self.spin = 0
        blocks.append(addr)
        self.coverage.add(addr)
        if addr in args.breaks and n >= args.break_after:
            self.stop(f"breakpoint at {addr:08x} (lr {uc.reg_read(arm.UC_ARM_REG_LR):08x})")
            n = clock.nblocks
        if n >= self.next_progress:
            self.progress(addr)
        region = self.region_of(addr) if self.args.verbose else self.region
        if region != self.region:
            print(f"[block {self.nblocks}] execution moved {self.region} -> "
                  f"{region} at {addr:08x}")
            self.region = region

    def progress(self, pc):
        self.next_progress = self.nblocks + PROGRESS_BLOCKS
        unique = len(self.coverage) if not self.fast else "n/a"
        print(f"[block {self.nblocks}] pc {pc:08x}, unique blocks {unique}, "
              f"emulated {self.nblocks // BLOCKS_PER_MS} ms, lcd pixels {self.panel.pixels}, "
              f"irqs {sum(self.intc.delivered.values())}, timer fires {[t.fires for t in self.timers]}")
        if self.panel.dirty:
            self.panel.save_png(self.args.out / "screen.png")
        self.update_deadline()

    def _on_break(self, uc, addr, size, _):
        if self.nblocks >= self.args.break_after:
            self.stop(f"breakpoint at {addr:08x} (lr {uc.reg_read(arm.UC_ARM_REG_LR):08x})")

    def service(self, reason, pc):
        """Work for the native hook's stops (blockclock.c); returns where to
        resume."""
        if reason & STOP_SPIN:
            self.stop_spinning(self.clock.last_addr, self.clock.spin)
            return pc
        only_a_look = self.only_a_look(reason)
        self.take_looks(self.nblocks)
        if only_a_look:
            # the hook counts the block it stopped at again: take back what it counted
            self.nblocks -= 1
            self.clock.spin -= 1
            self.update_deadline()
            return pc
        if self.nblocks >= self.args.max_blocks:
            self.stop(f"block budget ({self.args.max_blocks}) used up")
            return pc
        if self.next_timer is not None and self.nblocks >= self.next_timer:
            self.run_timers()
        if self.events and self.nblocks >= self.events[0][0]:
            self.run_events()
        if self.inputs:
            self.take_inputs()
        if self.nblocks >= self.next_progress:
            self.progress(pc)
        if self.realtime and self.next_pace is not None and self.nblocks >= self.next_pace:
            if self.pacing():
                self.pace()
            else:
                self.next_pace = self.nblocks + PACE_BLOCKS
        mode = self.take_interrupt(pc & ~1)
        if mode is not None:
            if self._trace is not None:
                new_mode = self.uc.reg_read(arm.UC_ARM_REG_CPSR) & CPSR_MODE
                self._trace_lib.trace_interrupted(ctypes.byref(self._trace), mode, int(new_mode != mode))
            pc = self._resume_pc()
        self.update_deadline()
        return pc

    def take_interrupt(self, pc):
        """Enter the handler of a FIQ or else an IRQ, instead of the instruction
        at pc, if one waits and the CPU takes it now: the mode the CPU was in, or None."""
        cpsr = self.reg(arm.UC_ARM_REG_CPSR)
        fiq = self.intc.fiq_pending() and not cpsr & arm_exc.CPSR_F
        if not fiq and (not self.intc.pending() or cpsr & arm_exc.CPSR_I):
            return None
        self.intc.note_delivery(fiq)
        self.exc.deliver(arm_exc.EXC_FIQ if fiq else arm_exc.EXC_IRQ, pc=pc)
        return cpsr & CPSR_MODE

    def pace(self):
        """Real-time mode while the guest is busy: hold back when emulated
        time has run ahead of the wall clock."""
        if self.wall_start is None:
            self.wall_start = time.monotonic() - self.nblocks / (1000 * BLOCKS_PER_MS)
        ahead = (self.nblocks - self.wall_blocks()) / (1000 * BLOCKS_PER_MS)
        if ahead > 0 and not self.inputs:
            self.input_ready.wait(min(ahead, 0.05))
            self.input_ready.clear()
        self.next_pace = self.nblocks + PACE_BLOCKS

    def _resume_pc(self):
        return self._pc() | (1 if self.uc.reg_read(arm.UC_ARM_REG_CPSR) & arm_exc.CPSR_T else 0)

    def _on_unmapped(self, uc, access, addr, size, value, _):
        kind = {UC_MEM_FETCH_UNMAPPED: "fetch", UC_MEM_WRITE_UNMAPPED: "write"}.get(access, "read")
        if self.args.automap and access != UC_MEM_FETCH_UNMAPPED:
            page = addr & ~0xfff
            print(f"automap: {kind} {addr:08x} at pc {self._pc():08x}, mapping RAM page {page:08x}")
            uc.mem_map(page, 0x1000)
            return True
        self.explain_stop(f"unmapped {kind} of {size} bytes at {addr:08x}")
        return False

    def _on_intr(self, uc, intno, _):
        pc = self._pc()
        # the exception's mode has registers of its own, so read before it is entered
        cpu = self.cpu(pc)
        registers = tuple(self.reg(getattr(arm, f"UC_ARM_REG_R{i}")) for i in range(13))
        what = self.exc.deliver(intno)
        if what is None:
            self.explain_stop(f"CPU exception {intno} ({ARM_EXCEPTIONS.get(intno, '?')}) at {pc:08x}")
            return
        self.exc_log.write(f"{self.nblocks:10d} {what}\n")
        # A storm is the same exception back to back with nothing in between.
        # The same abort recurring over a session is normal: demand-paged
        # code and resources get evicted and faulted in again.
        if intno == arm_exc.EXC_SWI:
            return
        self.last_fault = faults.Fault(what, cpu, registers)
        key = (intno, what)
        self.exc_repeats = self.exc_repeats + 1 if key == self.last_exc else 1
        self.last_exc = key
        if self.exc_repeats == EXC_STORM:
            self.explain_stop(f"exception storm: {what} repeated {EXC_STORM} times in a row", cpu=cpu)

    def stop(self, reason):
        if self.stop_reason is None:
            self.stop_reason = reason
        self.uc.emu_stop()

    def power_off(self):
        """The phone switched itself off: the run ends, as the chip loses
        power (the saved phone is written as usual)."""
        print(f"[block {self.nblocks}] power off")
        self.stop(POWERED_OFF)

    def restart(self):
        """The PMIC's watchdog ran out: this run ends, and the phone boots
        again (successor()). The firmware also restarts this way after an
        assertion, which then is the reason."""
        print(f"[block {self.nblocks}] the watchdog restarts the phone")
        self.restarted = True
        self.stop(f"{RESTARTED}, after {self.explain.reports[-1].title}" if self.explain.reports else RESTARTED)

    # run and report

    def run(self):
        """Run until something stops the machine, then save and report."""
        try:
            self.loop()
        except Exception:       # in a device event, say: not under _guard
            self.python_error("run")
        finally:
            self.finish()

    def loop(self, pc=0):
        # Unicorn returns from emu_start when the guest executes the ARM926
        # wait-for-interrupt (mcr p15, 0, rX, c7, c0, 4). Time here only moves
        # with executed blocks, so skip ahead to the next device event (which
        # raises the interrupt that would wake the CPU) and carry on.
        self.run_start = time.monotonic()
        if self.realtime:
            self.next_pace = self.nblocks + PACE_BLOCKS
            self.update_deadline()
        while True:
            try:
                self.uc.emu_start(pc, 0xffffffff)
            except UcError as e:
                self.explain_stop(f"unicorn error: {e}")
            if self.waiting:
                self.explain_wait()
            if self.stop_reason is not None:
                break
            if self._trace is not None and self._trace.oom:
                self.failed = True
                self.stop_reason = "native trace hook ran out of memory"
                break
            pc = self._resume_pc()
            reason, self.clock.reason = self.clock.reason, 0
            if reason or self.clock.deadline == 0:
                pc = self.service(reason, pc)
                if self.stop_reason is not None:
                    break
                continue
            if not self.after_wfi(pc & ~1):
                self.stop_reason = f"emulation returned at {pc & ~1:08x} for no known reason"
                break
            self.waits.slept()
            if not self.wake_from_wfi():
                self.explain_stop(f"wait for interrupt at {pc & ~1:08x} with nothing scheduled to wake it")
            if self.stop_reason is not None:
                break

    def finish(self):
        """Save the phone and close everything; one step failing doesn't keep
        the others from being done."""
        steps = [self._flush_trace]
        if not getattr(self, "_skip_outputs", False):
            steps += [self.save_calls, self.save_state, lambda: self.saved.save_battery(self.battery.mv)]
            steps.append(self.explain_end)
        steps += [self.trace.close, self.flash_log.close, self.exc_log.close, self.lcd_log.close,
                  self.g2d_log.close, self.vbc.close, self.heard.close, self.unmodelled_log.close, self.usb_log.close, self.uarts.close]
        if self.sim_log:
            steps.append(self.sim_log.close)
        if self.network_log:
            steps.append(self.network_log.close)
        if self.message_log:
            steps.append(self.message_log.close)
        if not getattr(self, "_skip_outputs", False):
            steps += [lambda: self.panel.save_png(self.args.out / "screen.png"), self.save_listings, self.report]
        for step in steps:
            try:
                step()
            except Exception as e:
                self.failed = True
                self.log_error(f"while finishing:\n{traceback.format_exc()}\n")
                with contextlib.suppress(OSError, ValueError):
                    print(f"error while finishing: {e}")
        with contextlib.suppress(OSError):
            self.errors.close()

    def save_calls(self):
        if self.calls is not None:
            self.args.calls.write_text("".join(self.calls.lines(
                lambda program: "" if program == MAIN_PROGRAM else f"{program}:")))

    def successor(self, off_for=0.0, charger=None):
        """The machine that boots when the phone is switched on again after
        off_for seconds: from the saved phone, with the clock, the battery
        and what is plugged in carried on (charger overrides that for the
        charger), and what the PMIC and, after a restart by the watchdog, the
        RAM keep. Scripted keys are not played again, and the output goes
        to its own directory, out/boot2 and so on."""
        args = copy.copy(self.args)
        args.rtc_time = self.pmic.clock() + datetime.timedelta(seconds=off_for)
        args.power_key_ms = 0
        args.battery_mv = self.battery.mv
        args.charger = self.battery.plugged if charger is None else charger
        args.computer = args.charger and self.usb.host is not None
        args.headset = self.eic.headset
        args.keys = []
        args.tasks = []
        args.force = []
        args.uart_send = []
        args.sms = []
        args.ring = []
        machine = Machine(args, boot=self.boot + 1, base_out=self.base_out, terminals=self.terminals,
                          sim_card=self.sim.card, network=self.network, centre=self.centre)
        machine.regs.update(self.pmic.kept(self.restarted))
        if self.restarted:       # the RAM never lost its power, and the firmware runs code it left there
            for base, size in ((PSRAM_BASE, PSRAM_SIZE), (IRAM_BASE, IRAM_SIZE)):
                machine.uc.mem_write(base, bytes(self.uc.mem_read(base, size)))
        machine.realtime = self.realtime
        machine.fast_boot = getattr(args, "fast_boot", False)
        machine.vbc.live = self.vbc.live
        return machine

    def after_wfi(self, pc):
        try:
            word = struct.unpack("<I", arm_exc.read_virt(self.uc, pc - 4, 4))[0]
        except UcError:
            return False
        return word & 0x0fff0fff == 0x0e070f90

    def wake_from_wfi(self):
        """Sleep until an interrupt waits, which ends the sleep even with
        interrupts masked, or until something else wants the run."""
        self.wfi_count += 1
        while not self.clock.pending:
            # only something that raises an interrupt can end it:
            # timers with their interrupt enabled, and scheduled device events
            due = [t.expiry_block() for t in self.timers if t.reg(irq.INT) & irq.INT_EN]
            due = [d for d in due if d is not None]
            if self.events:
                due.append(self.events[0][0])
            if not due and not self.realtime:
                return False
            until = min(due) if due else self.nblocks + 3_600_000 * BLOCKS_PER_MS
            until = min(until, self.args.max_blocks)
            if self.pacing():
                until = self.sleep_until(until)
            self.take_looks(until)      # nothing runs until then
            self.wfi_blocks += max(0, until - self.nblocks)
            self.nblocks = max(self.nblocks, until)
            if self.nblocks >= self.args.max_blocks:
                self.stop(f"block budget ({self.args.max_blocks}) used up")
            if self.stop_reason is not None:
                break
            self.take_inputs()
            if self.next_timer is not None and self.nblocks >= self.next_timer:
                self.run_timers()
            self.run_events()
            self.autosave()
            if self.realtime:
                self.next_pace = self.nblocks + PACE_BLOCKS
            self.update_deadline()
        return True

    def disasm_at(self, addr, n=6):
        thumb = self.uc.reg_read(arm.UC_ARM_REG_CPSR) & 0x20
        self.md.mode = capstone.CS_MODE_THUMB if thumb else capstone.CS_MODE_ARM
        code = arm_exc.read_mapped(self.uc, addr, n * 4)
        if not code:
            return ["  <unreadable>"]
        return [f"  {i.address:08x}: {i.mnemonic} {i.op_str}"
                for i in self.md.disasm(code, addr)][:n]

    def accesses(self):
        """Every peripheral register touched, those that C answers for among
        them: address -> [reads, writes, first pc, last write, last read]."""
        return {**self.stats, **self.sfc.stats(), **self.counter.stats(), **self.dsp.stats()}

    def report(self):
        uc = self.uc
        out = []
        out.append(f"stop: {self.stop_reason}")
        unique = len(self.coverage) if not self.fast else "not tracked (use --slow)"
        out.append(f"blocks executed: {self.nblocks}, unique blocks: {unique}")
        names = [f"r{i}" for i in range(13)] + ["sp", "lr", "pc", "cpsr"]
        ids = [getattr(arm, f"UC_ARM_REG_R{i}") for i in range(13)] + [
            arm.UC_ARM_REG_SP, arm.UC_ARM_REG_LR, arm.UC_ARM_REG_PC, arm.UC_ARM_REG_CPSR]
        vals = [uc.reg_read(r) for r in ids]
        out.append("regs: " + " ".join(f"{n}={v:08x}" for n, v in zip(names, vals)))
        for name, v in zip(names[:4], vals[:4]):
            try:
                words = struct.unpack("<8I", arm_exc.read_virt(uc, v & ~3, 32))
                out.append(f"  [{name}] " + " ".join(f"{w:08x}" for w in words))
            except UcError:
                pass
        out.append(f"irq: enabled {[hex(e) for e in self.intc.en]}, raw {[hex(r) for r in self.intc.raw]}, "
                   f"delivered {self.intc.delivered}, FIQs {self.intc.fiqs_delivered}; timer fires {[t.fires for t in self.timers]}; "
                   f"dsp interrupts {self.dsp.interrupts}; rtc events {self.pmic.rtc_events}; "
                   f"wfi sleeps {self.wfi_count} ({self.wfi_blocks // BLOCKS_PER_MS} ms skipped); "
                   f"key presses {self.keypad.presses}; audio: {self.dma.blocks} DMA blocks, "
                   f"{self.vbc.samples} samples")
        out.append(f"mmu: sctlr={arm_exc.cp15(uc, 1):08x} ttbr={arm_exc.cp15(uc, 2):08x} "
                   f"dacr={arm_exc.cp15(uc, 3):08x}; exceptions delivered: {self.exc.counts}")
        out.append(self.dsp.summary())
        if self.network:
            out.append(self.network.summary())
        out.append("code at pc:")
        out += self.disasm_at(vals[15])
        last = self.blocks if not self.fast else [self.clock.last_addr]
        out.append("last blocks: " + " ".join(f"{a:08x}" for a in last))
        out.append("")
        stats = self.accesses()
        out.append(f"peripheral registers touched: {len(stats)}")
        out.append("    addr      reads  writes  first_pc  last_write  last_read")
        for addr in sorted(stats):
            r, w, pc, lw, lr = stats[addr]
            fmt = lambda v: f"{v:08x}" if v is not None else "-"
            out.append(f"  {addr:08x} {r:8d} {w:7d}  {pc:08x}  {fmt(lw):>10}  {fmt(lr):>9}")
        text = "\n".join(out)
        (self.args.out / "report.txt").write_text(text + "\n")
        (self.args.out / "psram.bin").write_bytes(bytes(uc.mem_read(PSRAM_BASE, PSRAM_SIZE)))
        (self.args.out / "iram.bin").write_bytes(bytes(uc.mem_read(IRAM_BASE, IRAM_SIZE)))
        print(text if len(stats) < 80 else "\n".join(out[:13 + bool(self.network)] + [
            f"... full register table in {self.args.out / 'report.txt'}"]))


def main():
    machine = Machine(parse_args())
    # stop cleanly on kill/Ctrl-C so the report and memory dumps still get written
    for sig in (signal.SIGTERM, signal.SIGINT):
        signal.signal(sig, lambda signum, _: machine.stop(f"signal {signum}"))
    machine.run()
    return 1 if machine.failed else 0


if __name__ == "__main__":
    sys.exit(main())
