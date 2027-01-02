#!/usr/bin/env python3
"""Tests that need no firmware dump: the device models on their own, and
the whole machine running small hand-assembled programs as its boot ROM.

usage: .venv/bin/python -I tests/test_units.py   (make unit)
"""
import argparse
import collections
import concurrent.futures
import contextlib
import csv
import datetime
import functools
import hashlib
import io
import json
import lzma
import math
import os
import random
import re
import shlex
import shutil
import signal
import struct
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import wave
from array import array
from pathlib import Path
from unittest import mock
from xml.etree import ElementTree

from PIL import Image, ImageChops, ImageStat

ROOT = Path(__file__).resolve().parent.parent
sys.path[:0] = [str(ROOT), str(ROOT / "tools")]
import adi  # noqa: E402
import arm_exc  # noqa: E402
import audio  # noqa: E402
import below_l2  # noqa: E402
import boot  # noqa: E402
import buildcache  # noqa: E402
import busmon  # noqa: E402
import callcontrol  # noqa: E402
import calls  # noqa: E402
import citations  # noqa: E402
import codec  # noqa: E402
import counter  # noqa: E402
import coverage  # noqa: E402
import dma  # noqa: E402
import dsp  # noqa: E402
import dsp_extract  # noqa: E402
import flashmap  # noqa: E402
import driver_ids  # noqa: E402
import drivers  # noqa: E402
import gaps  # noqa: E402
import gaps_report  # noqa: E402
import gpio  # noqa: E402
import emu  # noqa: E402
import efuse  # noqa: E402
import eic  # noqa: E402
import faults  # noqa: E402
import formats  # noqa: E402
import headless  # noqa: E402
import indirect  # noqa: E402
import irq  # noqa: E402
import jpeg_hw  # noqa: E402
import keypad  # noqa: E402
import lcd  # noqa: E402
import ledger  # noqa: E402
import lights  # noqa: E402
import lzma_engine  # noqa: E402
import messages  # noqa: E402
import mkelf  # noqa: E402
import modules  # noqa: E402
import options  # noqa: E402
import pmic  # noqa: E402
import psram  # noqa: E402
import progress  # noqa: E402
import resources  # noqa: E402
import rotator  # noqa: E402
import runtime  # noqa: E402
import savedphone  # noqa: E402
import sdcard  # noqa: E402
import sdio  # noqa: E402
import segments  # noqa: E402
import setup_worktree  # noqa: E402
import sfc  # noqa: E402
import sim  # noqa: E402
import simcard  # noqa: E402
import speech  # noqa: E402
import stack_runs  # noqa: E402
import storage  # noqa: E402
import syscon  # noqa: E402
import threadx  # noqa: E402
import uart  # noqa: E402
import usb  # noqa: E402
import usbhost  # noqa: E402
import watchdog  # noqa: E402
import tracks  # noqa: E402
import tuner  # noqa: E402
import veneers  # noqa: E402

MS = options.BLOCKS_PER_MS
FIQ_VECTOR = 0x1c
# ARM instructions the programs below are made of
WFI = 0xee070f90                    # mcr p15, 0, r0, c7, c0, 4
LOOP_WFI = [WFI, 0xeafffffd]        # ...; b back to it
SPIN = [0xe2800001, 0xeafffffd]     # add r0, r0, #1; b back to it


def poke(addr, value):
    """Instructions that store value at addr, both loaded from literals."""
    return [0xe59f0004,             # ldr r0, [pc, #4]   (value)
            0xe59f1004,             # ldr r1, [pc, #4]   (addr)
            0xea000001,             # b over the literals
            value, addr,
            0xe5810000]             # str r0, [r1]


def peek(addr, to):
    """Instructions that copy the word at addr to the word at `to`."""
    return [0xe59f0004,             # ldr r0, [pc, #4]   (addr)
            0xe59f1004,             # ldr r1, [pc, #4]   (to)
            0xea000001,
            addr, to,
            0xe5902000,             # ldr r2, [r0]
            0xe5812000]             # str r2, [r1]


class FakeMachine:
    """Enough of a machine for one device model."""

    def __init__(self):
        self.regs = {}
        self.nblocks = 0
        self.blocks_per_ms = MS
        self.events = []
        self.lines = {}
        self.notes = []
        self.intc = self
        self.eic_inputs = lambda: 0
        self.pmic = self

    def schedule(self, delay, callback):
        self.events.append((self.nblocks + delay, callback))
        return self.events[-1]

    def cancel(self, event):
        self.events = [e for e in self.events if e is not event]

    def pass_ms(self, ms):
        """Let time pass, with what is scheduled for it."""
        end = self.nblocks + ms * self.blocks_per_ms
        while due := [e for e in self.events if e[0] <= end]:
            event = min(due, key=lambda e: e[0])
            self.events.remove(event)
            self.nblocks = event[0]
            event[1]()
        self.nblocks = end

    def set_line(self, line, level):
        self.lines[line] = bool(level)

    def set_fiq(self, line, level):
        self.lines["FIQ", line] = bool(level)

    def update(self):
        pass

    def unmodelled(self, what):
        self.notes.append(what)


class Steps:
    """Stands for the headless.Session of a program: run(script, *args,
    answer) calls a function instead of Ghidra."""
    def __init__(self, run):
        self.run = run


class TempDir(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = Path(tmp.name)


class MachineCase(TempDir):
    """Runs a program as the boot ROM, with an empty flash."""

    def args(self, program, *argv):
        dump = self.dir / "dump"
        dump.mkdir(exist_ok=True)
        (dump / "bootrom.bin").write_bytes(struct.pack(f"<{len(program)}I", *program))
        if not (dump / "flash.bin").exists():
            (dump / "flash.bin").write_bytes(b"\xff" * 0x400000)
        return options.parse_args(["--dump", str(dump), "--out", str(self.dir / "out"),
                                   "--rtc-time", "2026-01-01T00:00:00", *argv])

    def machine(self, program, *argv):
        with contextlib.redirect_stdout(io.StringIO()):
            m = emu.Machine(self.args(program, *argv))
        return self.closing(m)

    def closing(self, m):
        """Close the logs of a machine that a test may not have run."""
        for log in (m.trace, m.errors, m.unmodelled_log, m.flash_log, m.lcd_log, m.g2d_log, m.exc_log,
                    m.usb_log, m.uarts):
            self.addCleanup(log.close)
        return m

    def run_machine(self, m):
        with contextlib.redirect_stdout(io.StringIO()):
            m.run()
        return m

    def word(self, m, addr):
        return struct.unpack("<I", m.uc.mem_read(addr, 4))[0]


class Options(TempDir):
    def parse(self, *argv, **defaults):
        for name in ("flash.bin", "bootrom.bin"):
            (self.dir / name).touch()
        return options.parse_args(["--dump", str(self.dir), *argv], **defaults)

    def test_values(self):
        args = self.parse("--keys", "10:up,20:end:4000", "--break", "0x10,32", "--adc", "0x62=0x800",
                          "--trace-addrs", "0x10:0x20",
                          "--tasks", "900,20")
        self.assertEqual(args.tasks, [20, 900])
        self.assertEqual(args.keys, [(10, "up", 150), (20, "end", 4000)])
        self.assertEqual(args.breaks, {16, 32})
        self.assertEqual(args.adc, {0x60: 0x400, 0x62: 0x800})
        self.assertEqual(args.trace_addrs, (16, 32))
        self.assertEqual(args.trace_limit, 200_000)
        self.assertEqual(self.parse().trace_limit, 0)
        args = self.parse("--uart-send", r'9:0:AT+X="1,2:3"\r', "--uart-send", r"0x10:1:\x7e", "--terminal", "1")
        self.assertEqual((args.uart_send, args.terminal), ([(9, 0, b'AT+X="1,2:3"\r'), (16, 1, b"~")], [1]))

    def test_calls_and_their_sound(self):
        with wave.open(str(self.dir / "a.wav"), "wb") as file:
            file.setparams((1, 2, 8000, 0, "NONE", ""))
            file.writeframes(b"\7\0")
        args = self.parse("--cell", "--ring", "9000", "--ring", "20000:+15550100123", "--voice", str(self.dir / "a.wav"),
                          "--microphone", "440hz")
        self.assertEqual(args.ring, [(9000, callcontrol.NUMBER), (20000, "+15550100123")])
        self.assertEqual((args.voice.next()[:2].tolist(), max(args.microphone.next())), ([7, 0], speech.TONE_PEAK))
        self.assertEqual(set(self.parse().voice.next()), {0})

    def test_bad_values_are_usage_errors(self):
        for argv in (["--keys", "10000"], ["--keys", "x:up"], ["--keys", "1:up:2:3"], ["--break", "zzz"],
                     ["--adc", "5"], ["--trace-addrs", "5"], ["--trace-blocks", "a:b"],
                     ["--charge-minutes", "0"], ["--max-blocks", "-1"],
                     ["--keys", "10:unknown"], ["--uart-send", "1:2:x"], ["--uart-send", "1:0"], ["--uart-send", "-1:0:x"],
                     ["--uart-send", r"1:0:\x"], ["--uart-send", "1:0:\u00e9"], ["--terminal", "2"], ["--tasks", "soon"], ["--tasks", ","], ["--tasks", "-5"],
                     ["--ring", "9000"], ["--cell", "--ring", "9000:"], ["--cell", "--ring", "9000:mum"], ["--cell", "--ring", "soon"],
                     ["--voice", "nothing.wav"], ["--voice", "9000hz"], ["--microphone", str(self.dir / "flash.bin")]):
            with self.subTest(argv), contextlib.redirect_stderr(io.StringIO()) as err:
                with self.assertRaises(SystemExit) as stop:
                    self.parse(*argv)
                self.assertEqual(stop.exception.code, 2)
                self.assertIn("usage:", err.getvalue())

    def test_defaults_can_be_replaced(self):
        self.assertEqual(self.parse(max_blocks=7).max_blocks, 7)
        self.assertEqual(self.parse("--max-blocks=5", max_blocks=7).max_blocks, 5)


class SavedPhone(TempDir):
    def setUp(self):
        super().setUp()
        self.dump = self.dir / "flash.bin"
        self.dump.write_bytes(b"dump")
        self.state = self.dir / "state" / "flash.bin"

    def phone(self):
        return savedphone.SavedPhone(self.state, self.dump, log=lambda line: None)

    def test_round_trip(self):
        phone = self.phone()
        self.assertEqual(phone.load(), b"dump")
        phone.save(b"dump")
        self.assertFalse(self.state.exists(), "nothing changed, nothing to save")
        phone.save(b"changed")
        self.assertEqual(self.phone().load(), b"changed")

    def test_another_dumps_phone_is_kept(self):
        for tag, name in (("otherdump", "flash.bin.from-otherdum"), (None, "flash.bin.from-unknown")):
            with self.subTest(tag):
                self.state.parent.mkdir(exist_ok=True)
                self.state.write_bytes(b"precious")
                source = self.state.with_name("flash.bin.source")
                source.unlink(missing_ok=True)
                if tag:
                    source.write_text(tag + "\n")
                phone = self.phone()
                self.assertEqual(phone.load(), b"dump")
                self.assertEqual(self.state.read_bytes(), b"precious", "only a save moves it")
                phone.save(b"changed")
                aside = self.state.with_name(name)
                self.assertEqual(aside.read_bytes(), b"precious")
                self.assertEqual(self.phone().load(), b"changed")
                if tag:
                    self.assertEqual(aside.with_name(name + ".source").read_text(), tag + "\n")

    def test_kept_phones_are_not_overwritten(self):
        for data in (b"first", b"second"):
            self.state.parent.mkdir(exist_ok=True)
            self.state.write_bytes(data)
            self.state.with_name("flash.bin.source").unlink(missing_ok=True)
            phone = self.phone()
            phone.load()
            phone.save(b"changed")
        self.assertEqual(self.state.with_name("flash.bin.from-unknown").read_bytes(), b"first")
        self.assertEqual(self.state.with_name("flash.bin.from-unknown-2").read_bytes(), b"second")

    def test_interrupted_first_save(self):
        """The tag is written first, so a flash never lacks one."""
        phone = self.phone()
        phone.load()
        phone.beside(".tmp").mkdir(parents=True)      # makes writing the flash fail
        with self.assertRaises(OSError):
            phone.save(b"changed")
        self.assertEqual(phone.tag(), hashlib.sha256(b"dump").hexdigest())
        phone.beside(".tmp").rmdir()
        phone.save(b"changed")      # not taken for saved already
        self.assertEqual(self.phone().load(), b"changed")

    def test_keeping_a_phone_aside_can_be_retried(self):
        self.state.parent.mkdir()
        self.state.write_bytes(b"precious")
        self.state.with_name("flash.bin.source").write_text("otherdump\n")
        phone = self.phone()
        phone.load()
        blocked = self.state.with_name("flash.bin.from-otherdum.source")
        blocked.mkdir()         # makes writing the kept phone's tag fail
        with self.assertRaises(OSError):
            phone.save(b"changed")
        blocked.rmdir()
        phone.save(b"changed")
        self.assertEqual(self.state.with_name("flash.bin.from-otherdum").read_bytes(), b"precious")
        self.assertEqual(blocked.read_text(), "otherdump\n")
        self.assertEqual(self.phone().load(), b"changed")

    def test_failing_to_write_the_tag_leaves_the_old_one(self):
        self.state.parent.mkdir()
        tag = self.state.with_name("flash.bin.source")
        tag.write_text("otherdump\n")
        phone = self.phone()
        phone.load()
        write_text = Path.write_text

        def cut_off(path, text):
            write_text(path, text[:3])
            raise OSError("disk full")
        with mock.patch.object(Path, "write_text", cut_off), self.assertRaises(OSError):
            phone.save(b"changed")
        self.assertEqual(tag.read_text(), "otherdump\n")
        phone.save(b"changed")
        self.assertEqual(self.phone().load(), b"changed")

    def test_battery(self):
        phone = self.phone()
        self.assertIsNone(phone.battery())
        phone.save_battery(3777.4)
        self.assertEqual(phone.battery(), 3777)

    def test_no_state(self):
        phone = savedphone.SavedPhone(None, self.dump)
        phone.load()
        phone.save(b"changed")
        phone.save_battery(1)
        self.assertIsNone(phone.battery())


class Sound(TempDir):
    def vbc(self, route=audio.ROUTE_CODEC | sum(audio.ROUTE_DAC)):
        m = FakeMachine()
        m.regs |= {audio.OUT_AMPS: audio.OUT_DAC | audio.OUTPUTS[0][0], audio.OUT_MIX: audio.OUTPUTS[0][1]}
        m.regs |= {audio.ROUTE: route, audio.VBC_CTL: audio.VBC_ON | sum(audio.VBC_DMA), audio.AUD_CTL: sum(audio.AUD_DAC)}
        return m, audio.Vbc(m, self.dir / "audio.wav")

    def frames(self):
        with wave.open(str(self.dir / "audio.wav")) as w:
            return array("h", w.readframes(w.getnframes()))[0::2]

    def test_a_dac_that_is_off_is_silent(self):
        for on, wanted in ((0, [0, 0]), (1, [1000, 0]), (4, [0, 2000]), (5, [1000, 2000])):
            m, vbc = self.vbc()
            m.regs[audio.AUD_CTL] = on | 0xa        # the recording side's bits do nothing
            heard = []
            vbc.record = heard.append
            for ch, value in enumerate((1000, 2000)):
                vbc.push(ch, [value] * 160)
            m.nblocks = 5 * MS
            vbc.flush()
            self.assertEqual(list(array("h", heard[0]))[:2], wanted)

    def test_the_speech_of_a_call(self):
        """While the codec works for the DSP, it is what is heard, on both sides and at the DACs' rate; the state is that
        of a call (0x0407f7b2)."""
        m, vbc = self.vbc()
        m.regs |= {audio.ROUTE: 0x77c, audio.VBC_CTL: 0, audio.DAC_RATE: 0x81aa, audio.AUD_CTL: 0xf}
        vbc.hear([1000] * 160)
        self.assertEqual((vbc.is_dsps(), vbc.listens()), (False, False))
        m.regs[audio.ROUTE] = 0x778
        self.assertEqual((vbc.is_dsps(), vbc.listens()), (True, True))
        heard = []
        vbc.record = heard.append
        m.nblocks = 100 * MS
        vbc.flush()
        heard.clear()
        vbc.hear([2000] * 160)
        m.nblocks = 120 * MS
        vbc.flush()
        samples = array("h", heard[0])
        self.assertEqual((len(samples), samples[1000:1002].tolist()), (2 * 640, [2000, 2000]))      # 8 kHz as 32
        m.regs[audio.AUD_CTL] = 5
        self.assertFalse(vbc.listens())
        m.regs[audio.OUT_AMPS] = 0
        vbc.hear([2000] * 160)
        m.nblocks = 140 * MS
        vbc.flush()
        self.assertEqual(set(array("h", heard[1])[20:]), {0})

    def test_samples_and_gap(self):
        m, vbc = self.vbc()
        vbc.push(0, [1000] * 160)
        m.nblocks = 1000 * MS
        vbc.push(0, [2000] * 160)
        m.nblocks = 1010 * MS
        vbc.close()
        frames = self.frames()
        self.assertEqual(len(frames), 32000 + 320)
        self.assertEqual(list(frames[:161]), [1000] * 160 + [0])
        self.assertEqual(list(frames[31999:32161]), [0] + [2000] * 160 + [0])

    def test_only_an_output_that_is_on_sounds(self):
        m, vbc = self.vbc()
        self.assertTrue(vbc.audible())
        m.regs[audio.OUT_MIX] = 0
        self.assertFalse(vbc.audible())
        vbc.push(0, [1000] * 160)
        m.regs |= {audio.OUT_AMPS: audio.OUT_DAC | audio.EARPIECE_AMP, audio.OUT_MIX: audio.EARPIECE_MIX}
        vbc.push(0, [2000] * 160)
        m.regs[audio.OUT_GAIN] = audio.EARPIECE_MUTED
        vbc.push(0, [3000] * 160)
        m.regs[audio.OUT_AMPS] = audio.EARPIECE_AMP     # no channel of the DAC
        m.regs[audio.OUT_GAIN] = 0
        self.assertFalse(vbc.audible())
        m.nblocks = 15 * MS
        vbc.close()
        self.assertEqual(list(self.frames()), [0] * 160 + [2000] * 160 + [0] * 160)

    def test_long_silence_is_shortened_without_building_it(self):
        m, vbc = self.vbc()
        vbc.push(0, [1000] * 160)
        biggest = 0
        record = vbc.record

        def watch(data):
            nonlocal biggest
            biggest = max(biggest, len(data))
            record(data)
        vbc.record = watch
        m.nblocks = 12 * 3600 * 1000 * MS
        vbc.push(0, [2000] * 160)
        m.nblocks += 10 * MS
        vbc.close()
        self.assertEqual(len(self.frames()), 160 + audio.MAX_SILENCE_S * audio.OUT_RATE + 320)
        self.assertLessEqual(biggest, 4 * audio.OUT_RATE)
        self.assertEqual(self.frames()[-320], 2000)

    def test_file_size_limit(self):
        m, vbc = self.vbc()
        vbc.record(bytes(400))
        vbc.wav_bytes = audio.MAX_WAV_BYTES - 100
        vbc.record(bytes(400))
        vbc.push(0, [1] * 160)      # carries on
        vbc.close()
        self.assertEqual(len(self.frames()), 100)

    def test_silence_before_any_sound_is_not_written(self):
        m, vbc = self.vbc()
        m.nblocks = 12 * 3600 * 1000 * MS
        vbc.flush()
        vbc.close()
        self.assertFalse((self.dir / "audio.wav").exists())

    def test_codec_plays_only_its_owners_side(self):
        left, right = audio.ROUTE_DAC
        for route, wanted in ((audio.ROUTE_CODEC | left | right, (1000, 2000)), (left | right, (0, 0)),
                              (audio.ROUTE_CODEC | left, (1000, None)), (audio.ROUTE_CODEC | right, (None, 2000))):
            with self.subTest(hex(route)):
                m, vbc = self.vbc(route)
                heard = []
                vbc.record = heard.append
                for ch, value in enumerate((1000, 2000)):
                    vbc.on_fifo_write(ch, value)
                self.assertEqual([bool(end) for end in vbc.end], [value is not None for value in wanted])
                m.nblocks = MS
                vbc.flush()
                self.assertEqual(list(array("h", heard[0]))[:2], [value or 0 for value in wanted])

    def test_each_dac_has_its_own_request_line(self):
        """0x04079556: line 11's channel writes to 0x82003004, 10's to 0x82003000."""
        for line, target in ((10, 0x82003000), (11, 0x82003004)):
            with self.subTest(line):
                m, vbc = self.vbc()
                m.dma = dma.Dma(m)
                vbc.connect(m.dma)
                m.dma.feeds[line](bytes(320))
                self.assertEqual([bool(end) for end in vbc.end], [target == dac for dac in audio.VBC_DA])

    def test_dma_waits_until_the_dac_is_the_arms(self):
        m, vbc = self.vbc(audio.ROUTE_CODEC)
        m.uc = mock.Mock(**{"mem_read.side_effect": lambda at, size: bytes(size)})
        m.dma = dma.Dma(m)
        vbc.connect(m.dma)
        writes = m.dma.registers()[1] | vbc.registers()[1]

        def put(address, value):
            m.regs[address] = value
            writes[address](value)
        for ch, line in ((4, dma.PLAY_0), (5, dma.PLAY_1)):
            base = dma.CH_BASE + dma.CH_STRIDE * ch
            put(dma.ROUTES + 4 * line, ch + 1)
            put(base + dma.BLK, 320)
            put(base + dma.CFG, dma.CFG_EN)
        self.assertEqual((vbc.samples, m.events, m.notes), (0, [], []))
        put(base + dma.CFG, 0)              # one is stopped again
        for _ in range(2):                  # a second write doesn't start it again
            put(audio.ROUTE, audio.ROUTE_CODEC | sum(audio.ROUTE_DAC))
        self.assertEqual((vbc.samples, vbc.end[1], len(m.events)), (160, 0, 1))
        put(dma.CH_BASE + 4 * dma.CH_STRIDE + dma.CFG, 0)   # and the other while it plays
        m.pass_ms(20)
        self.assertEqual(m.dma.read_intc(4), 0)

    def test_dma_waits_until_the_fifo_asks(self):
        m, vbc = self.vbc()
        m.dma = dma.Dma(m)
        vbc.connect(m.dma)
        write = vbc.registers()[1][0x82003018]
        for value, asks in ((0xe000, [True, True]), (0xa000, [True, False]), (0xc000, [False, True]),
                            (0x8000, [False, False])):
            m.regs[0x82003018] = value
            write(value)
            self.assertEqual([m.dma.lines[line] for line in audio.DAC_LINES], asks)

    def test_nothing_is_heard_while_the_codec_is_off(self):
        m, vbc = self.vbc()
        m.regs[0x82003018] &= ~(1 << 15)
        self.assertFalse(vbc.audible())

    def test_rate_of_the_dac(self):
        m, vbc = self.vbc()
        self.assertEqual(vbc.rate(), 32000)     # the firmware hasn't set one yet
        for code, rate in enumerate((96000, 48000, 44100, 32000, 24000, 22050, 16000, 12000, 11025, 9600, 8000)):
            m.regs[0x8a00200c] = 0xc1a0 | code
            self.assertEqual(vbc.rate(), rate)

    def test_another_rate_is_recorded_at_the_same_pitch_and_length(self):
        for code, rate in ((1, 48000), (3, 32000), (5, 22050), (10, 8000)):
            with self.subTest(rate):
                m, vbc = self.vbc()
                m.regs[0x8a00200c] = code
                tone = [round(8000 * math.sin(2 * math.pi * 500 * n / rate)) for n in range(rate // 160 * 160)]
                for at in range(0, len(tone), 160):
                    due = vbc.push(0, tone[at:at + 160])
                # the last block is through 160 samples before the end
                self.assertAlmostEqual(due / MS, 1000 * (len(tone) - 160) / rate, delta=0.1)
                m.nblocks = 1000 * MS
                vbc.close()
                frames = self.frames()
                played = len(tone) * 32000 // rate
                wanted = [8000 * math.sin(2 * math.pi * 500 * (n / 32000 - (rate != 32000) / rate)) for n in range(played)]
                self.assertLess(max(abs(a - b) for a, b in zip(frames[8:played - 8], wanted[8:])), 200)

    def test_size_of_a_request(self):
        m, vbc = self.vbc()
        m.regs[0x82003010] = 0x4f9f         # 80 samples for playing
        self.assertEqual(vbc.push(0, [0] * 160), 80 * 1000 * MS // 32000)


class DmaController(MachineCase):
    """Transfers of our own, set up as the firmware's driver does it, through
    the bus of a machine that doesn't run."""
    FROM, TO, NODES = 0x04001000, 0x04002000, 0x04003000
    OUT, IN = 0x8f000000, 0x8f000002        # the PCM port's, which no model has
    BYTES, HALVES, WORDS = ((n << 30 | n << 28) for n in range(3))
    TO_DEVICE, FROM_DEVICE = dma.FIXED | dma.FIXED_DST, dma.FIXED
    ALL = 1 << 24           # what a request moves
    DATA = bytes(range(1, 65))

    def setUp(self):
        super().setUp()
        self.m = self.machine([0])
        self.m.uc.mem_write(self.FROM, self.DATA)

    def write(self, address, value, size=4):
        self.m.uc.mem_write(address, value.to_bytes(size, "little"))

    def read(self, address, size=4):
        return int.from_bytes(self.m.uc.mem_read(address, size), "little")

    def at(self, ch, off):
        return dma.CH_BASE + ch * dma.CH_STRIDE + off

    def set_up(self, ch, source, target, frag, size, line=None):
        if line is not None:
            self.write(dma.ROUTES + 4 * line, ch + 1)
        for off, value in ((dma.SRC, source), (dma.DST, target), (dma.FRAG, frag), (dma.BLK, size),
                           (dma.CFG, dma.CFG_EN)):
            self.write(self.at(ch, off), value)

    def pass_blocks(self, n=1):
        for _ in range(n):
            self.m.nblocks += 1
            self.m.run_events()

    def moved(self, size=64):
        return bytes(self.m.uc.mem_read(self.TO, size))

    def test_memory_to_memory_by_software(self):
        self.write(self.at(0, dma.INTC), dma.INT_BLK)
        self.set_up(0, self.FROM, self.TO, self.WORDS | 16, 40)
        self.pass_blocks(3)
        self.assertEqual(self.moved(), bytes(64))       # nothing has asked
        for done, wanted, left, status in ((16, 16, 24, 0), (32, 32, 8, 0), (40, 40, 0, 1)):
            with self.subTest(done):
                self.write(self.at(0, dma.REQ), dma.REQ_NOW)
                self.pass_blocks(3)
                self.assertEqual(self.moved(), self.DATA[:wanted] + bytes(64 - wanted))
                self.assertEqual((self.read(self.at(0, dma.BLK)), self.read(dma.DMA_INT_STS)), (left, status))
        self.assertEqual(self.read(self.at(0, dma.CFG)) & dma.CFG_EN, 0)
        self.assertTrue(self.m.intc.raw[0] >> dma.IRQ_LINE & 1)
        self.write(self.at(0, dma.INTC), dma.INT_ALL << dma.INT_CLR_SHIFT | dma.INT_BLK)
        self.assertEqual((self.read(self.at(0, dma.INTC)), self.read(dma.DMA_INT_STS)), (dma.INT_BLK, 0))
        self.assertFalse(self.m.intc.raw[0] >> dma.IRQ_LINE & 1)

    def test_one_request_for_all(self):
        self.set_up(0, self.FROM, self.TO, self.WORDS | self.ALL | 4, 64)
        self.write(self.at(0, dma.REQ), dma.REQ_NOW)
        self.pass_blocks()
        self.assertEqual(self.moved(), self.DATA)

    def test_the_end_shows_with_its_interrupts_off(self):
        """The SPI's driver waits for bit 10 so."""
        self.set_up(0, self.FROM, self.TO, self.WORDS | self.ALL, 8)
        self.write(self.at(0, dma.REQ), dma.REQ_NOW)
        self.assertEqual(self.read(self.at(0, dma.INTC)), 0)
        self.pass_blocks()
        self.assertEqual(self.read(self.at(0, dma.INTC)), 7 << dma.INT_RAW_SHIFT)
        self.assertEqual(self.read(dma.DMA_INT_STS), 0)

    def test_a_device_asks_for_each_fragment(self):
        got, room = [], 3

        def take(word):
            got.append(word & 0xffff)
            self.m.dma.request(dma.PCM_SEND, len(got) % room)     # its FIFO is full
        self.m.write_handlers[self.OUT] = take
        self.set_up(1, self.FROM, self.OUT, self.HALVES | self.TO_DEVICE | 2, 12, dma.PCM_SEND)
        self.pass_blocks(3)
        self.assertEqual(got, [])
        words = list(struct.unpack("<6H", self.DATA[:12]))
        for wanted in (3, 6):
            self.m.dma.request(dma.PCM_SEND, True)
            self.pass_blocks(9)
            self.assertEqual((got, self.read(self.at(1, dma.BLK))), (words[:wanted], 12 - 2 * wanted))
        self.assertEqual(self.read(self.at(1, dma.CFG)) & dma.CFG_EN, 0)

    def test_from_a_device(self):
        values = iter(range(0x11, 0x20))
        self.m.read_handlers[self.IN & ~3] = lambda: next(values) << 16
        self.set_up(1, self.IN, self.TO, self.BYTES | self.FROM_DEVICE | 1, 5, dma.PCM_RECEIVE)
        self.m.dma.request(dma.PCM_RECEIVE, True)
        self.pass_blocks(2)
        self.assertEqual((self.moved(6), self.read(self.at(1, dma.BLK))), (b"\x11\x12" + bytes(4), 3))
        self.pass_blocks(9)
        self.assertEqual(self.moved(6), b"\x11\x12\x13\x14\x15\0")

    def test_a_device_that_takes_all_gets_it_as_the_channel_reads_it(self):
        got = []
        self.m.dma.feeds[dma.PCM_SEND] = lambda data: got.append(data) or self.m.nblocks + 3
        self.m.dma.request(dma.PCM_SEND, True)
        swapped = self.HALVES | self.TO_DEVICE | dma.A_FRAGMENT << 24 | 2 << 26 | 2
        fixed = self.HALVES | self.FROM_DEVICE | 2
        for frag, wanted in ((swapped, b"\2\1\4\3"), (fixed, b"\1\2\1\2")):
            with self.subTest(hex(frag)):
                self.set_up(1, self.FROM, self.OUT, frag, 4, dma.PCM_SEND)
                self.assertEqual(got.pop(), wanted)
                self.pass_blocks(2)
                self.assertTrue(self.read(self.at(1, dma.CFG)) & dma.CFG_EN)
                self.pass_blocks()
                self.assertFalse(self.read(self.at(1, dma.CFG)) & dma.CFG_EN)

    def test_pause_and_go_on(self):
        self.set_up(1, self.FROM, self.TO, self.BYTES | 1, 8, dma.PCM_SEND)
        self.m.dma.request(dma.PCM_SEND, True)
        self.pass_blocks(2)
        self.write(self.at(1, dma.PAUSE), dma.PAUSE_REQ)        # as 0x0001d7ac stops one
        self.assertTrue(self.read(self.at(1, dma.PAUSE)) & dma.PAUSE_DONE)
        self.pass_blocks(2)
        self.write(self.at(1, dma.CFG), 0)
        self.write(self.at(1, dma.PAUSE), 0)
        self.pass_blocks(2)
        self.assertEqual((self.moved(8), self.read(self.at(1, dma.BLK))), (b"\1\2" + bytes(6), 6))
        self.write(self.at(1, dma.CFG), dma.CFG_EN)
        self.pass_blocks(9)
        self.assertEqual(self.moved(8), self.DATA[:8])

    def test_a_channel_that_is_given_back_does_nothing_more(self):
        self.set_up(1, self.FROM, self.TO, self.BYTES | 1, 8, dma.PCM_SEND)
        self.m.dma.request(dma.PCM_SEND, True)
        self.pass_blocks(2)
        for off in range(0, 0x20, 4):       # 0x0001d6aa
            self.write(self.at(1, off), 0)
        self.pass_blocks(4)
        self.assertEqual((self.moved(8), self.m.dma.event[1]), (b"\1\2" + bytes(6), None))

    def test_byte_order(self):
        for order, wanted in ((0, b"\1\2\3\4"), (1, b"\4\3\2\1"), (2, b"\2\1\4\3"), (3, b"\3\4\1\2")):
            with self.subTest(order):
                self.set_up(0, self.FROM, self.TO, self.WORDS | self.ALL | order << 26, 4)
                self.write(self.at(0, dma.REQ), dma.REQ_NOW)
                self.pass_blocks()
                self.assertEqual(self.moved(4), wanted)
        self.assertEqual(dma.reorder(b"\1\2", 2), b"\2\1")

    def test_spi0_takes_what_it_is_sent(self):
        got = []
        self.m.write_handlers[self.OUT] = lambda word: got.append(word & 0xff)
        self.set_up(1, self.FROM, self.OUT, self.BYTES | self.TO_DEVICE | 4, 10, dma.SPI0_SEND)
        self.pass_blocks(3)
        self.assertEqual(bytes(got), self.DATA[:10])

    def test_a_uart_asks_when_its_fifo_is_empty(self):
        """As 0x000205e4 has the log sent: the most that fits, again and again."""
        port, sent = self.m.uarts.ports[1], []
        port.sent = lambda byte: sent.append(byte)
        for off, value in ((uart.FRAME, 0x1c), (uart.DIVIDER, 226)):
            self.write(port.base + off, value)
        data = bytes(n * 7 & 0xff for n in range(300))
        self.m.uc.mem_write(self.FROM, data)
        self.set_up(1, self.FROM, port.base, self.BYTES | self.TO_DEVICE | uart.FIFO_BYTES, 300, dma.UART1_SEND)
        self.pass_blocks(3)
        self.assertEqual(sent, [])                      # the port doesn't use the DMA
        self.write(port.base + uart.CONTROL, uart.BY_DMA)
        for wanted in (128, 256, 300):
            self.pass_blocks(2)
            self.assertEqual(bytes(sent), data[:wanted])
            self.pass_blocks(127 * port.byte_time)
            self.assertEqual(len(sent), wanted)         # it has no room for as many yet
            self.pass_blocks(port.byte_time)
        self.assertEqual(self.read(self.at(1, dma.CFG)) & dma.CFG_EN, 0)

    def node(self, n, source, target, size, last=False):
        """A transfer of a list: memory to memory, in halves, 4 bytes a fragment."""
        words = (source, target, dma.LIST_END * last | 1 << 26 | 1 << 24 | self.amount << 20 | 4, size, size,
                 2 << 16 | 2, 0, 0, self.NODES + 0x40 * (n + 1), 0, 0, 0)
        self.m.uc.mem_write(self.NODES + 0x40 * n, struct.pack("<12I", *words))

    def start_list(self, ch=18):
        """As the image rotator's driver does (0x00022b0a)."""
        self.write(dma.ROUTES + 4 * dma.ROTATOR, ch + 1)
        for off, value in ((dma.INTC, dma.INT_LIST), (dma.LIST, self.NODES), (dma.CFG, dma.CFG_LIST | dma.CFG_EN)):
            self.write(self.at(ch, off), value)
        self.pass_blocks()

    def test_list(self):
        for self.amount, needed in ((dma.THE_LIST, 1), (dma.ALL, 2), (dma.A_BLOCK, 2), (dma.A_FRAGMENT, 5)):
            with self.subTest(self.amount):
                self.m.uc.mem_write(self.TO, bytes(64))
                self.node(0, self.FROM + 32, self.TO, 8)
                self.node(1, self.FROM, self.TO + 8, 12, last=True)
                self.start_list()
                self.m.dma.request(dma.ROTATOR, False)
                for n in range(needed):
                    self.assertEqual(self.read(dma.DMA_INT_STS), 0)
                    self.m.dma.request(dma.ROTATOR, True)
                    self.m.dma.request(dma.ROTATOR, False)
                    self.pass_blocks()
                self.assertEqual(self.moved(24), self.DATA[32:40] + self.DATA[:12] + bytes(4))
                self.assertEqual(self.read(dma.DMA_INT_STS), 1 << 18)
                self.assertEqual(self.read(self.at(18, dma.CFG)), dma.CFG_LIST)
                self.write(self.at(18, dma.INTC), dma.INT_ALL << dma.INT_CLR_SHIFT)

    def test_a_list_that_a_device_writes(self):
        """The rotator's stands in its own registers."""
        self.amount = dma.THE_LIST
        self.node(0, self.FROM, self.TO, 8, last=True)
        words = struct.unpack("<12I", self.m.uc.mem_read(self.NODES, 48))
        self.NODES = 0x98000420
        for n, word in enumerate(words):
            self.m.read_handlers[self.NODES + 4 * n] = lambda word=word: word
        self.start_list()
        self.m.dma.request(dma.ROTATOR, True)
        self.pass_blocks()
        self.assertEqual(self.moved(8), self.DATA[:8])

    def test_a_standard_channel_has_no_list(self):
        self.start_list(ch=3)
        self.m.dma.request(dma.ROTATOR, True)
        self.pass_blocks(3)
        self.assertEqual(self.read(self.at(3, dma.CFG)) & dma.CFG_EN, 0)

    def test_steps_of_a_full_channel(self):
        ch = 20
        for off, value in ((dma.SRC, self.FROM + 7), (dma.DST, self.TO), (dma.FRAG, dma.ALL << 20 | 1), (dma.BLK, 4),
                           (dma.TOTAL, 4), (dma.STEP, 3 << 16 | 0x8000 | 2), (dma.CFG, dma.CFG_EN),
                           (dma.REQ, dma.REQ_NOW)):
            self.write(self.at(ch, off), value)
        self.pass_blocks()
        self.assertEqual(self.moved(12), b"\x08\0\0\x06\0\0\x04\0\0\x02\0\0")

    def test_what_no_model_answers_is_noted(self):
        self.set_up(0, self.FROM, self.OUT, self.BYTES | 1, 4)
        self.set_up(1, self.FROM, self.OUT, self.BYTES | 1, 4, dma.PCM_SEND)
        self.set_up(2, 0xf0000000, self.TO, self.BYTES | self.ALL, 4, dma.SPI0_SEND)
        self.pass_blocks()
        for ch, wanted in ((0, "no line tied"), (1, "request line 4"), (2, "f0000000")):
            self.assertTrue(any(f"DMA channel {ch} " in note and wanted in note for note in self.m.unmodelled_seen), wanted)


class ImageRotator(MachineCase):
    """Pictures of our own, turned as the firmware's driver has it done
    (0x080848ee), by the rotator and the DMA controller of a machine that
    doesn't run."""
    FROM, TO, CHANNEL = 0x04010000, 0x04020000, 18
    # by angle: how a list of lines looks afterwards
    TURNED = {rotator.RIGHT: lambda rows: [list(row) for row in zip(*rows[::-1])],
              rotator.LEFT: lambda rows: [list(row) for row in zip(*rows)][::-1],
              rotator.HALF: lambda rows: [row[::-1] for row in rows[::-1]],
              rotator.MIRROR: lambda rows: [row[::-1] for row in rows]}

    def setUp(self):
        super().setUp()
        self.m = self.machine([0])
        self.random = random.Random(167)

    def write(self, address, value):
        self.m.uc.mem_write(address, value.to_bytes(4, "little"))

    def read(self, address):
        return int.from_bytes(self.m.uc.mem_read(address, 4), "little")

    def channel(self, off):
        return dma.CH_BASE + self.CHANNEL * dma.CH_STRIDE + off

    def picture(self, width, height, dot):
        rows = [[self.random.randbytes(dot) for _ in range(width)] for _ in range(height)]
        self.m.uc.mem_write(self.FROM, self.flat(rows))
        return rows

    def flat(self, rows):
        return b"".join(b"".join(row) for row in rows)

    def link(self):
        """0x00022b0a and 0x00022ad4."""
        self.write(0x20501040, rotator.RESET)
        self.write(0x20502040, rotator.RESET)
        self.write(self.channel(dma.INTC), dma.INT_LIST | dma.INT_ALL << dma.INT_CLR_SHIFT)
        self.write(self.channel(dma.LIST), 0x98000420)
        self.write(dma.ROUTES + 4 * dma.ROTATOR, self.CHANNEL + 1)
        self.write(self.channel(dma.CFG), dma.CFG_LIST | dma.CFG_EN)

    def start(self, width, height, form, angle, pairs=0, line=None, x=0, y=0):
        """0x080848b8: one register after the other, some in two steps."""
        self.write(0x98000400, self.FROM)
        self.write(0x98000404, self.TO)
        self.write(0x98000408, width << 12 | height)
        self.write(0x98000410, line or width)
        self.write(0x98000414, y << 12 | x)
        self.write(0x98000408, self.read(0x98000408) | form << 24)
        for bits in (angle << 1, pairs, 1 << 3):
            self.write(0x9800040c, self.read(0x9800040c) | bits)

    def pass_blocks(self, n=3):
        for _ in range(n):
            self.m.nblocks += 1
            self.m.run_events()

    def ended(self):
        return self.read(dma.DMA_INT_STS) == 1 << self.CHANNEL

    def turned(self, size):
        """What is at the target, with some of what is behind it."""
        return bytes(self.m.uc.mem_read(self.TO, size + 8))

    def test_formats_and_angles(self):
        for form, angle in ((form, angle) for form in range(3) for angle in range(4)):
            with self.subTest(form=form, angle=angle):
                self.m.uc.mem_write(self.TO, b"\xa5" * 0x1000)
                rows = self.picture(12, 7, 1 << form)
                self.link()
                self.start(12, 7, form, angle)
                self.pass_blocks()
                self.assertTrue(self.ended())
                self.assertEqual(self.turned(84 << form), self.flat(self.TURNED[angle](rows)) + b"\xa5" * 8)

    def test_a_part_of_a_picture(self):
        rows = self.picture(16, 12, 2)
        part = [row[3:3 + 8] for row in rows[5:5 + 6]]
        for angle, turn in self.TURNED.items():
            with self.subTest(angle):
                self.link()
                self.start(8, 6, 1, angle, line=16, x=3, y=5)
                self.pass_blocks()
                self.assertEqual(self.turned(96)[:96], self.flat(turn(part)))

    def test_the_colour_of_422(self):
        """As 0x08084ae4 has it: half the height in the register, all lines in memory."""
        rows = self.picture(6, 8, 2)
        for angle in (rotator.RIGHT, rotator.LEFT):
            with self.subTest(angle):
                self.m.uc.mem_write(self.TO, b"\xa5" * 0x200)
                self.link()
                self.start(6, 4, 1, angle, pairs=1)
                self.pass_blocks()
                wanted = [row for row in self.TURNED[angle](rows[::2]) for _ in range(2)]
                self.assertEqual(self.turned(96), self.flat(wanted) + b"\xa5" * 8)

    def test_nothing_moves_before_the_start(self):
        """The driver sets the function for the end after it has the channel on
        (0x00022ad4): an interrupt before that is an assertion. The bits that the
        last picture left have to be gone, too."""
        for _ in range(2):
            self.picture(4, 4, 2)
            self.m.uc.mem_write(self.TO, bytes(64))
            self.link()
            self.pass_blocks()
            self.assertEqual([self.read(rotator.BASE + off) for off in range(0, 0x18, 4)], [0] * 6)
            self.write(0x9800040c, rotator.LEFT << 1)
            self.pass_blocks()
            self.assertFalse(self.ended())
            self.assertEqual(self.turned(24), bytes(32))
            self.start(4, 4, 1, rotator.LEFT)
            self.pass_blocks()
            self.assertTrue(self.ended())
            self.assertEqual(self.read(self.channel(dma.CFG)) & dma.CFG_EN, 0)
            self.assertFalse(self.m.dma.lines[dma.ROTATOR])

    def test_a_reset_forgets_the_picture(self):
        self.picture(4, 4, 2)
        self.start(4, 4, 1, rotator.HALF)       # with no channel to take it
        self.assertTrue(self.m.dma.lines[dma.ROTATOR])
        self.write(0x20501040, 1 << 3)          # another block's
        self.assertTrue(self.m.dma.lines[dma.ROTATOR])
        self.link()
        self.pass_blocks()
        self.assertFalse(self.ended())
        self.assertFalse(self.m.dma.lines[dma.ROTATOR])

    def test_what_is_not_known_is_noted(self):
        for n, (width, height, form, angle, pairs) in enumerate((
                (4, 4, 3, 0, 0), (0, 4, 1, 0, 0), (4, 0, 1, 0, 0), (4, 4, 1, rotator.HALF, 1), (4, 4, 1, rotator.MIRROR, 1))):
            with self.subTest(n):
                self.link()
                self.start(width, height, form, angle, pairs)
                self.pass_blocks()
                self.assertFalse(self.ended())
                self.assertEqual(sum("image rotator" in what for what in self.m.unmodelled_seen), n + 1)

    def test_the_largest_picture_fits_the_steps(self):
        side, dot = 4095, 4
        last_line, last_dot = 4094 * side * dot, 4094 * dot
        for angle, first, end in ((rotator.RIGHT, last_line, 0), (rotator.LEFT, last_dot, last_line + last_dot),
                                  (rotator.HALF, last_line + last_dot, last_line), (rotator.MIRROR, last_dot, 0)):
            with self.subTest(angle):
                found = rotator.transfers(0, self.TO, side << 12 | side | 2 << 24, angle << 1, side, 0)
                source, _, _, length, _, steps, *_ = found[0]
                self.assertEqual((source, source + dma.signed(steps & 0xffff) * 4094), (first, end))
                self.assertEqual((len(found), length, dma.signed(steps >> 16)), (side, side * dot, dot))
        self.assertIsNone(rotator.transfers(0, self.TO, 4 << 12 | 4 | 2 << 24, 0, 0x2000, 0))


class FmTuner(TempDir):
    """tuner.py, driven as the firmware's driver does it."""

    def setUp(self):
        super().setUp()
        self.m, self.lines = FakeMachine(), []
        self.m.eic = mock.Mock(headset=True)
        self.m.vbc = mock.Mock(play_radio=mock.Mock(return_value=False))
        self.tuner = tuner.Tuner(self.m, log=self.lines.append)
        self.reads, self.writes = self.tuner.registers()
        self.write(tuner.CLOCK, tuner.CLOCK_ON)
        self.write(tuner.BAND, 87500)
        self.write(tuner.SPACE, 100 << 24 | 108000)
        self.write(tuner.ANALOG, tuner.SUPPLY << 16 | 0x5000)

    def write(self, address, value):
        self.m.regs[address] = value
        if address in self.writes:
            self.writes[address](value)

    def read(self, address):
        return self.reads[address]() if address in self.reads else self.m.regs.get(address, 0)

    def start(self, mode, khz, up=True):
        """0x040178d6 and 0x04017a4a, up to their wait."""
        self.write(tuner.RUN, 0)
        self.write(tuner.CONTROL, tuner.UP if up else 0)
        self.write(tuner.MODE, mode)
        self.write(tuner.CHANNEL, 0x80 << 20 | khz)
        self.write(tuner.INT_ON, 1)
        self.write(tuner.RUN, tuner.RUNS)

    def result(self):
        """Lets it end: (kHz, whether there is a station, dBm, how far off)."""
        self.assertFalse(self.m.lines.get(44))
        self.m.pass_ms(2000)
        self.assertEqual((self.read(tuner.INT), self.m.lines[44]), (1, True))
        self.write(tuner.INT_ON, 0)             # as 0x04017540
        self.assertFalse(self.m.lines[44])
        self.write(tuner.INT_CLEAR, 1)
        self.assertEqual(self.read(tuner.INT), 0)
        return (self.read(tuner.FREQUENCY), not self.read(tuner.STRENGTH) & 1 << 16, self.read(tuner.POWER) - 0x200,
                self.read(tuner.OFFSET))

    def test_tunes(self):
        for station in tuner.STATIONS:
            self.start(2, station.khz)
            self.assertEqual(self.result(), (station.khz, True, station.dbm, 0))
            self.start(2, station.khz + 100)
            self.assertEqual(self.result(), (station.khz + 100, False, tuner.NOISE_DBM, tuner.FAR_OFF))

    def test_searches_all_round_the_band(self):
        there = [station.khz for station in tuner.STATIONS]
        for up, wanted in ((True, [*there, there[0]]), (False, [*reversed(there), there[-1]])):
            khz, found = 87400 if up else 108100, []
            for _ in wanted:
                self.start(1, khz + (100 if up else -100), up)
                khz, station, *_ = self.result()
                self.assertTrue(station)
                found.append(khz)
            self.assertEqual(found, wanted)

    def test_counts_the_channels(self):
        self.start(1, 87500)
        self.m.pass_ms(16 * tuner.CHANNEL_MS - 1)
        self.assertEqual(self.read(tuner.INT), 0)
        self.m.pass_ms(1)
        self.assertEqual((self.read(tuner.INT), self.read(tuner.SEARCHED)), (1, 17))        # 87.5 to 89.1 MHz

    def test_finds_nothing(self):
        """Then it has been round the band once, and is where it came from."""
        with mock.patch.object(tuner, "STATIONS", ()):
            for khz, up, end in ((95000, True, 94900), (95000, False, 95100), (87500, True, 108000), (108100, True, 108000)):
                self.start(1, khz, up)
                self.assertEqual(self.result()[:2], (end, False))
                self.assertEqual(self.read(tuner.SEARCHED), 206)

    def test_a_band_that_makes_no_sense_is_said(self):
        self.write(tuner.SPACE, 108000)
        self.start(1, 90000)
        self.assertEqual(self.result()[:2], (90000, False))
        self.assertEqual(len(self.m.notes), 1)

    def test_the_cord_is_the_antenna(self):
        self.m.eic.headset = False
        self.start(1, 87500)
        self.assertEqual(self.result()[:3], (93000, True, -78))
        self.start(1, 93100)
        self.assertEqual(self.result()[:2], (93000, True))

    def test_stopped_before_it_is_done(self):
        for stop in (lambda: self.write(tuner.RUN, 0), lambda: self.write(tuner.CONTROL, tuner.RESET), self.tuner.reset):
            self.start(1, 87500)
            self.m.pass_ms(1)
            stop()
            self.m.pass_ms(2000)
            self.assertEqual((self.read(tuner.INT), self.m.events), (0, []))

    def test_reset(self):
        self.start(2, 93000)
        self.m.pass_ms(100)
        self.write(tuner.ANALOG, 0x10 << 16 | 0x155)
        self.write(tuner.CONTROL, tuner.RESET)
        self.assertEqual([self.read(a) for a in (tuner.RUN, tuner.INT_ON, tuner.INT, tuner.FREQUENCY)], [0] * 4)
        self.assertFalse(self.m.lines[44])
        self.write(tuner.ANALOG, tuner.ANALOG_READ | 0x10 << 16)
        self.assertEqual(self.read(tuner.ANALOG), 0x155)        # what the calibration found stays

    def analog(self, number, value=None):
        if value is not None:
            self.write(tuner.ANALOG, number << 16 | value)
        self.write(tuner.ANALOG, 1 << 31 | number << 16)
        return self.read(tuner.ANALOG) & 0xffff

    def test_analog_registers(self):
        self.assertEqual(self.analog(0x41, 0x8020), 0x8020)
        self.assertEqual(self.analog(0x37, 0x5540), 0x5540)
        self.assertEqual((self.analog(0x41), self.analog(0x42)), (0x8020, 0))

    def test_filter_calibration(self):
        """0x04018618."""
        def measure(on, setting):
            self.write(tuner.FILTER, 0x6400 if on else 0)
            self.analog(0x1e, setting << 2)
            self.write(tuner.MEASURE, 0)
            self.assertFalse(self.read(tuner.GAIN_RESULT) >> 28 & 1)
            self.write(tuner.MEASURE, 0x31)
            self.assertTrue(self.read(tuner.GAIN_RESULT) >> 28 & 1)
            return self.read(tuner.FILTER_RESULT) & 0xff
        setting = 0x20
        wanted = measure(True, setting) - 8
        for step in 16, 8, 4, 2, 1:
            found = measure(False, setting)
            setting += step * ((found > wanted) - (found < wanted))
        self.assertEqual(measure(False, setting), wanted)

    def test_gain_calibration(self):
        """Each path jumps past 0x800 at a setting of its own: 0x04018894."""
        for shift, half, below, above in ((9, 0, 5, 6), (2, 12, 0x44, 0x43)):
            for setting, high in ((below, False), (above, True)):
                self.analog(0x10, setting << shift)
                self.write(tuner.MEASURE, 0x101)
                result = self.read(tuner.GAIN_RESULT)
                self.assertTrue(result >> 24 & 1)
                self.assertEqual((result >> half & 0xfff) >= 0x800, high)

    def test_image_calibration(self):
        """Two paths that are alike, in the four numbers that 0x0401903a gets."""
        self.write(tuner.IMAGE_START, 0)
        self.assertFalse(self.read(tuner.IMAGE_DONE) >> 16 & 1)
        self.write(tuner.IMAGE_START, 1 << 31)
        self.assertTrue(self.read(tuner.IMAGE_DONE) >> 16 & 1)
        self.assertEqual((self.read(tuner.TONE), self.read(tuner.IMAGE)), (0x2000, 0))

    def test_plays_while_it_is_let(self):
        vbc = self.m.vbc = audio.Vbc(self.m, self.dir / "audio.wav")
        self.m.regs |= {audio.OUT_AMPS: audio.OUT_DAC | audio.OUTPUTS[1][0], audio.OUT_MIX: audio.OUTPUTS[1][1],
                        audio.ROUTE: audio.ROUTE_CODEC, audio.VBC_CTL: audio.VBC_ON, audio.AUD_CTL: sum(audio.AUD_DAC),
                        audio.VBC_RADIO: 1, audio.VBC_INPUTS: 1 | 1 << 2}
        heard = bytearray()
        vbc.record = heard.extend

        def loudest(ms=100):
            self.m.pass_ms(50)                  # what was queued before
            vbc.flush()
            heard.clear()
            self.m.pass_ms(ms)
            vbc.flush()
            return max(map(abs, array("h", heard)), default=0)
        self.start(2, 93000)
        self.assertGreater(loudest(), 1000)
        left, right = array("h", heard)[::2], array("h", heard)[1::2]
        self.assertEqual((left, len(left)), (right, 3200))
        self.assertAlmostEqual(sum(a < 0 <= b for a, b in zip(left, left[1:])), 44, delta=1)     # 440 Hz
        self.assertLess(max(abs(a - 2 * b + c) for a, b, c in zip(left, left[1:], left[2:])), 100, "a click")
        self.assertEqual(self.lines, ["radio plays 93.0 MHz"])
        for register, off in ((tuner.SOUND, tuner.SILENT), (audio.VBC_RADIO, 0), (audio.VBC_INPUTS, 0), (audio.OUT_AMPS, 0),
                              (audio.AUD_CTL, 0)):
            with self.subTest(hex(register)):
                before = self.m.regs.get(register, 0)
                self.m.regs[register] = off
                self.assertEqual(loudest(), 0)
                self.m.regs[register] = before
                self.assertGreater(loudest(), 1000)
        self.start(2, 93100)
        self.assertEqual(loudest(), 0)
        self.start(2, 89100)
        self.assertGreater(loudest(), 1000)
        self.m.eic.headset = False              # pulled out: now it is too weak
        self.assertEqual((loudest(), self.read(tuner.POWER) - 0x200), (0, tuner.NOISE_DBM))
        for off in (lambda: self.write(tuner.CLOCK, 0), lambda: self.write(tuner.ANALOG, tuner.SUPPLY << 16)):
            self.write(tuner.CLOCK, tuner.CLOCK_ON)
            self.start(2, 93000)
            self.assertGreater(loudest(), 1000)
            off()
            self.assertEqual((loudest(), self.m.events), (0, []))


class SoundCodec(unittest.TestCase):
    def setUp(self):
        self.m, self.lines = FakeMachine(), []
        self.codec = codec.Codec(self.m, log=self.lines.append)
        for stage in range(7):
            self.write(0x82003100 + 0x1c * stage, 0x1000)
        for stage in range(6):
            self.biquad(stage, 0x4000, 0, 0, 0, 0)

    def write(self, addr, value):
        self.m.regs[addr] = value
        self.codec.registers()[1][addr](value)

    def biquad(self, stage, b0, b1, b2, a1, a2):
        """As 0x0403d248 writes it."""
        base = 0x82003104 + 0x1c * stage
        for offset, value in ((0, b0), (8, b1), (16, b2), (4, 0x4000), (12, a1), (20, a2)):
            self.write(base + offset, value & 0xffffffff)

    def test_only_the_filters_that_are_on(self):
        self.write(0x82003100, 0)
        self.assertEqual(self.codec.play(0, [100, -100]), [100, -100])
        self.write(0x82003048, 1 << 10)
        self.assertEqual(self.codec.play(0, [100, -100]), [0, 0])

    def test_gains_multiply(self):
        self.write(0x82003048, 1 << 10)
        self.write(0x82003100, 0x2000)
        self.write(0x82003138, 0x0800)
        self.write(0x820031a8, 0x3000)
        self.assertEqual(self.codec.play(0, [100, -7]), [300, -21])
        self.assertEqual(self.codec.play(1, [20000, -20000]), [0x7fff, -0x8000])

    def test_biquad(self):
        self.write(0x82003048, 1 << 10)
        self.biquad(0, 0x4000, 0x2000, 0x1000, 0, 0)
        self.biquad(5, 0x4000, 0, 0, 0x2000, -0x1000)
        x, y = [1000, 0, 0, 0, 0, 0], []
        for n in range(6):
            v = [1000, 500, 250, 0, 0, 0][n]
            y.append(v + (y[-1] / 2 if n else 0) - (y[-2] / 4 if n > 1 else 0))
        # in two pieces, and each DAC remembers its own
        self.assertEqual(self.codec.play(0, x[:2]) + self.codec.play(1, [0, 0]) + self.codec.play(0, x[2:]),
                         [round(y[0]), round(y[1]), 0, 0, *map(round, y[2:])])

    def test_clearing_what_the_filters_remember(self):
        self.write(0x82003048, 1 << 10)
        self.biquad(0, 0x4000, 0, 0, 0x3f00, 0)
        self.assertTrue(any(self.codec.play(0, [1000]) and self.codec.play(0, [0, 0])))
        self.write(0x82003048, 1 << 10 | 1 << 9)
        self.write(0x82003048, 1 << 10)
        self.assertEqual(self.codec.play(0, [0, 0]), [0, 0])

    def test_digital_gain(self):
        for value, dac_0, dac_1 in ((0x0000, 1000, 1000), (0x9800, 1000, 1000), (0x0080, 7943, 1000),
                                    (0xa098, 1000, 501), (0xf898, 1000, 0)):
            with self.subTest(hex(value)):
                self.write(0x82003044, value)
                self.assertEqual([self.codec.play(ch, [1000]) for ch in (0, 1)], [[dac_0], [dac_1]])

    def test_vibration(self):
        for value in (0x80, 0x180, 0x180, 0x80, 0x80):
            self.write(0x82003088, value)
        self.assertEqual(self.lines, ["vibration on", "vibration off"])


class Flash(unittest.TestCase):
    def setUp(self):
        self.buf = bytearray(b"\xff" * 0x20000)
        self.changes = 0
        self.flash = sfc.SpiFlash(memoryview(self.buf), len(self.buf), on_change=self.changed)

    def changed(self):
        self.changes += 1

    def test_program_needs_write_enable(self):
        self.flash.transaction(bytes.fromhex("02000010aabb"), 0)
        self.assertEqual(self.buf[0x10:0x12], b"\xff\xff")
        self.flash.transaction(b"\x06", 0)
        self.flash.transaction(bytes.fromhex("02000010aabb"), 0)
        self.assertEqual(self.buf[0x10:0x12], b"\xaa\xbb")
        self.assertEqual(self.changes, 1)
        self.assertEqual(self.flash.transaction(bytes.fromhex("03000010"), 2), b"\xaa\xbb")

    def test_program_wraps_in_its_page_and_only_clears_bits(self):
        self.buf[0x100] = 0x0f
        self.flash.transaction(b"\x06", 0)
        self.flash.transaction(bytes.fromhex("020001ff1234"), 0)
        self.assertEqual((self.buf[0x1ff], self.buf[0x100], self.buf[0x200]), (0x12, 0x04, 0xff))

    def test_erase(self):
        self.buf[0x1000:0x3000] = bytes(0x2000)
        self.flash.transaction(b"\x06", 0)
        self.flash.transaction(bytes.fromhex("20001234"), 0)
        self.assertEqual(self.buf[0x1000:0x2000], b"\xff" * 0x1000)
        self.assertEqual(self.buf[0x2000], 0)

    def test_id(self):
        self.assertEqual(self.flash.transaction(b"\x9f", 3), b"\xef\x40\x16")

    def test_only_the_first_chip_is_there(self):
        m = FakeMachine()
        port = sfc.Sfc(m, self.flash)
        read = 1 | sfc.OP_READ << 5 | 2 << 3        # three bytes
        for chip, wanted in ((0, 0xef401600), (1, 0), (0, 0xef401600)):
            m.regs |= {sfc.SFC_BASE + sfc.CHIP: chip, sfc.SFC_BASE + sfc.CMD: 0x9f,
                       sfc.SFC_BASE + sfc.TYPE_INFO: 1 | read << 8}
            port.on_soft_req(1)
            self.assertEqual(m.regs[sfc.SFC_BASE + sfc.CMD + 4], wanted)


class Screen(TempDir):
    def test_png_colours(self):
        panel = lcd.Panel(0x123456, log=lambda line: None)
        panel.command(lcd.RAMWR)
        panel.stream(array("H", [0xf800, 0x07e0, 0x001f, 0xffff, 0x8410]))
        panel.save_png(self.dir / "s.png")
        with Image.open(self.dir / "s.png") as img:
            self.assertEqual(img.size, (lcd.WIDTH, lcd.HEIGHT))
            self.assertEqual([img.getpixel((x, 0)) for x in range(6)],
                             [(255, 0, 0), (0, 255, 0), (0, 0, 255), (255, 255, 255), (132, 130, 132), (0, 0, 0)])

    def test_window(self):
        panel = lcd.Panel(0x123456, log=lambda line: None)
        for cmd, lo, hi in ((lcd.CASET, 10, 11), (lcd.RASET, 20, 21)):
            panel.command(cmd)
            for b in (0, lo, 0, hi):
                panel.data(b, 8)
        panel.command(lcd.RAMWR)
        for v in (1, 2, 3, 4):
            panel.data(v, 16)
        at = 20 * lcd.WIDTH + 10
        self.assertEqual(list(panel.fb[at:at + 2]) + list(panel.fb[at + lcd.WIDTH:at + lcd.WIDTH + 2]),
                         [1, 2, 3, 4])

    def test_reset_line(self):
        panel = lcd.Panel(0x123456, log=lambda line: None)
        for cmd, args in ((lcd.CASET, (0, 10, 0, 11)), (lcd.TEON, ()), (lcd.RAMWR, ())):
            panel.command(cmd)
            for b in args:
                panel.data(b, 8)
        panel.data(7, 16)
        panel.hold(True)
        self.assertEqual(panel.reply(0xda), 0)
        for held, wanted in ((True, [0, 0]), (False, [1, 2])):
            panel.hold(held)
            panel.command(lcd.RAMWR)
            for v in (1, 2):
                panel.data(v, 16)
            self.assertEqual(list(panel.fb[:2]), wanted)        # the window is the whole screen again
        self.assertEqual((panel.fb[10], panel.te_on, panel.reply(0xda)), (7, False, 0x12))


class PanelBus(unittest.TestCase):
    """SPI1 and the LCD controller of lcd.py."""

    def setUp(self):
        self.m = m = FakeMachine()
        m.dma = mock.Mock()
        m.uc = FakeMemory(0, 0, 0)
        m.uc.mem_write = m.uc.write
        self.panel = lcd.Panel(0x123456, log=lambda line: None)
        self.spi = lcd.Spi1(m, self.panel)
        self.lcdc = lcd.Lcdc(m, self.spi, None)
        self.lcdc.save_frame = lambda: None
        self.tables = [self.spi.registers(), self.lcdc.registers()]
        self.put({lcd.CTL1: lcd.CTL1_SEND | lcd.CTL1_RECEIVE, lcd.CTL0: 8 << 2, lcd.CTL7: 3 << 3})

    def write(self, address, value):
        self.m.regs[address] = value
        for _, writes in self.tables:
            if address in writes:
                writes[address](value)

    def put(self, values, base=lcd.SPI1_BASE):
        for off, value in values.items():
            self.write(base + off, value)

    def read(self, off):
        return self.tables[0][0][lcd.SPI1_BASE + off]()

    def transfer(self, *words, data=True, count=None, start=lcd.CTL12_SEND):
        count = len(words) if count is None else count
        self.put({lcd.CTL8: data << 15 | count >> 16, lcd.CTL8 + 4: count & 0xffff, lcd.CTL12: start})
        for word in words:
            self.write(lcd.SPI1_BASE, word)

    def test_words_have_the_width_that_is_set(self):
        self.transfer(lcd.RAMWR, data=False)
        self.transfer(0x12, 0x34)
        self.write(lcd.SPI1_BASE + lcd.CTL0, 16 << 2)
        self.transfer(0x0056)       # a dark 16-bit dot is one, too
        self.assertEqual(list(self.panel.fb[:3]), [0x1234, 0x0056, 0])

    def test_only_a_chosen_panel_gets_what_was_asked_for(self):
        self.transfer(lcd.RAMWR, data=False)
        self.write(lcd.SPI1_BASE + lcd.CTL0, 16 << 2)
        self.transfer(1, 2, 3, count=2)
        self.assertEqual(list(self.panel.fb[:4]), [1, 2, 0, 0])
        for off, value in ((lcd.CTL0, 16 << 2 | lcd.CTL0_CS0), (lcd.CTL1, lcd.CTL1_RECEIVE)):
            before = self.m.regs[lcd.SPI1_BASE + off]
            self.write(lcd.SPI1_BASE + off, value)
            self.transfer(4)
            self.write(lcd.SPI1_BASE + off, before)
        self.assertEqual(list(self.panel.fb[:4]), [1, 2, 0, 0])
        self.write(lcd.SPI1_BASE + lcd.CTL7, 0)     # plain SPI: words go out as they come
        self.write(lcd.SPI1_BASE, 5)
        self.assertEqual(self.panel.fb[2], 5)

    def test_the_end_of_a_transfer(self):
        self.transfer(1, count=2)
        self.assertEqual(self.read(lcd.INT_RAW), 0)
        self.write(lcd.SPI1_BASE, 2)
        self.assertEqual(self.read(lcd.INT_RAW), lcd.INT_TX_END)
        self.assertFalse(self.m.lines[lcd.SPI1_IRQ_LINE])
        self.write(lcd.SPI1_BASE + lcd.INT_EN, lcd.INT_TX_END)
        self.assertTrue(self.m.lines[lcd.SPI1_IRQ_LINE])
        self.write(lcd.SPI1_BASE + lcd.INT_CLR, lcd.INT_TX_END)
        self.assertEqual((self.read(lcd.INT_RAW), self.m.lines[lcd.SPI1_IRQ_LINE]), (0, False))

    def test_id(self):
        """As the panel's driver asks for it (0x0002210a)."""
        self.put({lcd.CTL0: 16 << 2, lcd.CTL7: 6 << 3, lcd.CTL10: 0, lcd.CTL10 + 4: 1})
        for command, wanted in ((0xda, 0x12), (0xdb, 0x34), (0xdc, 0x56)):
            self.assertTrue(self.read(lcd.STS2) & lcd.STS2_RXF_EMPTY)
            self.transfer(command << 8, data=False, start=lcd.CTL12_SEND | lcd.CTL12_RECEIVE)
            self.assertFalse(self.read(lcd.STS2) & lcd.STS2_RXF_EMPTY)
            self.assertEqual(self.read(lcd.TXD) & 0xff, wanted)
        self.transfer(0xda00, data=False)           # not asked to receive
        self.assertTrue(self.read(lcd.STS2) & lcd.STS2_RXF_EMPTY)

    def test_receiving_without_sending(self):
        self.transfer(0xda, data=False)
        self.write(lcd.SPI1_BASE + lcd.CTL4, 2)
        self.assertTrue(self.read(lcd.STS2) & lcd.STS2_RXF_EMPTY)
        self.write(lcd.SPI1_BASE + lcd.CTL4, 2 | lcd.CTL4_START)
        self.assertEqual(len(self.spi.received), 2)
        self.assertTrue(self.read(lcd.INT_RAW) & lcd.INT_RX_END)

    def test_asks_the_dma_when_told_to(self):
        for value, on in ((7, False), (7 | lcd.CTL2_DMA, True), (7, False)):
            self.write(lcd.SPI1_BASE + lcd.CTL2, value)
            line, asked = self.m.dma.request.call_args_list[-2].args
            self.assertEqual((line, bool(asked)), (dma.SPI1_SEND, on))

    # the LCD controller

    def layer(self, base, words, size, place, control, **more):
        """A layer whose picture is in memory, at an address of its own."""
        address = 0x1000 * (base + 1)
        self.m.uc.mem_write(address, words)
        self.put({base + lcd.L_ADDR: address >> 2, base + lcd.L_SIZE: size[1] << 16 | size[0], base + lcd.L_PITCH: size[0],
                  base + lcd.L_PLACE: place[1] << 16 | place[0], base + lcd.L_CTRL: control | lcd.LAYER_ENABLE,
                  **{base + getattr(lcd, name): value for name, value in more.items()}}, lcd.LCDC_BASE)

    def show(self, size, start=(0, 0), part=None):
        """What memory gets of a picture of that size, in 32 bits a dot."""
        part = part or size
        self.put({lcd.DISP_SIZE: size[1] << 16 | size[0], lcd.CAP_CTRL: lcd.CAP_ENABLE, lcd.CAP_BASE: 0x8000 >> 2,
                  lcd.CAP_START: start[1] << 16 | start[0], lcd.CAP_SIZE: part[1] << 16 | part[0], lcd.CAP_PITCH: part[0],
                  lcd.LCDC_CTRL: lcd.CTRL_REFRESH}, lcd.LCDC_BASE)
        self.assertEqual(self.lcdc.warned, set())
        return list(struct.unpack(f"<{part[0] * part[1]}I", self.m.uc.mem_read(0x8000, 4 * part[0] * part[1])))

    RGB565, RGB888 = lcd.RGB565 << 4 | 2 << 8, lcd.RGB888 << 4
    WHOLE = lcd.BLOCK_ALPHA << 2

    def test_a_part_goes_to_the_panel(self):
        """The part that starts at +0x08 of a picture of the size in +0x04."""
        self.transfer(lcd.RAMWR, data=False)
        self.layer(lcd.IMG_LAYER, struct.pack("<8H", *range(8)), (4, 2), (0, 0), self.RGB565)
        self.put({lcd.CTL7: lcd.CTL7_LCDC | 3 << 3, lcd.CTL8: lcd.CTL8_DATA, lcd.CTL8 + 4: 8, lcd.CTL12: lcd.CTL12_SEND})
        self.put({lcd.DISP_SIZE: 2 << 16 | 4, lcd.LCM_START: 1, lcd.LCM_SIZE: 2 << 16 | 2, lcd.CAP_CTRL: 0x20,
                  lcd.CAP_BASE: lcd.SPI1_BASE >> 2, lcd.LCDC_CTRL: lcd.CTRL_REFRESH}, lcd.LCDC_BASE)
        self.assertEqual(list(self.panel.fb[:5]), [1, 2, 5, 6, 0])
        self.assertTrue(self.read(lcd.INT_RAW) & lcd.INT_TX_END)
        self.put({lcd.LCDC_CTRL: lcd.CTRL_REFRESH}, lcd.LCDC_BASE)      # nothing was asked of the port
        self.assertEqual(self.panel.pixels, 4)

    def test_strengths(self):
        blue, grey = 0xff0000ff, 0xff7f0080
        self.put({lcd.BG_COLOR: 0xff}, lcd.LCDC_BASE)
        dots = struct.pack("<3I", 0x00ff0000, 0x80ff0000, 0xffff0000)
        self.layer(0x50, dots, (3, 1), (1, 0), self.RGB888)
        shown = self.show((5, 1))
        self.assertEqual([shown[0], shown[1], shown[3], shown[4]], [blue, blue, 0xffff0000, blue])
        self.assertAlmostEqual(shown[2] >> 16 & 0xff, 0x80, delta=1)
        self.layer(0x50, dots, (3, 1), (1, 0), self.RGB888 | self.WHOLE, L_ALPHA=0x7f)
        self.assertEqual(self.show((5, 1)), [blue, *[grey] * 3, blue])
        self.layer(0x50, struct.pack("<2I", 0x80100000, 0x00200000), (2, 1), (0, 0), self.RGB888 | lcd.LAYER_PREMULTIPLIED)
        self.assertEqual(self.show((2, 1)), [0xff100080, 0xff200000])

    def test_one_colour_is_clear(self):
        """The driver gives the key of a 16-bit layer in 8 bits a colour (0x040209f0)."""
        self.layer(0x50, struct.pack("<2H", 0xf81f, 0xf800), (2, 1), (0, 0),
                   self.RGB565 | self.WHOLE | lcd.LAYER_COLOR_KEY, L_ALPHA=0xff, L_KEY=0xff00ff)
        self.assertEqual(self.show((2, 1)), [0xff000000, 0xffff0000])
        self.layer(0x50, struct.pack("<2I", 0x112233, 0x112234), (2, 1), (0, 0),
                   self.RGB888 | self.WHOLE | lcd.LAYER_COLOR_KEY, L_ALPHA=0xff, L_KEY=0x112233)
        self.assertEqual(self.show((2, 1)), [0xff000000, 0xff112234])

    def test_a_layer_of_strengths_has_a_colour(self):
        self.layer(0x80, bytes((0, 255, 255, 0)), (4, 1), (0, 0), lcd.GREY << 4 | 1 << 8, L_GREY=0x123456)
        self.assertEqual(self.show((4, 1)), [0xff000000, 0xff123456, 0xff123456, 0xff000000])

    def test_yuv(self):
        """The image layer's second address has U and V; the settings are the driver's."""
        self.put({lcd.Y2R_CTRL: 1, lcd.Y2R_CONTRAST: 0x40, lcd.Y2R_SATURATION: 0x40, lcd.Y2R_BRIGHTNESS: 0}, lcd.LCDC_BASE)
        self.m.uc.mem_write(0x7000, bytes((128, 128, 90, 240)))
        self.layer(lcd.IMG_LAYER, bytes((100, 200, 81, 81)), (4, 1), (0, 0), lcd.YUV422 << 4 | 1 << 8 | 1 << 13, L_ADDR_2=0x7000 >> 2)
        shown = self.show((4, 1))
        self.assertEqual(shown[0], 0xff646464)
        red, green, blue = lcd.rgb(shown[3])
        self.assertTrue(red > 230 and green < 25 and blue < 25, shown)
        for off, value, wanted in ((lcd.Y2R_BRIGHTNESS, 0x1f6, 90), (lcd.Y2R_CONTRAST, 0x20, 40)):
            self.put({off: value}, lcd.LCDC_BASE)
            self.assertEqual(self.show((4, 1))[0] & 0xff, wanted)
        self.put({lcd.Y2R_SATURATION: 0}, lcd.LCDC_BASE)
        self.assertEqual(len(set(lcd.rgb(self.show((4, 1))[3]))), 1)

    def test_a_part_goes_to_memory(self):
        self.layer(lcd.IMG_LAYER, struct.pack("<4H", 0xf800, 0x07e0, 0x001f, 0xffff), (2, 2), (0, 0), self.RGB565)
        self.assertEqual(self.show((2, 2), (1, 0), (1, 2)), [0xff00ff00, 0xffffffff])
        self.put({lcd.CAP_PITCH: 4, lcd.CAP_START: 0, lcd.CAP_SIZE: 2 << 16 | 2, lcd.CAP_CTRL: 2 << 3 | 2 << 1 | 1,
                  lcd.LCDC_CTRL: lcd.CTRL_REFRESH}, lcd.LCDC_BASE)
        words = struct.unpack("<6H", self.m.uc.mem_read(0x8000, 12))
        self.assertEqual((words[:2], words[4:]), ((0xf800, 0x07e0), (0x001f, 0xffff)))
        self.assertEqual(self.panel.pixels, 0)

    def test_orders_of_bytes(self):
        """What the driver sets for 8, 16 and 32 bits leaves them as they are."""
        data = bytes(range(8))
        for order, width in ((1, 1), (2, 2), (0, 4)):
            self.assertEqual(lcd.reorder(data, order, width), data)
        self.assertEqual(lcd.reorder(data, 0, 1), bytes((3, 2, 1, 0, 7, 6, 5, 4)))
        self.assertEqual(lcd.reorder(data, 0, 2), bytes((2, 3, 0, 1, 6, 7, 4, 5)))

    def test_what_is_not_modelled_is_said(self):
        self.layer(0x50, bytes(8), (2, 1), (0, 0), self.RGB888 | 1 << 10)
        self.put({lcd.DISP_SIZE: 1 << 16 | 2, lcd.LCDC_CTRL: lcd.CTRL_REFRESH}, lcd.LCDC_BASE)
        self.assertTrue(any("0x431 not handled" in what for what in self.lcdc.warned), self.lcdc.warned)


class PsramMode(MachineCase):
    """psram.py: what the CPU sees at the start of the PSRAM."""
    CONTROL, START, MODE, BACK, AGAIN = 0x20000084, 0x04000000, 0x40000100, 0x40000104, 0x40000108

    def run_with(self, *program):
        with contextlib.redirect_stdout(io.StringIO()):
            m = emu.Machine(self.args([word for part in program for word in part] + LOOP_WFI, "--max-blocks", "200"))
        m.psram.set_maker(0xd)
        return self.run_machine(self.closing(m))

    def test_the_mode_registers_hide_the_memory(self):
        """As 0x00002eac goes about it: bit 0 off, read, write, bit 0 on."""
        m = self.run_with(poke(self.START, 0x11223344), poke(self.START + 4, 0x55667788), poke(self.CONTROL, 0x10),
                          peek(self.START, self.MODE), poke(self.START, 0x0d34), poke(self.CONTROL, 0x11),
                          peek(self.START, self.BACK), poke(self.CONTROL, 0x10), poke(self.CONTROL, 0),
                          peek(self.START, self.AGAIN), poke(self.CONTROL, 1), poke(self.CONTROL, 1))
        self.assertEqual([self.word(m, a) for a in (self.MODE, self.BACK, self.AGAIN)], [0x0d00, 0x11223344, 0x0d34])
        self.assertEqual([self.word(m, a) for a in (self.START, self.START + 4)], [0x11223344, 0x55667788])

    def test_the_maker_is_not_known(self):
        m = self.machine([*poke(self.CONTROL, 0), *peek(self.START, self.MODE), *LOOP_WFI], "--max-blocks", "50")
        self.assertEqual(self.word(m, self.MODE), 0)


class GlobalRegisters(unittest.TestCase):
    """syscon.py."""

    def setUp(self):
        self.m = FakeMachine()
        self.m.jpeg, self.m.sdio, self.m.rotator = mock.Mock(), mock.Mock(), mock.Mock()
        self.m.panel = lcd.Panel(0x123456, log=lambda line: None)
        self.m.battery = mock.Mock(plugged=False)
        self.m.usb, self.m.uarts = mock.Mock(host=None), mock.Mock()
        self.reads, self.writes = syscon.Syscon(self.m).registers()

    def write(self, address, value):
        self.m.regs[address] = value
        if address in self.writes:
            self.writes[address](value)

    def read(self, address):
        return self.reads[address]() if address in self.reads else self.m.regs.get(address, 0)

    def test_set_and_clear(self):
        for register in (0x20500040, 0x20500080, 0x8b000068, 0x8b0000a8):
            with self.subTest(hex(register)):
                self.write(register, 0x100)
                self.write(register + 0x1000, 0x80000006)
                self.write(register + 0x1000, 0x4)
                self.assertEqual(self.read(register), 0x80000106)
                self.write(register + 0x2000, 0x80000002)
                self.assertEqual(self.read(register), 0x104)
                # 0x04058f38 adds a bit to what the last one reads: no other clock may go off
                self.assertEqual((self.read(register + 0x1000), self.read(register + 0x2000)), (0, 0))

    def test_reset_reaches_the_blocks_with_one(self):
        self.write(0x20501040, 6)
        self.write(0x20502040, 6)
        for address in (0x20501080, 0x8b001068):
            self.write(address, 6)
        self.m.jpeg.on_reset.assert_called_once_with(6)
        self.m.sdio.on_reset.assert_called_once_with(6)
        self.m.usb.on_reset.assert_called_once_with(6)
        self.m.rotator.on_reset.assert_called_once_with(6)

    def test_reset_reaches_the_keypad_the_eic_and_the_tuner(self):
        """Both ways to write it: the boot ROM's and the firmware's."""
        for register in (0x8b000068, 0x8b001068):
            for bits in (1, 1 << 20, 1 << 23, 1 << 20 | 1, 6):
                self.m.keypad, self.m.eic, self.m.tuner = mock.Mock(), mock.Mock(), mock.Mock()
                self.write(register, bits)
                self.assertEqual((self.m.keypad.reset.called, self.m.eic.reset.called, self.m.tuner.reset.called),
                                 (bool(bits & 1), bool(bits >> 20 & 1), bool(bits >> 23)))
                self.m.uarts.on_reset.assert_called_with(bits)
                self.write(0x8b002068, bits)

    def test_memory_power(self):
        def state():
            return self.read(0x8b000278) >> 10 & 0x1f
        self.assertEqual(state(), 0)
        self.write(0x8b000274, 1 << 25)     # as the firmware has it, without waits
        self.assertEqual(state(), 7)
        self.write(0x8b000274, 0)
        self.assertEqual(state(), 0)
        for value, wait, before, after in ((1 << 25 | 5 << 16 | 0xff07, 5, 0, 7), (5 << 16 | 2 << 8 | 1, 3, 7, 0)):
            self.write(0x8b000274, value)
            self.write(0x8b000274, value)   # the same again doesn't start it again
            self.m.nblocks += wait * MS - 1
            self.assertEqual(state(), before)
            self.m.nblocks += 1
            self.assertEqual(state(), after)

    def test_a_charger_joins_the_usb_lines(self):
        """As 0x000212ca asks: else a start by the charger waits 15 s for a PC."""
        def probe():
            seen = []
            for pads in (0x61, 0xa1):
                self.write(0x8b000220, pads)
                seen.append(self.read(0x8b000240) & 3)
            return 3 if not seen[0] & 2 else 1 if seen[1] in (0, 3) else 2
        self.assertEqual(probe(), 3)
        self.m.battery.plugged = True
        self.assertEqual(probe(), 1)
        self.m.usb.host = "a computer"    # each line has a resistor to ground there
        self.assertEqual(probe(), 3)
        self.m.usb.host = None
        self.write(0x8b000220, 0)       # not plain inputs: they are USB's
        self.assertEqual(self.read(0x8b000240), 0)

    def test_panel_reset(self):
        for value, held in ((1, False), (0, True), (1, False)):
            self.write(0x8b000224, value)
            self.assertEqual(self.m.panel.held, held)


class DspOfThePhone(MachineCase):
    """dsp.py in a machine: its reset, the shared memory and the ARM's interrupt."""

    def talk(self, *argv):
        shared, resets, at = dsp.SHARED, syscon.RESETS_APB, emu.PSRAM_BASE
        hold, let_go = poke(resets + syscon.SET, dsp.RESET_APB), poke(resets + syscon.CLEAR, dsp.RESET_APB)
        return self.run_machine(self.machine(
            [*poke(shared, 1), *peek(shared, at), *poke(dsp.START, dsp.START_ROM), *hold, *let_go, *peek(shared, at + 4),
             *poke(dsp.START, 0), *hold, *poke(shared, 0), *let_go,
             # an empty frame that wants more behind it, and the commands 0x15 and 1
             *poke(shared + 0x14, 0x8200 << 16), *poke(shared + 0x344, 0x15 << 16), *poke(shared + 0x350, 1),
             *poke(shared + 0x38c, 2), *poke(dsp.INT_CLR, 1),
             *poke(shared + dsp.FRAMES_END, 1), *LOOP_WFI], "--max-blocks", str(20 * MS), *argv))

    def test_a_program_wakes_it_and_talks_to_it(self):
        m = self.talk()
        self.assertEqual((self.word(m, emu.PSRAM_BASE), self.word(m, emu.PSRAM_BASE + 4)), (1, 0x10001))
        self.assertEqual(m.dsp.reported, ["unknown command 15 (0 0 0 0): it gets no answer"])
        self.assertIn("the DSP: unknown command 15", (self.dir / "out" / "unmodelled.log").read_text())
        self.assertIn("dsp: 0 words of its program, 2 commands, 1 messages, 1 frames; unknown command 15",
                      (self.dir / "out" / "report.txt").read_text())
        self.assertEqual((m.dsp.get(dsp.FRAMES_AT), m.dsp.get(0x390 + 10)), (1, 4))

    def test_the_memory_in_c_is_the_same(self):
        """dspmem.c does and counts what Python does when it sees every access."""
        m, traced, slow = self.talk(), self.talk("--trace-limit", "1"), self.talk("--slow")
        self.assertIsNotNone(m.dsp.memory)
        for other in (traced, slow):
            mine, theirs = ({a: s for a, s in x.accesses().items() if dsp.SHARED <= a < dsp.SHARED + dsp.SIZE} for x in (m, other))
            # a look at the program counter gives the block's start in the one, and may be further on in the other
            self.assertEqual({a: (r, w, lw, lr) for a, (r, w, _, lw, lr) in mine.items()},
                             {a: (r, w, lw, lr) for a, (r, w, _, lw, lr) in theirs.items()})
            self.assertEqual([m.dsp.word(at) for at in range(0, dsp.SIZE, 4)], [other.dsp.word(at) for at in range(0, dsp.SIZE, 4)])
            self.assertEqual(m.dsp.seen, other.dsp.seen)
        self.assertIsNone(traced.dsp.memory)

    def test_the_bus_monitor_sees_both_sides(self):
        """The ARM's writes to the shared memory, in C and in Python, those to other registers, and the DSP's."""
        place, control = dsp.SHARED + dsp.FRAMES_AT, busmon.ON | busmon.INT_ON
        register, halfword = 0x8a000100, poke(place, 26)[:-1] + [0xe1c100b0]     # strh r0, [r1]
        for first, last, wrong, value in ((place, place, halfword, 26), (place, place, [], 0xffff),
                                          (register, register + 3, poke(register, 0x12345678), 0x12345678)):
            for argv in (), ("--trace-limit", "1"), ("--slow",):
                m = self.machine([*(i for n, setting in enumerate((3, first, last, 0, 26, 0xffffffff, 0))
                                    for i in poke(busmon.KIND + 4 * n, setting)),
                                  *poke(busmon.CONTROL, control), *poke(first & ~3, 25 << 8 * (first & 3)), *wrong,
                                  *peek(busmon.CONTROL, emu.PSRAM_BASE), *LOOP_WFI], "--max-blocks", str(20 * MS), *argv)
                if not wrong:
                    m.schedule(10 * MS, lambda m=m: m.dsp.put(dsp.FRAMES_AT, 0xffff))
                self.run_machine(m)
                self.assertFalse(m.failed, m.stop_reason)
                self.assertEqual(m.busmon.hit, (first, value))
                self.assertEqual(m.intc.fiqs[0], 1 << busmon.FIQ_LINE)
                self.assertEqual(self.word(m, emu.PSRAM_BASE), control | (busmon.INT if wrong else 0))

    def test_a_wait_for_the_rom_is_seen(self):
        """A loop that looks for the ROM's answer counts as one that waits."""
        m = self.machine([0xe3a00203,               # mov r0, #0x30000000
                          0xe1d010b2, 0xeafffffd],  # ldrh r1, [r0, #2]; b back to it
                         "--max-blocks", str(20 * MS))
        self.run_machine(m)
        self.assertEqual({read.register for read in m.waits.seen}, {dsp.SHARED + dsp.ANSWER})


class BusMonitor(unittest.TestCase):
    """The bus monitor, used as the firmware does (0x0001aea0, 0x0001ae1c, 0x0001ae62)."""
    PLACE = dsp.SHARED + dsp.FRAMES_AT
    IDLE = busmon.ON | busmon.INT_ON

    def setUp(self):
        self.m = FakeMachine()
        self.m.dsp = dsp.Dsp(self.m)
        self.b = busmon.BusMonitor(self.m)
        self.reads, self.writes = self.b.registers()

    def write(self, addr, value):
        self.m.regs[addr] = value
        self.writes[addr](value)

    def change(self, on=0, off=0):
        self.write(busmon.CONTROL, (self.reads[busmon.CONTROL]() | on) & ~off)

    def set(self, first=PLACE, last=PLACE, lowest=dsp.FRAMES, highest=0xffffffff, kind=busmon.WRITES, zeros=(0, 0)):
        for n, value in enumerate((first, last, zeros[0], lowest, highest, zeros[1])):
            self.write(busmon.FIRST + 4 * n, value)
        self.write(busmon.KIND, kind)
        for bit in busmon.INT_CLEAR, busmon.INT_ON, busmon.ON:
            self.change(on=bit)

    def state(self):
        """(the control register, the address and the value of the hit, whether the FIQ asks)"""
        return *(self.reads[a]() for a in (busmon.CONTROL, busmon.HIT_ADDRESS, busmon.HIT_VALUE)), self.m.lines["FIQ", 27]

    def test_the_places_of_the_ring_are_no_hit(self):
        self.set()
        for place in range(dsp.FRAMES):
            self.m.dsp.put(dsp.FRAMES_AT, place)
        self.assertEqual(self.state(), (self.IDLE, 0, 0, False))
        self.assertEqual(self.m.notes, [])

    def test_a_wrong_one_is(self):
        for wrong in dsp.FRAMES, 0xffff:
            self.set()
            self.m.dsp.put(dsp.FRAMES_AT, wrong)
            self.m.dsp.put(dsp.FRAMES_AT, 0x1234)       # the first one stays
            self.assertEqual(self.state(), (self.IDLE | busmon.INT, self.PLACE, wrong, True))
            self.change(on=busmon.INT_CLEAR)            # as the handler: it goes on watching
            self.assertEqual(self.state(), (self.IDLE, self.PLACE, wrong, False))
            self.m.dsp.put(dsp.FRAMES_AT, 0x1234)
            self.assertEqual(self.state(), (self.IDLE | busmon.INT, self.PLACE, 0x1234, True))

    def test_other_places_are_not_watched(self):
        self.set()
        for place in dsp.FRAMES_AT - 2, dsp.FRAMES_AT + 2:
            self.m.dsp.put(place, 0xffff)
        self.assertFalse(self.state()[-1])

    def test_a_range(self):
        for first, last, place, value, hit in ((4, 8, 4, 5, True), (4, 8, 8, 7, True), (4, 8, 2, 6, False), (4, 8, 10, 6, False),
                                               (4, 8, 6, 4, False), (4, 8, 6, 8, False)):
            self.set(dsp.SHARED + first, dsp.SHARED + last, 5, 7)
            self.m.dsp.put(place, value)
            self.assertEqual(self.state()[-1], hit, (place, value))

    def test_off(self):
        self.m.dsp.put(dsp.FRAMES_AT, 0xffff)
        self.set()
        self.change(off=busmon.ON)
        self.m.dsp.put(dsp.FRAMES_AT, 0xffff)
        self.assertEqual(self.state(), (busmon.INT_ON, 0, 0, False))

    def test_without_its_interrupt(self):
        self.set()
        self.change(off=busmon.INT_ON)
        self.m.dsp.put(dsp.FRAMES_AT, 0xffff)
        self.assertEqual(self.state()[::3], (busmon.ON, False))
        self.change(on=busmon.INT_ON)
        self.assertEqual(self.state()[::3], (self.IDLE | busmon.INT, True))

    def test_says_what_it_cannot_do(self):
        for settings, what in (({"kind": 1}, "the kind 0x1,"), ({"zeros": (0xffff, 0)}, "with 0xffff and 0x0"),
                               ({"zeros": (0, 1)}, "with 0x0 and 0x1"),
                               ({"first": 0x04000000, "last": 0x04000003}, "watches 0x04000000 to 0x04000003: it sees no")):
            self.m.notes.clear()
            self.set(**settings)
            self.assertTrue(self.m.notes)
            self.assertIn(what, self.m.notes[-1])
            self.m.dsp.put(dsp.FRAMES_AT, 0xffff)
            self.assertFalse(self.state()[-1])


class Clocks(unittest.TestCase):
    def test_rtc(self):
        m = FakeMachine()
        p = pmic.Pmic(m, datetime.datetime(2026, 1, 1, 10, 59, 50))
        m.nblocks = 15_000 * MS
        self.assertEqual([p.rtc_read(i) for i in range(3)], [5, 0, 11])
        p.on_rtc_set(2, 23)
        self.assertEqual(p.clock(), datetime.datetime(2026, 1, 1, 23, 0, 5))
        p.shift(-5)
        self.assertEqual(p.clock(), datetime.datetime(2026, 1, 1, 23, 0, 0))

    def test_alarm(self):
        m = FakeMachine()
        p = pmic.Pmic(m, datetime.datetime(2026, 1, 1, 9, 0, 0))
        days = (datetime.datetime(2026, 1, 1) - pmic.RTC_EPOCH).days
        for i, v in enumerate((0, 1, 9, days)):
            p.on_alarm_set(i, v)
        m.nblocks = 60_000 * MS
        with contextlib.redirect_stdout(io.StringIO()):
            for at, callback in list(m.events):
                if at == m.nblocks:
                    callback()
        self.assertTrue(p.rtc_status & pmic.RTC_INT_ALARM)

    def test_alarm_mark(self):
        """A write to the RTC's spare word is read at the other address."""
        m = FakeMachine()
        p = pmic.Pmic(m, datetime.datetime(2026, 1, 1))
        p.registers()[1][pmic.RTC_SPARE_SET](0xbba5)
        self.assertEqual(p.kept(False), {pmic.RTC_SPARE: 0xbba5})

    def test_calibration(self):
        """The flag is there once a measurement has started, until the
        driver clears it, and an exact clock divides by 1."""
        m = FakeMachine()
        a = adi.Adi(m, {})
        writes = a.registers()[1]
        m.regs[adi.CAL_N_LO] = 0xffff
        self.assertEqual(a.readers[adi.CAL_DONE](), 0)
        writes[adi.CAL_START](1)
        self.assertEqual(a.readers[adi.CAL_DONE](), 1)
        self.assertEqual(a.cal_ticks(), 6_500_000)      # what 0x00017c90 divides for 65536 cycles
        writes[adi.CAL_CLR](3)
        self.assertEqual(a.readers[adi.CAL_DONE](), 0)

    def test_timer(self):
        m = FakeMachine()
        t = irq.Timer(m, 0)
        m.regs[t.base + irq.LOAD] = 32767
        m.regs[t.base + irq.INT] = irq.INT_EN
        t.on_ctl(irq.CTL_RUN)
        self.assertEqual(t.expiry_block(), 1000 * MS)
        m.nblocks = 500 * MS
        self.assertEqual(t.value(), 32767 - 16384)
        t.tick()
        self.assertTrue(m.lines[4])
        t.on_int(irq.INT_CLR)
        self.assertFalse(m.lines[4])

    def test_every_timer_has_its_line(self):
        for index in range(6):
            m = FakeMachine()
            t = irq.Timer(m, index)
            t.on_int(irq.INT_EN)
            t.on_ctl(irq.CTL_RUN)
            self.assertEqual(m.lines, {4 + index: False})
            t.tick()
            self.assertEqual(m.lines, {4 + index: True})


class PinsOfThePhone(MachineCase):
    def test_a_program_drives_and_hears_them(self):
        base = gpio.GPIO_BASE
        m = self.machine([*poke(base + gpio.DMSK, 1), *poke(base + gpio.DIR, 1), *poke(base, 1),
                          *poke(base + 0x80 + gpio.IS, 2), *poke(base + 0x80 + gpio.IEV, 2),
                          *poke(base + 0x80 + gpio.IE, 2), *LOOP_WFI], "--max-blocks", str(20 * MS))
        m.schedule(10 * MS, lambda: m.gpio.set_input(17, True))
        self.run_machine(m)
        self.assertTrue(m.lights.torch())
        self.assertEqual(m.intc.raw[0], 1 << gpio.IRQ_LINE)


class Pins(unittest.TestCase):
    """gpio.py, used as the firmware does."""
    HIGH, LOW, BOTH, RISING, FALLING = (1, 0, 1), (1, 0, 0), (0, 1, 0), (0, 0, 1), (0, 0, 0)

    def setUp(self):
        self.m = FakeMachine()
        self.changes = []
        self.gpio = self.m.gpio = gpio.Gpio(self.m, changed=lambda: self.changes.append(self.gpio.drives(0)))
        self.reads, self.writes = self.gpio.registers()

    def write(self, pin, off, on):
        address, bit = gpio.GPIO_BASE + pin // 16 * 0x80 + off, 1 << pin % 16
        old = self.read(pin, off, word=True)
        self.m.regs[address] = old | bit if on else old & ~bit
        self.writes[address](self.m.regs[address])

    def read(self, pin, off, word=False):
        address = gpio.GPIO_BASE + pin // 16 * 0x80 + off
        value = self.reads[address]() if address in self.reads else self.m.regs.get(address, 0)
        return value if word else value >> pin % 16 & 1

    def listen(self, pin, how):
        self.write(pin, gpio.DMSK, 1)
        for off, on in zip((gpio.IS, gpio.IBE, gpio.IEV), how):
            self.write(pin, off, on)
        self.write(pin, gpio.IE, 1)

    def pending(self, pin):
        self.assertEqual(self.m.lines[gpio.IRQ_LINE], bool(self.read(pin, gpio.MIS)))
        return self.m.lines[gpio.IRQ_LINE]

    def test_levels(self):
        self.gpio.set_input(75, True)
        self.assertEqual(self.read(75, gpio.DATA), 0)       # its mask is off
        self.write(75, gpio.DMSK, 1)
        self.assertEqual(self.read(75, gpio.DATA), 1)
        self.write(75, gpio.DIR, 1)
        self.assertEqual(self.read(75, gpio.DATA), 0)       # what it drives, not what is outside
        self.write(75, gpio.DATA, 1)
        self.assertEqual(self.read(75, gpio.DATA, word=True), 1 << 11)
        self.assertEqual(self.read(74, gpio.DATA), 0)

    def test_a_masked_bit_keeps_its_level(self):
        for off in (gpio.DMSK, gpio.DIR, gpio.DATA):
            self.write(4, off, 1)
        self.write(4, gpio.DMSK, 0)
        self.write(4, gpio.DATA, 0)
        self.assertTrue(self.gpio.drives(4))

    def test_the_torch_is_pin_0(self):
        lines = []
        lamp = self.m.lights = lights.Lights(self.m, lines.append)
        self.gpio.changed = lamp.on_write
        self.write(0, gpio.DMSK, 1)
        self.write(0, gpio.DATA, 1)
        self.assertEqual(lines, [])                         # still an input
        self.write(0, gpio.DIR, 1)
        self.write(4, gpio.DIR, 1)
        self.write(0, gpio.DATA, 0)
        self.assertEqual(lines, ["torch on", "torch off"])

    def test_edges(self):
        for how, up, down in ((self.RISING, True, False), (self.FALLING, False, True), (self.BOTH, True, True)):
            self.setUp()
            self.listen(40, how)
            self.assertFalse(self.pending(40))
            for level, wanted in ((True, up), (False, down)):
                self.gpio.set_input(40, level)
                self.assertEqual(self.pending(40), wanted, (how, level))
                self.write(40, gpio.IC, 1)
                self.assertFalse(self.pending(40))

    def test_levels_interrupt_while_they_last(self):
        for how, level in ((self.HIGH, True), (self.LOW, False)):
            self.setUp()
            self.gpio.set_input(3, not level)
            self.listen(3, how)
            self.assertFalse(self.pending(3))
            self.gpio.set_input(3, level)
            self.write(3, gpio.IC, 1)
            self.assertTrue(self.pending(3))
            self.gpio.set_input(3, not level)
            self.assertFalse(self.pending(3))

    def test_a_disabled_pin_only_notes_it(self):
        self.listen(17, self.RISING)
        self.write(17, gpio.IE, 0)
        self.gpio.set_input(17, True)
        self.assertFalse(self.pending(17))
        self.assertEqual(self.read(17, gpio.RIS), 1)
        self.write(17, gpio.IE, 1)
        self.assertTrue(self.pending(17))


class SimInterface(unittest.TestCase):
    """sim.py, with the registers written as the firmware's driver does
    (kern 0x40073d4, 0x40075a0, 0x4007370, 0x4007236)."""
    BIT_MS = 372 / 3250

    def setUp(self):
        self.m = FakeMachine()
        self.lines = {}
        self.m.dma = mock.Mock(request=self.lines.__setitem__)
        self.sim = sim.Sim(self.m)
        self.reads, self.writes = self.sim.registers()

    def write(self, register, value):
        self.m.regs[register] = value
        if register in self.writes:
            self.writes[register](value)

    def read(self, register):
        return self.reads[register]() if register in self.reads else self.m.regs.get(register, 0)

    def change(self, register, on=0, off=0):
        self.write(register, self.read(register) & ~off | on)

    def start(self):
        """Clock and reset contact of the card go up, 20 ms apart."""
        self.write(sim.LEVELS, 1)
        self.write(sim.CLOCK, 0x200)
        self.write(sim.BIT_TIME, 372 * 8)
        self.write(sim.WAITS, 0xa)
        self.write(sim.CONTROL, 0x2603)
        self.write(sim.ENABLE, 0x19c)
        self.change(sim.CLOCK, on=sim.CLOCK_ON)
        self.m.pass_ms(20)
        self.change(sim.CONTROL, on=sim.RUN)
        self.change(sim.ENABLE, on=sim.RECEIVED | sim.LEFT_OVER)

    def insert(self, **options):
        card = simcard.TestCard(**options)
        self.sim.insert(card)
        return card

    def received(self, ms=50):
        """What comes in that time, taken byte by byte as line 17 asks."""
        got, end = b"", self.m.nblocks + ms * MS
        while self.m.nblocks < end:
            self.m.pass_ms(0.1)
            while self.m.lines.get(sim.IRQ_LINE) and self.read(sim.STATUS) & (sim.RECEIVED | sim.LEFT_OVER):
                got += bytes([self.read(sim.RECEIVE)])
        return got

    def send(self, data):
        for byte in data:
            self.write(sim.SEND, byte)

    def test_dma_lines(self):
        """Bits 8 and 9 of +0x24 have it ask: for each byte that came, and for
        more to send once all is out."""
        self.insert()
        self.start()
        self.m.pass_ms(50)
        self.assertTrue(self.read(sim.COUNTS))
        self.assertEqual(self.lines, {dma.SIM_RECEIVE: False, dma.SIM_SEND: False})
        self.change(sim.WAITS, on=1 << 8)
        self.assertEqual(self.lines, {dma.SIM_RECEIVE: True, dma.SIM_SEND: False})
        while self.read(sim.COUNTS):
            self.assertTrue(self.lines[dma.SIM_RECEIVE])
            self.read(sim.RECEIVE)
        self.assertFalse(self.lines[dma.SIM_RECEIVE])
        self.change(sim.WAITS, on=1 << 9, off=1 << 8)
        self.assertTrue(self.lines[dma.SIM_SEND])
        self.send(b"\xa0\xa4")
        self.assertFalse(self.lines[dma.SIM_SEND])
        self.m.pass_ms(4)
        self.assertTrue(self.lines[dma.SIM_SEND])
        self.change(sim.WAITS, off=1 << 9)
        self.assertFalse(self.lines[dma.SIM_SEND])

    def test_no_card(self):
        """Nothing comes, and nothing is waited for."""
        self.start()
        self.assertEqual(self.m.events, [])
        self.m.pass_ms(5_000)
        self.assertEqual((self.read(sim.STATUS), self.read(sim.COUNTS)), (sim.SENT, 0))
        self.assertFalse(self.m.lines.get(sim.IRQ_LINE))

    def test_answer_to_reset(self):
        """It comes once the reset contact goes up with the clock on, a byte in
        the time of 12 bits."""
        card = self.insert()
        self.start()
        self.assertEqual(card.resets, 1)
        self.m.pass_ms(1)
        self.assertFalse(self.m.lines[sim.IRQ_LINE])
        self.m.pass_ms(1 + 12 * self.BIT_MS)
        self.assertTrue(self.m.lines[sim.IRQ_LINE])
        self.assertEqual((self.read(sim.STATUS) & sim.RECEIVED, self.read(sim.COUNTS)), (sim.RECEIVED, 1))
        self.m.pass_ms(12 * self.BIT_MS)
        self.assertEqual(self.read(sim.COUNTS), 2)
        self.assertEqual(self.received(), simcard.ANSWER_TO_RESET)
        self.assertEqual((self.read(sim.STATUS) & sim.RECEIVED, self.read(sim.COUNTS)), (0, 0))
        self.assertFalse(self.m.lines[sim.IRQ_LINE])

    def test_reset_and_clock(self):
        """Stopping the clock doesn't start the card again; its reset does."""
        card = self.insert()
        self.start()
        self.received()
        self.change(sim.CLOCK, off=sim.CLOCK_ON)
        self.change(sim.CLOCK, on=sim.CLOCK_ON)
        self.assertEqual((card.resets, self.received()), (1, b""))
        self.change(sim.CONTROL, off=sim.RUN)
        self.assertEqual(card.resets, 1)
        self.change(sim.CONTROL, on=sim.RUN)
        self.assertEqual((card.resets, self.received()), (2, simcard.ANSWER_TO_RESET))

    def test_reset_ends_an_answer(self):
        self.insert()
        self.start()
        self.m.pass_ms(3)
        self.change(sim.CONTROL, on=sim.EMPTY_RECEIVED, off=sim.RUN)
        self.change(sim.CONTROL, off=sim.EMPTY_RECEIVED)
        self.assertEqual((self.received(), self.read(sim.COUNTS)), (b"", 0))

    def test_command(self):
        """A command with data for the card, and one with data from it: the
        card's bytes and the phone's alternate."""
        card = self.insert()
        self.start()
        self.received()
        self.send(b"\xa0\xa4\0\0\x02")
        self.assertEqual((self.read(sim.COUNTS), self.read(sim.STATUS) & sim.SENT), (5 << 8, 0))
        self.m.pass_ms(5 * 12 * self.BIT_MS + 0.1)
        self.assertEqual((self.read(sim.COUNTS), self.read(sim.STATUS) & sim.SENT), (0, sim.SENT))
        self.assertEqual(self.received(), b"\xa4")
        self.send(simcard.MASTER_FILE)
        length = len(simcard.MASTER_FILE_STATUS)
        self.assertEqual(self.received(), bytes([0x9f, length]))
        self.send(bytes([0xa0, 0xc0, 0, 0, length]))
        self.assertEqual(self.received(), b"\xc0" + simcard.MASTER_FILE_STATUS + b"\x90\0")
        self.assertEqual([data for _, data in card.commands], [simcard.MASTER_FILE, b""])

    def test_sent_interrupt(self):
        """Line 17 asks for more once the last byte left, if that is enabled."""
        self.insert()
        self.start()
        self.received()
        self.send(b"\xa0\xa4")
        self.change(sim.ENABLE, on=sim.SENT)
        self.assertFalse(self.m.lines[sim.IRQ_LINE])
        self.m.pass_ms(2 * 12 * self.BIT_MS + 0.1)
        self.assertTrue(self.m.lines[sim.IRQ_LINE])
        self.change(sim.ENABLE, off=sim.SENT)
        self.assertFalse(self.m.lines[sim.IRQ_LINE])

    def test_empty_fifos(self):
        """What is emptied doesn't reach the card, or the phone."""
        card = self.insert()
        self.start()
        self.m.pass_ms(5)
        self.assertGreater(self.read(sim.COUNTS), 0)
        self.change(sim.CONTROL, on=sim.EMPTY_RECEIVED)
        self.assertEqual(self.read(sim.COUNTS), 0)
        self.received()
        self.send(b"\xa0\xa4\0\0\0")
        self.change(sim.CONTROL, on=sim.EMPTY_SENT)
        self.assertEqual(self.read(sim.COUNTS), 0)
        self.m.pass_ms(50)
        self.assertEqual((card.header, card.commands), (b"", []))

    def test_level_and_left_over(self):
        """Bit 0 waits for as many bytes as +0x3c says; for fewer, bit 9 comes
        once no more follow, again until they are taken."""
        self.insert()
        self.start()
        self.write(sim.LEVELS, 4)
        self.m.pass_ms(1.3 + 3 * 12 * self.BIT_MS)
        self.assertEqual((self.read(sim.COUNTS), self.m.lines[sim.IRQ_LINE]), (3, False))
        self.m.pass_ms(12 * self.BIT_MS)
        self.assertEqual((self.read(sim.STATUS) & sim.RECEIVED, self.m.lines[sim.IRQ_LINE]), (sim.RECEIVED, True))
        for _ in range(4):
            self.read(sim.RECEIVE)
        self.m.pass_ms(7)
        self.assertEqual(self.read(sim.STATUS) & (sim.RECEIVED | sim.LEFT_OVER), sim.LEFT_OVER)
        self.write(sim.CLEAR, sim.LEFT_OVER)
        self.assertFalse(self.m.lines[sim.IRQ_LINE])
        self.m.pass_ms(5)
        self.assertTrue(self.m.lines[sim.IRQ_LINE])
        self.assertEqual([self.read(sim.RECEIVE) for _ in range(2)], list(simcard.ANSWER_TO_RESET[4:]))
        self.assertFalse(self.m.lines[sim.IRQ_LINE])

    def test_full_fifo(self):
        """64 bytes each way; what comes then is lost."""
        card = self.insert()
        card.reset = lambda: bytes(range(70))
        self.start()
        self.m.pass_ms(200)
        self.assertEqual(self.read(sim.COUNTS), 64)
        self.assertEqual([self.read(sim.RECEIVE) for _ in range(64)], list(range(64)))
        self.send(bytes(70))
        self.assertEqual(self.read(sim.COUNTS), 64 << 8)

    def test_silent_card(self):
        """Bit 4 comes 9,600 bits after the last byte, while bit 10 of +0x18 and
        +0x24 have it wait."""
        card = self.insert()
        card.answer = lambda header, data: b""
        self.start()
        self.received()
        command = b"\xa0\xf2\0\0\x16"
        for waits, control, comes in ((0x33, sim.WAIT, True), (0, sim.WAIT, False), (0x33, 0, False)):
            with self.subTest(waits=waits, control=control):
                self.write(sim.WAITS, waits)
                self.change(sim.CONTROL, on=control, off=sim.WAIT)
                self.send(command)
                self.m.pass_ms(5 * 12 * self.BIT_MS + 9_600 * self.BIT_MS - 1)
                self.assertFalse(self.m.lines[sim.IRQ_LINE])
                self.m.pass_ms(2)
                self.assertEqual((bool(self.read(sim.STATUS) & sim.SILENT), self.m.lines[sim.IRQ_LINE]), (comes, comes))
                self.write(sim.CLEAR, sim.SILENT)
                self.assertFalse(self.m.lines[sim.IRQ_LINE])

    def test_inverse_convention(self):
        """Such a card's 3F reads as 03 until bits 0 and 1 of +0x18 are turned
        around, and then it understands too."""
        card = self.insert(inverse=True)
        self.start()
        self.assertEqual(self.received()[0], 0x03)
        self.change(sim.CONTROL, off=sim.RUN | sim.CODING)
        self.change(sim.CONTROL, on=sim.RUN)
        self.assertEqual(self.received(), b"\x3f" + simcard.ANSWER_TO_RESET[1:])
        self.send(b"\xa0\xa4\0\0\0")
        self.assertEqual(self.received(), b"\x94\x04")
        self.assertEqual(card.commands, [(b"\xa0\xa4\0\0\0", b"")])

    def test_card_taken_out(self):
        self.insert()
        self.start()
        self.received()
        self.sim.insert(None)
        self.send(b"\xa0\xa4\0\0\0")
        self.assertEqual(self.received(), b"")


class UsbRegisters(unittest.TestCase):
    """Writes the registers of usb.py as the firmware's drivers do."""
    EP0, IN1, OUT2, IN3, OUT4 = 0x90000040, 0x900000c0, 0x90000100, 0x90000140, 0x90000180

    def setUp(self):
        self.m = FakeMachine()
        self.lines = {}
        self.m.dma = mock.Mock(request=self.lines.__setitem__)
        self.m.battery = mock.Mock(plugged=True)
        self.usb = usb.Usb(self.m)
        self.reads, self.writes = self.usb.registers()
        self.host = mock.Mock()
        self.usb.attach(self.host)

    def write(self, register, value):
        self.m.regs[register] = value
        if register in self.writes:
            self.writes[register](value)

    def read(self, register):
        return self.reads[register]() if register in self.reads else self.m.regs.get(register, 0)

    def change(self, register, on=0, off=0):
        self.write(register, self.read(register) & ~off | on)

    def start(self):
        """As bootrom:0x0000169c, with the endpoints as 0x04009406 has them."""
        self.change(usb.CONTROL, on=1)
        self.change(self.EP0 + 0x28, on=0x300)
        for base in (self.IN1, self.OUT2, self.IN3, self.OUT4):
            self.write(base, 0x40 << 12 | 1 << 25)
            self.write(base + 8, 0x40)
            self.write(base + 0xc, 0x200)
        self.change(usb.PADS, on=0x20)

    def fill(self, base, fifo, data, size=None):
        """A packet to send, as 0x040080cc: how big, the FIFO, then bit 27."""
        self.change(base, on=(len(data) if size is None else size) << 12, off=0x7ff << 12)
        if size is None:
            self.write(self.EP0 if base == 0x90000064 else base + 8, len(data))
        self.change(usb.EMPTY, on=1 << fifo)
        for at in range(0, len(data), 4):
            self.write(usb.FIFOS[fifo], int.from_bytes(data[at:at + 4].ljust(4, b"\0"), "big"))
        self.change(base, on=1 << 27)


class UsbDevice(UsbRegisters):
    """usb.py. The computer is the test."""

    def test_when_the_computer_sees_the_phone(self):
        self.start()
        self.host.came.assert_called_once_with()
        for register, bit in ((usb.CONTROL, 1), (usb.SUPPLY, 1), (usb.PADS, 0x20)):
            with self.subTest(hex(register)):
                self.host.reset_mock()
                before = self.read(register)
                self.write(register, before ^ bit)
                self.host.gone.assert_called_once_with()
                self.assertIsNone(self.usb.take(0, 0))
                self.assertFalse(self.usb.request(0, bytes(8)))
                self.write(register, before)
                self.host.came.assert_called_once_with()
        self.change(usb.CONTROL, on=2)      # the driver plays with this one, and the disk clears it
        self.change(usb.CONTROL, off=2)
        self.host.came.assert_called_once_with()
        self.usb.attach(None)
        self.assertFalse(self.usb.shown)

    def test_block_reset(self):
        self.start()
        self.usb.bus_reset()
        self.usb.on_reset(6)                # of other blocks
        self.assertTrue(self.usb.shown)
        self.usb.on_reset(0x10)
        self.host.gone.assert_called_once_with()
        self.assertEqual([self.read(r) for r in (usb.CONTROL, usb.STATUS, self.OUT4)], [0, 0, 0])

    def test_bus_reset_interrupts(self):
        self.start()
        self.usb.bus_reset()
        self.assertEqual((self.read(usb.STATUS), self.m.lines[37]), (8, False))
        self.write(usb.ENABLE, 0x7f)
        self.assertTrue(self.m.lines[37])
        self.assertEqual(self.read(usb.CLEAR), 0)   # the handler sets its bit in what it reads there
        self.write(usb.CLEAR, 8)
        self.assertEqual((self.read(usb.STATUS), self.m.lines[37]), (0, False))

    def test_request_and_answer(self):
        """The eight bytes, the status of the endpoint, an answer of 18 bytes in
        words, and the address, which the block takes by itself."""
        self.start()
        self.assertTrue(self.usb.request(0, bytes.fromhex("8006000100001200")))
        self.assertEqual((self.read(self.EP0 + 0x1c), self.read(self.EP0 + 0x20)), (0x01000680, 0x00120000))
        self.assertEqual((self.read(usb.STATUS), self.read(self.EP0 + 0x2c), self.m.lines[37]), (0x100, 0x100, True))
        self.assertIsNone(self.usb.take(0, 0))
        self.write(self.EP0 + 0x30, 0x3fff)
        self.assertFalse(self.m.lines[37])
        self.fill(self.EP0 + 0x24, 0, bytes(range(18)))
        self.assertEqual(self.usb.take(0, 0), bytes(range(18)))
        self.assertEqual(self.read(self.EP0 + 0x2c), 0x201)
        self.assertIsNone(self.usb.take(0, 0))
        self.usb.request(0, bytes.fromhex("0005070000000000"))
        self.assertFalse(self.usb.acknowledged(0))      # not before the firmware has seen it
        self.write(self.EP0 + 0x30, 0x3fff)
        self.assertTrue(self.usb.acknowledged(0))
        self.assertFalse(self.usb.request(0, bytes(8)))
        self.assertTrue(self.usb.request(7, bytes(8)))
        self.usb.bus_reset()
        self.assertTrue(self.usb.request(0, bytes(8)))

    def test_long_answer(self):
        """As 0x040080cc has it: the length once, then packet by packet, each
        after bit 0 says that the last is out."""
        self.start()
        self.write(self.EP0, 130)
        data = bytes(range(130))
        for at, size, status in ((0, 64, 1), (64, 64, 1), (128, 2, 0x201)):
            self.fill(self.EP0 + 0x24, 0, data[at:at + size], size)
            self.write(self.EP0 + 0x30, 0x3fff)
            self.assertEqual(self.usb.take(0, 0), data[at:at + size])
            self.assertEqual(self.read(self.EP0 + 0x2c), status)

    def test_data_of_a_request(self):
        self.start()
        self.usb.request(0, bytes.fromhex("2120000000000700"))
        self.assertTrue(self.usb.give(0, 0, b"1234567"))
        self.assertEqual(self.read(self.EP0 + 0x2c), 0x301)
        self.assertEqual([self.read(usb.FIFOS[1]) for _ in range(3)], [0x31323334, 0x35363700, 0])

    def test_sending(self):
        """The computer asks in vain first: that is when the driver sends (0x040084ce)."""
        self.start()
        self.assertIsNone(self.usb.take(0, 1))
        self.assertEqual((self.read(self.IN1 + 0x10), self.read(usb.STATUS)), (1 << 13, 0))
        self.change(self.IN1 + 0xc, on=1 << 13)
        self.assertEqual((self.read(usb.STATUS), self.m.lines[37]), (0x200, True))
        self.change(self.IN1 + 0x14, on=1 << 13)
        self.fill(self.IN1, 2, b"hello")
        self.assertEqual(self.usb.take(0, 1), b"hello")
        self.assertEqual((self.read(self.IN1 + 0x10), self.read(self.IN1) >> 27 & 1), (0x201, 0))
        self.fill(self.IN3, 4, b"")
        self.assertEqual(self.usb.take(0, 3), b"")
        self.assertIsNone(self.usb.take(0, 2))      # that one receives

    def test_receiving(self):
        """Nor does it take anything before the driver has seen that something
        is to come (0x040085ca), and nothing after a transfer."""
        self.start()
        for base, endpoint, fifo, bit in ((self.OUT2, 2, 3, 10), (self.OUT4, 4, 5, 12)):
            self.assertFalse(self.usb.give(0, endpoint, b"x"))
            self.assertEqual(self.read(base + 0x10), 1 << 12)
            self.write(base + 0x14, 1 << 12)
            self.write(base + 8, 128)
            self.change(base, on=1 << 28)
            self.assertTrue(self.usb.give(0, endpoint, bytes(64)))
            self.assertEqual((self.read(base + 0x10), self.read(base + 4), self.read(base) & 0x7ff), (1, 64, 64))
            self.assertFalse(self.usb.give(0, endpoint, b"abcde"))      # the FIFO is full
            for _ in range(16):
                self.read(usb.FIFOS[fifo])
            self.assertTrue(self.usb.give(0, endpoint, b"abcde"))
            self.assertEqual((self.read(usb.STATUS), self.read(base + 4), self.read(base) & 0x7ff), (1 << bit, 69, 5))
            self.assertEqual([self.read(usb.FIFOS[fifo]) for _ in range(2)], [0x61626364, 0x65000000])
            self.assertFalse(self.usb.give(0, endpoint, b"x"))
            self.change(base, on=1 << 28)
            self.usb.give(0, endpoint, b"x")
            self.assertEqual(self.read(base + 4), 1)
            self.write(base + 0x14, 0x3fff)

    def test_request_lines(self):
        """Lines 12 to 17 of the DMA: room for 32 bytes, or something there."""
        self.start()
        self.assertEqual([self.lines[12 + n] for n in range(6)], [True, False] * 3)
        for n, room in ((8, True), (1, False)):
            for _ in range(n):
                self.write(usb.FIFOS[2], 0)
            self.assertEqual(self.lines[14], room)
        self.write(usb.EMPTY, 1 << 2)
        self.assertEqual((self.lines[14], self.read(usb.EMPTY)), (True, 0))
        self.change(self.OUT4, on=1 << 28)
        self.usb.give(0, 4, b"12345")
        self.assertEqual((self.lines[15], self.lines[17]), (False, True))
        self.read(usb.FIFOS[5])
        self.assertTrue(self.lines[17])
        self.read(usb.FIFOS[5])
        self.assertFalse(self.lines[17])


class UsbComputer(UsbRegisters):
    """usbhost.py: a phone that knows only its registers, as the firmware's
    interrupt handler sees them, against the simulated computer."""
    CONFIGURATION = bytes.fromhex("0902200001010480320904000002080650040705810240000007050202400000")
    TEXTS = {0: b"\x04\x03\x09\x04", 1: b"\x06\x03Q\0q\0", 2: b"\x06\x03Z\0z\0", 3: b"\x0a\x03S\0E\0C\0R\0"}

    def setUp(self):
        super().setUp()
        self.log, self.asked, self.then = [], [], None
        self.usb.attach(usbhost.Computer(self.m, self.usb, self.log.append, lambda computer: self.then(computer) if self.then else iter(())))

    def answer(self, request):
        kind, code, index, what = request[0], request[1], request[2], request[3]
        if kind != 0x80 or code != 6:
            return None
        return {1: bytes.fromhex("120100020000004082170d3c0001010203") + b"\1", 2: self.CONFIGURATION, 3: self.TEXTS.get(index)}[what]

    def serve(self, ms, answer=None):
        """Lets time pass; line 37 has the phone look at endpoint 0."""
        for _ in range(ms * 20):
            self.m.pass_ms(0.05)
            if self.m.lines.get(37) and self.read(self.EP0 + 0x2c) & 0x100:
                request = b"".join(self.read(self.EP0 + off).to_bytes(4, "little") for off in (0x1c, 0x20))
                self.write(self.EP0 + 0x30, 0x3fff)
                self.asked.append(request)
                data = (answer or self.answer)(request)
                if data is not None:
                    self.fill(self.EP0 + 0x24, 0, data[:request[6] | request[7] << 8])

    def test_enumerates(self):
        self.start()
        self.serve(400)
        self.assertEqual([request[:4].hex() for request in self.asked],
                         ["80060001", "00050500", "80060001", "80060002", "80060002", "80060003", "80060103", "80060203", "00090100"])
        self.assertEqual(self.usb.address, usbhost.ADDRESS)
        self.assertEqual(self.usb.host.interfaces, [usbhost.Interface(0, 8, 1, 2)])
        self.assertIn("device 1782:3c0d is configured: interface 0 class 08, endpoint 1 sends, 2 receives", self.log)
        self.change(usb.SUPPLY, on=1)
        self.assertEqual((self.log[-1], self.usb.host.interfaces), ("the phone is gone", []))
        self.assertEqual(self.m.events, [])

    def test_tells_no_texts(self):
        """Not even the serial number's index is asked for."""
        self.start()
        self.serve(400)
        self.assertNotIn(3, [request[2] for request in self.asked if request[3] == 3])
        for text in ("Qq", "Zz"):
            self.assertNotIn(text, "\n".join(self.log))

    def test_silent_phone(self):
        self.start()
        self.serve(3 * 6000, answer=lambda request: None)
        self.assertEqual((self.log.count("resets the bus"), self.log[-1][:7]), (3, "gave up"))
        self.assertEqual(self.m.events, [])

    def test_goes_on_with_data(self):
        """More than a packet both ways."""
        got = []

        def then(computer):
            yield from computer.send(2, bytes(100))
            got.append((yield from computer.receive(1, 5)))
        self.then = then
        self.start()
        self.write(self.OUT2 + 8, 100)
        self.change(self.OUT2, on=1 << 28)
        self.fill(self.IN1, 2, b"hello")
        self.serve(400)
        self.assertEqual(self.read(self.OUT2 + 4), 64)
        for _ in range(16):
            self.read(usb.FIFOS[3])
        self.serve(1)
        self.assertEqual((self.read(self.OUT2 + 4), got), (100, [b"hello"]))


class UsbOfThePhone(MachineCase):
    """The cable and the DMA, in a whole machine."""

    def test_plugs_in(self):
        m = self.machine(SPIN, "--computer")
        self.assertTrue(m.battery.plugged and m.usb.host)
        again = self.closing(m.successor())
        self.assertTrue(again.battery.plugged and again.usb.host)
        unplugged = self.closing(again.successor(charger=False))
        self.assertFalse(unplugged.battery.plugged or unplugged.usb.host)
        self.assertIsNone(self.machine(SPIN, "--charger").usb.host)

    def test_keys(self):
        m = self.run_machine(self.machine(SPIN, "--keys", "1:computer:2,5:charger:9", "--max-blocks", str(6 * MS)))
        self.assertTrue(m.battery.plugged)
        self.assertIsNone(m.usb.host)
        with contextlib.redirect_stdout(io.StringIO()):
            m.switch("computer", True)
        self.assertTrue(m.battery.plugged and m.usb.host)

    def test_dma_moves_the_data(self):
        """Channels as 0x04007d5e and 0x04007e38 set them up, for more than the FIFO holds."""
        m = self.machine(SPIN)
        out, back, size, data = 0x04010000, 0x04020000, 128, bytes(range(100))
        poke = lambda address, value: m.uc.mem_write(address, struct.pack("<I", value))
        m.uc.mem_write(out, data)
        with contextlib.redirect_stdout(io.StringIO()):
            m.switch("computer", True)
        m.usb.host.start(None)
        poke(usb.PADS, 0x20)
        poke(usb.CONTROL, 1)
        m.usb.host.start(None)

        def later(attempt):
            for _ in range(200):
                m.nblocks += 1
                m.run_events()
                if result := attempt():
                    return result

        def channel(n, line, source, target, fixed):
            base = dma.CH_BASE + dma.CH_STRIDE * n
            for off, value in ((dma.SRC, source), (dma.DST, target), (dma.FRAG, 32 << 1 if fixed == 1 else 32), (dma.BLK, size)):
                poke(base + off, value)
            m.regs[base + dma.FRAG] |= 2 << 30 | 2 << 28 | 1 << 26 | 1 << 20 | (fixed == 2) << 21
            poke(dma.ROUTES + 4 * line, n + 1)
            poke(base + dma.CFG, 1)
        channel(3, 14, out, usb.FIFOS[2], 2)
        poke(0x900000c8, len(data))
        poke(0x900000c0, 64 << 12 | 1 << 27)
        self.assertEqual(later(lambda: m.usb.take(0, 1)) + later(lambda: m.usb.take(0, 1)), data)
        channel(4, 15, usb.FIFOS[3], back, 1)
        poke(0x90000108, len(data))
        poke(0x90000100, 64 << 12 | 1 << 28)
        self.assertTrue(later(lambda: m.usb.give(0, 2, data[:64])) and later(lambda: m.usb.give(0, 2, data[64:])))
        later(lambda: False)
        self.assertEqual(bytes(m.uc.mem_read(back, size)), data.ljust(size, b"\0"))
        self.assertEqual(m.regs[0x90000100] >> 28 & 1, 0)


class UartRegisters(unittest.TestCase):
    """uart.py, with the registers written as the firmware does: 0x0402a3a6 sets
    a port up, 0x0402a2b8 answers its line."""
    BYTE_MS = 10 * 226 / 26_000

    def setUp(self):
        self.m = FakeMachine()
        self.asks, self.sent = {}, bytearray()
        self.m.dma = mock.Mock(request=lambda line, on: self.asks.__setitem__(line, bool(on)))
        self.port = uart.Uart(self.m, 1, self.sent.append)
        self.reads, self.writes = self.port.registers()

    def write(self, off, value):
        self.m.regs[self.port.base + off] = value
        if self.port.base + off in self.writes:
            self.writes[self.port.base + off](value)

    def read(self, off):
        at = self.port.base + off
        return self.reads[at]() if at in self.reads else self.m.regs.get(at, 0)

    def open(self, receive=0x30, send=8):
        for off, value in ((uart.FRAME, 0x1c), (uart.LEVELS, send << 8 | receive), (uart.CONTROL, 0x3e00 | receive),
                           (uart.DIVIDER, 226), (uart.DIVIDER_HIGH, 0), (uart.ENABLE, uart.RECEIVED | uart.QUIET)):
            self.write(off, value)

    def line(self):
        return self.m.lines[19]

    def test_the_time_a_byte_takes(self):
        # 8 bits, none for parity and one stop; 7, parity and 2 stops; 5, and a divider of more than 16 bits
        for frame, divider, high, bits in ((0x1c, 226, 0, 10), (0x3a, 226, 0, 11), (0x10, 0x1000, 1, 7)):
            with self.subTest(frame):
                self.write(uart.FRAME, frame)
                self.write(uart.DIVIDER, divider)
                self.write(uart.DIVIDER_HIGH, high)
                self.write(uart.SEND, 0x41)
                blocks = int(bits * (high << 16 | divider) * MS / 26_000)
                self.m.nblocks += blocks - 1
                self.assertEqual(self.read(uart.COUNTS), 0x100)
                self.m.nblocks += 1
                self.assertEqual(self.read(uart.COUNTS), 0)
        self.assertEqual(self.sent, b"AAA")
        self.assertEqual(self.m.events, [])     # it asks for no time when only the CPU looks

    def test_a_full_fifo_takes_no_more(self):
        self.open()
        for n in range(130):
            self.write(uart.SEND, n)
        self.assertEqual((self.read(uart.COUNTS), self.sent), (128 << 8, bytes(range(128))))
        self.m.pass_ms(2.5 * self.BYTE_MS)
        self.assertEqual(self.read(uart.COUNTS), 126 << 8)

    def test_interrupts_when_there_is_room(self):
        self.open(send=8)
        for n in range(20):
            self.write(uart.SEND, n)
        self.write(uart.ENABLE, uart.ROOM)
        self.assertEqual((self.line(), self.read(uart.MASKED)), (False, 0))
        self.m.pass_ms(11.5 * self.BYTE_MS)
        self.assertFalse(self.line())
        self.m.pass_ms(self.BYTE_MS)            # 8 are left
        self.assertEqual((self.line(), self.read(uart.MASKED)), (True, uart.ROOM))
        self.write(uart.CLEAR, uart.ROOM)       # as long as it is so, only turning it off helps
        self.assertTrue(self.line())
        self.write(uart.ENABLE, 0)
        self.assertEqual((self.line(), self.read(uart.MASKED), self.read(uart.STATUS)), (False, 0, uart.ROOM))

    def test_interrupts_at_the_level(self):
        self.open(receive=3)
        self.port.give(b"abcd")
        self.m.pass_ms(2.5 * self.BYTE_MS)
        self.assertEqual((self.read(uart.COUNTS), self.line()), (2, False))
        self.m.pass_ms(self.BYTE_MS)
        self.assertEqual((self.read(uart.MASKED), self.line()), (uart.RECEIVED, True))
        self.write(uart.CLEAR, uart.RECEIVED)
        self.assertTrue(self.line())
        self.assertEqual([self.read(uart.RECEIVE) for _ in range(3)], list(b"abc"))
        self.assertFalse(self.line())

    def test_a_few_bytes_and_then_nothing(self):
        """AT and Enter are fewer than the 48 bytes that the firmware waits for."""
        self.open()
        self.port.give(b"AT\r")
        self.m.pass_ms(3 * self.BYTE_MS)
        self.assertEqual((self.read(uart.COUNTS), self.line()), (3, False))
        self.m.pass_ms(3.2 * self.BYTE_MS)      # 31 bits
        self.assertEqual((self.read(uart.MASKED), self.line()), (uart.QUIET, True))
        self.write(uart.CLEAR, 0x20fc)
        self.assertFalse(self.line())
        self.assertEqual(self.read(uart.RECEIVE), 0x41)
        self.m.pass_ms(3.2 * self.BYTE_MS)      # the others are still there
        self.assertTrue(self.line())
        self.assertEqual((self.read(uart.RECEIVE), self.read(uart.RECEIVE)), (0x54, 0x0d))
        self.write(uart.CLEAR, 0x20fc)
        self.m.pass_ms(1)
        self.assertFalse(self.line())
        self.assertEqual(self.read(uart.RECEIVE), 0x0d)     # nothing new

    def test_the_other_end_waits_for_room(self):
        self.open()
        data = bytes(range(200))
        self.port.give(data)
        self.m.pass_ms(300 * self.BYTE_MS)
        self.assertEqual(self.read(uart.COUNTS), 128)
        got = bytearray()
        while count := self.read(uart.COUNTS):
            got += bytes(self.read(uart.RECEIVE) for _ in range(count))
            self.m.pass_ms(2 * self.BYTE_MS)
        self.assertEqual(got, data)

    def test_asks_the_dma(self):
        self.open(receive=2)
        self.write(uart.SEND, 1)
        self.assertEqual(self.asks, {dma.UART1_SEND: False, dma.UART1_RECEIVE: False})
        self.write(uart.CONTROL, 0x3e00 | uart.BY_DMA)
        self.assertFalse(self.asks[dma.UART1_SEND])
        self.m.pass_ms(1.1 * self.BYTE_MS)
        self.assertTrue(self.asks[dma.UART1_SEND])
        self.port.give(b"xy")
        for wanted in (False, True):
            self.m.pass_ms(self.BYTE_MS)
            self.assertEqual(self.asks[dma.UART1_RECEIVE], wanted)
        self.read(uart.RECEIVE)
        self.assertFalse(self.asks[dma.UART1_RECEIVE])

    def test_reset(self):
        self.open()
        self.port.give(b"abc")
        self.m.pass_ms(10 * self.BYTE_MS)
        self.write(uart.SEND, 1)
        self.assertTrue(self.line())
        self.port.on_reset()
        self.assertEqual((self.read(uart.COUNTS), self.read(uart.ENABLE), self.read(uart.STATUS), self.line()),
                         (0, 0, uart.ROOM, False))


class UartsOfThePhone(MachineCase):
    """What is at the other end, in a whole machine."""

    def test_logs_and_script(self):
        # for ever: sends each byte that came on UART 0 to UART 1
        echo = [0xe3a00483, 0xe3a01321, 0xe590200c, 0xe31200ff, 0x15902004, 0x15812000, 0xeafffffa]
        m = self.run_machine(self.machine(echo, "--uart-send", r"1:0:AT\r", "--uart-send", "3:0:x", "--max-blocks", str(5 * MS)))
        self.assertFalse(m.failed, m.stop_reason)
        self.assertEqual([(self.dir / "out" / f"uart{n}.log").read_bytes() for n in (0, 1)], [b"", b"AT\rx"])

    def test_resets(self):
        m = self.machine(SPIN)
        for port in m.uarts.ports:
            port.on_send(0x41)
        m.uc.mem_write(0x8b001068, struct.pack("<I", 1 << 3))
        self.assertEqual([port.counts() for port in m.uarts.ports], [0x100, 0])

    def test_terminal(self):
        with contextlib.redirect_stdout(io.StringIO()) as said:
            m = self.closing(emu.Machine(self.args(SPIN, "--terminal", "0")))
        terminal = m.terminals[0]
        self.addCleanup(terminal.close)
        self.assertIn(f"UART 0: {terminal.path}\n", said.getvalue())
        for machine in (m, None):
            if not machine:         # the same one, after the phone was switched off and on
                with contextlib.redirect_stdout(io.StringIO()) as said:
                    machine = self.closing(m.successor())
                self.assertEqual((machine.terminals, said.getvalue()), ([terminal], ""))
            program = os.open(terminal.path, os.O_RDWR | os.O_NOCTTY)
            try:
                os.write(program, b"AT\r")
                coming, end = machine.uarts.ports[0].coming, time.monotonic() + 5
                while len(coming) < 3 and time.monotonic() < end:
                    machine.input_ready.wait(0.1)
                    machine.take_inputs()
                self.assertEqual(bytes(coming), b"AT\r")
                for byte in b"\r\nOK\xff":
                    machine.uarts.ports[0].on_send(byte)
                shown = b""
                while len(shown) < 5:       # it can come in pieces
                    shown += os.read(program, 16)
                self.assertEqual(shown, b"\r\nOK\xff")
            finally:
                os.close(program)

    def test_nobody_reads_the_terminal(self):
        terminal = uart.Terminal(1)
        self.addCleanup(terminal.close)
        for _ in range(300):
            terminal.show(bytes(1024))      # returns, though nothing takes it

    def test_serial_ports(self):
        """0x04005c7e gets a device only when it was to have none, and only with the option."""
        def opened(mode, *options):
            m = self.machine(SPIN, *options)
            # mov r0, #1; mov r1, #mode; ldr pc, [pc, #-4]; and there, in Thumb code, b to itself
            code = [0xe3a00001, 0xe3a01000 | mode, 0xe51ff004, uart.SERIAL_OPEN | 1]
            m.uc.mem_write(0x04100000, struct.pack("<4I", *code))
            m.uc.mem_write(uart.SERIAL_OPEN, struct.pack("<H", 0xe7fe))
            with contextlib.redirect_stdout(io.StringIO()):
                m.set_remap(False)
            m.uc.emu_start(0x04100000, 0, count=12)
            return m.reg(emu.arm.UC_ARM_REG_R1)
        self.assertEqual((opened(0xff), opened(0xff, "--serial-ports"), opened(5, "--serial-ports")), (0xff, 1, 5))


class SimCard(MachineCase):
    """The test card of simcard.py, and when it is in the phone."""

    def test_answers(self):
        fast = simcard.TestCard(fast=True)
        self.assertEqual(fast.reset(), b"\x3b\x14\x94TEST")
        wish = b"\xff\x10\x94\x7b"
        self.assertEqual(b"".join(map(fast.receive, wish)), wish)       # agreed
        self.assertEqual(b"".join(map(fast.receive, b"\xa0\xff\0\0\0")), b"\x6d\0")
        card = simcard.TestCard()
        self.assertEqual(card.reset(), simcard.ANSWER_TO_RESET)

        def command(header, data=b""):
            return b"".join(card.receive(byte) for byte in bytes(header) + data)
        length = len(simcard.MASTER_FILE_STATUS)
        self.assertEqual(command((0xa0, 0xa4, 0, 0, 2), b"\x7f\x20"), b"\xa4\x94\x04")
        self.assertEqual(command((0xa0, 0xc0, 0, 0, 4)), b"\x67\0")
        self.assertEqual(command((0xa0, 0xa4, 0, 0, 2), b"\x3f\0"), bytes([0xa4, 0x9f, length]))
        self.assertEqual(command((0xa0, 0xf2, 0, 0, 2)), b"\xf2" + simcard.MASTER_FILE_STATUS[:2] + b"\x90\0")
        self.assertEqual(command((0xa0, 0xb0, 0, 0, 1)), b"\x6d\0")
        self.assertEqual(simcard.MASTER_FILE_STATUS[12], length - 13)       # as GSM 11.11 has it

    def test_only_when_asked_for(self):
        """--sim-card puts one in, new or from a file; without it nothing is there, not even its log."""
        with tempfile.TemporaryDirectory() as folder:
            kept = Path(folder) / "card.json"
            for options_, kind, path in (([], type(None), None), (["--sim-card"], simcard.Card, None),
                                         (["--sim-card", str(kept)], simcard.Card, kept)):
                with self.subTest(options_):
                    m = self.machine(LOOP_WFI, *options_)
                    self.assertIsInstance(m.sim.card, kind)
                    self.assertEqual(getattr(m.sim.card, "path", None), path)
                    self.assertEqual((m.args.out / "sim.log").exists(), bool(options_))

    def test_stays_when_the_phone_starts_again(self):
        """The same card, with what the phone wrote on it; its log goes to the new boot's directory."""
        m = self.machine(LOOP_WFI, "--sim-card")
        m.sim.card.pins[1].on = False
        with contextlib.redirect_stdout(io.StringIO()):
            m.finish()
            after = m.successor()
        self.assertIs(after.sim.card, m.sim.card)
        after.sim.card.reset()
        after.sim_log.flush()
        self.assertIn("reset", (after.args.out / "sim.log").read_text())


class Coverage(MachineCase):
    """The made-up network around the phone (cell.py)."""

    def test_only_when_asked_for(self):
        """--cell starts it, as loud as it says; without it there is no cell, and not even a log."""
        for options_, level in (([], None), (["--cell"], 50), (["--cell", "-90"], 20)):
            with self.subTest(options_):
                m = self.machine(LOOP_WFI, *options_)
                self.assertEqual(m.network is None, level is None)
                self.assertEqual([channel for channel in m.dsp.cells], [20, 33] if options_ else [])
                self.assertEqual((m.args.out / "network.log").exists(), bool(options_))
                if options_:
                    self.assertEqual(m.dsp.cells[20].level, level << 4)
        for wrong in ("-111", "-46", "loud"):
            with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
                self.machine(LOOP_WFI, "--cell", wrong)

    def test_somebody_calls(self):
        """--ring, and the live window's key, by inject(): nobody is called who isn't registered."""
        for options_, wanted in ((["--cell", "--ring", "1"], "+15550100199 calls, but the phone isn't registered"), ([], "there is no network")):
            m = self.machine(LOOP_WFI, *options_, "--max-blocks", str(5 * MS))
            m.inject("ring", callcontrol.NUMBER)
            with contextlib.redirect_stdout(io.StringIO()) as out:
                m.run()
            self.assertEqual(out.getvalue().count(wanted), 1 + ("--ring" in options_))
        m = self.machine(LOOP_WFI, "--cell")
        m.network.members["001010000000001"].registered = True
        m.ring("5550123")
        self.assertEqual(len(m.network.called["001010000000001"]), 1)

    def test_what_is_heard_and_said(self):
        """The two ends of a call get the sounds of the command line, and what comes there goes to files, in each start."""
        m = self.machine(LOOP_WFI, "--cell", "--voice", "1000hz", "--microphone", "440hz")
        with contextlib.redirect_stdout(io.StringIO()):
            m.finish()
            after = m.successor()
        calls_ = after.network.calls
        self.assertEqual((calls_.voice, after.dsp.speech.microphone), (m.args.voice, m.args.microphone))
        calls_.heard([1, 2, 3])
        after.heard.close()
        self.assertEqual(speech.voice(str(after.args.out / "heard.wav")).all.tolist(), [1, 2, 3])
        self.assertFalse((m.args.out / "heard.wav").exists())

    def test_stays_when_the_phone_starts_again(self):
        """The same network, which knows who registered, and whose time went on."""
        m = self.machine(LOOP_WFI, "--cell")
        m.network.cells[0].downlink(1_234_567)
        with contextlib.redirect_stdout(io.StringIO()):
            m.finish()
            after = m.successor()
        self.assertIn("network: Made-up Net, registered: nobody", (m.args.out / "report.txt").read_text())
        self.assertIs(after.network, m.network)
        self.assertIs(after.dsp.cells[20], m.network.cells[0])
        self.assertEqual(after.dsp.cells[20].frame(0), 1_234_567)
        after.network.note("phone", b"\x05\x1b")
        after.network_log.flush()
        self.assertIn("phone    TMSI REALLOCATION COMPLETE  051b", (after.args.out / "network.log").read_text())


class SdHost(unittest.TestCase):
    """sdio.py, with the registers written as the firmware's driver does
    (user 0x827d094, kern 0x4080466, 0x408053e), and the card of sdcard.py."""
    READ_LIST, WRITE_LIST = 0x76, 0x72      # what the driver has for CMD18 and CMD25 (user 0x81529e8)
    MEMORY = 0x04000000

    def setUp(self):
        self.m = FakeMachine()
        self.memory = bytearray(0x4000)
        self.m.uc = mock.Mock(mem_write=self.store)
        self.m.read_span = lambda address, length: bytes(self.memory[address - self.MEMORY:][:length])
        self.sdio = sdio.Sdio(self.m)
        self.reads, self.writes = self.sdio.registers()

    def store(self, address, data):
        self.memory[address - self.MEMORY:address - self.MEMORY + len(data)] = data

    def write(self, register, value):
        self.m.regs[register] = value
        if register in self.writes:
            self.writes[register](value)

    def read(self, register):
        return self.reads[register]() if register in self.reads else self.m.regs.get(register, 0)

    def line(self):
        return self.m.lines.get(sdio.IRQ_LINE, False)

    def clock(self, divider=1):
        self.write(sdio.CLOCK, divider << 8 | sdio.CLOCK_ON | sdio.CLOCK_TO_CARD)

    def send(self, number, argument=0, kind=sdio.SHORT, data=0, shown=0xffffffff, ms=1):
        """A command, and what the status is a while later."""
        self.write(sdio.STATUS, 0xffffffff)
        self.write(sdio.SHOWN, shown)
        self.write(sdio.RAISED, shown)
        self.write(sdio.ARGUMENT, argument)
        # the driver's bits for the data, turned into the register's (kern 0x408053e)
        flags = sum(1 << to for bit, to in ((1, 5), (2, 4), (3, 2), (4, 1), (5, 0), (6, 21)) if data >> bit & 1)
        self.write(sdio.COMMAND, number << 24 | kind << 16 | flags)
        self.m.pass_ms(ms)
        return self.read(sdio.STATUS)

    def start(self):
        """Brings the card to where it can be read, as user 0x80ec154 does."""
        card = sdcard.TestCard()
        self.sdio.insert(card)
        self.clock()
        self.send(0, kind=sdio.NO_ANSWER)
        for _ in range(2):
            self.send(55)
            self.send(41, 0x40ff8000)
        self.send(2, kind=sdio.LONG)
        self.send(3)
        self.address = self.read(sdio.ANSWER) & 0xffff0000
        self.send(9, self.address, kind=sdio.LONG)
        self.send(7, self.address, kind=sdio.SHORT_BUSY)
        return card

    def test_empty_slot(self):
        """A command without an answer is done; for the others none comes."""
        self.clock()
        self.assertEqual(self.send(0, kind=sdio.NO_ANSWER), sdio.COMMAND_DONE)
        self.assertEqual(self.send(8, 0x1aa), sdio.TIMEOUT | sdio.ERROR)

    def test_the_wait_goes_by_the_cards_clock(self):
        self.clock(0x40)                # 375 kHz, what the driver starts with
        self.assertEqual(self.send(8, ms=0.29), 0)
        self.m.pass_ms(0.02)            # 112 periods are 0.299 ms
        self.assertEqual(self.read(sdio.STATUS), sdio.TIMEOUT | sdio.ERROR)

    def test_line(self):
        self.clock()
        self.send(0, kind=sdio.NO_ANSWER)
        self.assertTrue(self.line())
        self.assertEqual(self.read(sdio.SLOTS), 1)
        self.write(sdio.RAISED, 0)
        self.assertFalse(self.line())
        self.assertEqual(self.read(sdio.SLOTS), 0)
        self.write(sdio.RAISED, 1)
        self.assertTrue(self.line())
        self.write(sdio.STATUS, sdio.COMMAND_DONE)
        self.assertFalse(self.line())
        self.assertEqual(self.read(sdio.STATUS), 0)
        self.assertEqual(self.send(0, kind=sdio.NO_ANSWER, shown=sdio.TIMEOUT), 0)      # it isn't to show

    def test_no_clock_no_command(self):
        self.write(sdio.CLOCK, sdio.CLOCK_ON)
        self.assertEqual(self.read(sdio.CLOCK), sdio.CLOCK_ON | sdio.CLOCK_STEADY)
        self.assertEqual(self.send(0, kind=sdio.NO_ANSWER), 0)
        self.write(sdio.CLOCK, 0)
        self.assertEqual(self.read(sdio.CLOCK), 0)

    def test_resets(self):
        """Bits 24 to 26 clear themselves; one part's reset ends what it does
        and leaves the settings, the whole one's doesn't."""
        for reset, kept in ((sdio.RESET_COMMAND, True), (sdio.RESET_DATA, True), (sdio.RESET_ALL, False)):
            with self.subTest(hex(reset)):
                self.clock()
                self.write(sdio.HOST, sdio.LINES_4)
                self.send(8, ms=0)
                self.write(sdio.CLOCK, self.read(sdio.CLOCK) | reset)
                self.assertFalse(self.read(sdio.CLOCK) & reset)
                self.m.pass_ms(1)
                self.assertEqual(self.read(sdio.STATUS), 0)
                self.assertEqual([bool(self.read(r)) for r in (sdio.CLOCK, sdio.HOST, sdio.SHOWN)], [kept] * 3)
        self.clock()
        self.send(0, kind=sdio.NO_ANSWER)
        self.sdio.on_reset(1 << 9)          # another block's
        self.assertTrue(self.line())
        self.sdio.on_reset(sdio.AHB_RESET)
        self.assertFalse(self.line())
        self.assertEqual(self.read(sdio.CLOCK), 0)

    def test_starting_a_card(self):
        card = self.start()
        self.assertEqual(card.commands, [0, 55, 41, 55, 41, 2, 3, 9, 7])
        self.assertEqual(card.state, sdcard.SELECTED)
        words = [self.read(sdio.ANSWER + 4 * n) for n in range(4)]      # of CMD9, but for the first
        self.assertEqual(words[1:], [int.from_bytes(sdcard.CSD[n:n + 4], "big") for n in (7, 3)]
                         + [int.from_bytes(sdcard.CSD[:3], "big")])
        self.assertEqual(self.send(13, self.address), sdio.COMMAND_DONE)
        self.assertEqual(self.read(sdio.ANSWER), sdcard.SELECTED << 9 | 1 << 8)
        self.assertEqual(self.send(13, self.address + 0x10000), sdio.TIMEOUT | sdio.ERROR)     # another card's
        self.assertEqual(self.send(1), sdio.TIMEOUT | sdio.ERROR)       # an MMC's

    def test_data(self):
        """Written and read back, with a stop of the DMA where +0x04 says."""
        card = self.start()
        wanted = bytes(random.Random(1).randbytes(4 * sdcard.SECTOR))
        source, target, done = self.MEMORY + 0xc00, self.MEMORY + 0x2c00, sdio.COMMAND_DONE | sdio.DATA_DONE
        self.store(source, wanted)
        self.write(sdio.BLOCKS, 4 << 16 | sdcard.SECTOR)        # stops at each 4 KB
        for number, flags, address in ((25, self.WRITE_LIST, source), (18, self.READ_LIST, target)):
            self.write(sdio.ADDRESS, address)
            self.assertEqual(self.send(number, 77, data=flags), sdio.COMMAND_DONE | sdio.DMA_STOPPED)
            self.assertEqual(self.read(sdio.ADDRESS), address + 0x400)
            self.write(sdio.ADDRESS, address + 0x400)
            self.m.pass_ms(1)
            self.assertEqual(self.read(sdio.STATUS), done | sdio.DMA_STOPPED)
            self.assertEqual(self.send(12, kind=sdio.SHORT_BUSY), done)
        self.assertEqual(self.memory[0x2c00:0x3400], wanted)
        self.assertEqual(sorted(card.sectors), [77, 78, 79, 80])
        self.write(sdio.BLOCKS, 7 << 12 | 2 << 16 | sdcard.SECTOR)
        self.write(sdio.ADDRESS, target)
        self.assertEqual(self.send(18, 80, data=self.READ_LIST | 1 << 3), done)
        self.assertEqual(self.memory[0x2c00:0x3000], wanted[-sdcard.SECTOR:] + bytes(sdcard.SECTOR))
        self.assertEqual((card.commands[-1], card.state), (12, sdcard.SELECTED))        # that bit has it sent
        self.assertEqual(self.send(17, sdcard.SECTORS, data=0x64), sdio.TIMEOUT | sdio.ERROR)

    def test_four_lines(self):
        """Four lines take a quarter of the time for a sector."""
        self.start()
        self.write(sdio.BLOCKS, 7 << 12 | 1 << 16 | sdcard.SECTOR)
        for lines, ms in ((0, 0.18), (sdio.LINES_4, 0.05)):        # 4210 and 1138 periods of 24 MHz
            with self.subTest(lines):
                self.write(sdio.HOST, lines)
                self.write(sdio.ADDRESS, self.MEMORY)
                self.assertFalse(self.send(17, data=0x64, ms=ms - 0.01) & sdio.DATA_DONE)
                self.m.pass_ms(0.01)
                self.assertTrue(self.read(sdio.STATUS) & sdio.DATA_DONE)

    def test_speeds(self):
        """The 64 bytes by which user 0x80ec892 chooses the fast mode."""
        self.start()
        self.write(sdio.BLOCKS, 7 << 12 | 1 << 16 | 64)
        self.write(sdio.ADDRESS, self.MEMORY)
        self.assertEqual(self.send(6, 0x80fffff1, data=0x64), sdio.COMMAND_DONE | sdio.DATA_DONE)
        self.assertTrue(self.memory[13] & 2)
        self.assertEqual(self.memory[16] & 0xf, sdcard.FAST)

    def test_data_without_the_dma(self):
        self.start()
        self.write(sdio.BLOCKS, 1 << 16 | sdcard.SECTOR)
        self.assertEqual(self.send(17, data=0x44), sdio.COMMAND_DONE)
        self.assertEqual(self.m.notes, ["SD host: data without the DMA"])


class MemoryCard(MachineCase):
    def test_only_when_asked_for(self):
        for options_, kind in (([], type(None)), (["--memory-card"], sdcard.TestCard)):
            with self.subTest(options_):
                m = self.machine(LOOP_WFI, *options_)
                self.assertIsInstance(m.sdio.card, kind)

    def test_reset_by_the_chip(self):
        m = self.run_machine(self.machine([*poke(sdio.HOST, sdio.LINES_4), *poke(0x20501040, sdio.AHB_RESET), *LOOP_WFI],
                                          "--max-blocks", str(MS)))
        self.assertEqual(m.regs[sdio.HOST], 0)


class PowerChip(unittest.TestCase):
    """The PMIC's EIC, interrupt sources, resets and power-off."""
    IRQ = 1 << 5

    def setUp(self):
        self.m = FakeMachine()
        self.p = pmic.Pmic(self.m, datetime.datetime(2026, 1, 1))
        self.reads, self.writes = self.p.analog_reads(), self.p.registers()[1]
        self.level = 0
        self.m.eic_inputs = lambda: self.level

    def write(self, addr, value):
        self.m.regs[addr] = value
        if addr in self.writes:
            self.writes[addr](value)

    def eic(self, off, value=None):
        if value is None:
            return self.reads[pmic.EIC_BASE + off]()
        self.write(pmic.EIC_BASE + off, value)

    def set_level(self, level):
        self.level = level
        self.p.update()

    def open_line(self, line, ms):
        """As the firmware's driver does (0x00020b52)."""
        self.write(pmic.ANA_INT_EN, self.IRQ)
        self.eic(eic.IEV, 1 << line)
        self.eic(eic.TIME + 4 * line, ms | eic.TIME_ON)
        self.eic(eic.IE, 1 << line)
        self.eic(eic.TRIG, 1 << line)

    def test_a_level_has_to_last(self):
        self.open_line(1, 50)
        self.set_level(2)
        self.m.pass_ms(49)
        self.assertEqual(self.eic(eic.MIS), 0)
        self.set_level(0)
        self.m.pass_ms(5)
        self.set_level(2)
        self.m.pass_ms(49)
        self.assertEqual(self.eic(eic.MIS), 0)
        self.m.pass_ms(1)
        self.assertEqual(self.eic(eic.MIS), 2)
        self.assertTrue(self.m.lines[pmic.ANA_IRQ_LINE])

    def test_one_interrupt_for_a_trigger(self):
        self.open_line(1, 0)
        self.set_level(2)
        self.eic(eic.CLR, 2)
        self.m.pass_ms(1000)
        self.assertFalse(self.m.lines[pmic.ANA_IRQ_LINE])
        self.eic(eic.TRIG, 2)
        self.assertTrue(self.m.lines[pmic.ANA_IRQ_LINE])
        self.assertEqual(self.eic(eic.TRIG), 0)

    def test_only_shown_lines_have_a_level(self):
        self.level = 0x102
        self.assertEqual(self.eic(eic.DATA), 0)
        self.eic(eic.MASK, 2)
        self.assertEqual(self.eic(eic.DATA), 2)

    def test_sources_can_be_off(self):
        self.open_line(1, 0)
        self.set_level(2)
        self.write(pmic.ANA_INT_EN, 0)
        self.assertEqual(self.reads[pmic.ANA_INT_STS](), 0)
        self.assertFalse(self.m.lines[pmic.ANA_IRQ_LINE])
        self.write(pmic.ANA_INT_EN, self.IRQ)
        self.assertEqual(self.reads[pmic.ANA_INT_STS](), self.IRQ)

    def test_reset(self):
        self.open_line(1, 50)
        self.set_level(2)
        self.write(pmic.BLOCK_RESET, pmic.RESET_EIC)
        self.m.pass_ms(100)
        self.assertEqual(self.eic(eic.RIS), 0)
        self.assertEqual(self.m.regs[pmic.EIC_BASE + eic.IE], 0)

    def test_reset_cause_is_cleared_through_another_register(self):
        self.m.regs[pmic.RESET_CAUSE] = 1 << 7 | 1 << 11 | 1 << 12
        self.write(pmic.RESET_CONTROL, 1 << 14)
        self.assertEqual(self.reads[pmic.RESET_CAUSE](), 1 << 7 | 1 << 12)
        self.write(pmic.RESET_CONTROL, 1 << 15)
        self.assertEqual(self.reads[pmic.RESET_CAUSE](), 1 << 7)

    def test_only_all_supplies_unlocked_switch_it_off(self):
        off = []
        self.m.power_off = lambda: off.append(1)
        self.m.adi = adi.Adi(self.m, {})
        self.write(pmic.POWER_DOWN, 0x1f)
        self.write(adi.PWR_PROTECT, adi.PWR_KEY)
        self.write(pmic.POWER_DOWN, 0x20)
        self.write(pmic.POWER_DOWN, 0x04)
        self.assertEqual(off, [])
        self.write(pmic.POWER_DOWN, 0x3f)
        self.assertEqual(off, [1])


class WatchdogTimer(unittest.TestCase):
    def setUp(self):
        self.m = FakeMachine()
        self.m.regs[pmic.ANA_INT_EN] = 0
        self.restarts = []
        self.m.restart = lambda: self.restarts.append(self.m.nblocks // MS)
        self.w = watchdog.Watchdog(self.m)
        self.reads, self.writes = self.w.analog_reads(), self.w.registers()[1]

    def set(self, *pairs):
        """Between unlocking and locking it, as the firmware's driver."""
        for addr, value in ((watchdog.LOCK, watchdog.UNLOCK), *pairs, (watchdog.LOCK, 0x1aae)):
            self.writes[addr](value)

    def load(self, ticks):
        self.set((watchdog.LOAD_HI, ticks >> 16), (watchdog.LOAD_LO, ticks & 0xffff))

    def start(self, ticks, control=9):
        self.set((watchdog.CTRL, control), (watchdog.IRQ_HI, 1), (watchdog.IRQ_LO, 0xffff))
        self.load(ticks)
        self.set((watchdog.CTRL, control | watchdog.CTRL_RUN))

    def test_restarts_unless_fed(self):
        self.start(8 * watchdog.HZ)
        for _ in range(3):
            self.m.pass_ms(3000)
            self.load(8 * watchdog.HZ)
        self.assertEqual(self.reads[watchdog.INT_RAW](), 0)
        self.m.pass_ms(7999)
        self.assertEqual(self.restarts, [])
        self.assertEqual(self.reads[watchdog.INT_RAW](), 1)
        self.m.pass_ms(1)
        self.assertEqual(self.restarts, [17000])

    def test_feeding_leaves_no_stale_events(self):
        self.start(8 * watchdog.HZ)
        self.load(8 * watchdog.HZ)
        self.assertEqual(len(self.m.events), 2)

    def test_clear_and_stop(self):
        self.start(4 * watchdog.HZ)
        self.m.pass_ms(1)
        self.assertEqual(self.reads[watchdog.INT_RAW](), 1)
        self.set((watchdog.INT_CLR, 1), (watchdog.CTRL, 9))
        self.assertEqual(self.reads[watchdog.INT_RAW](), 0)
        self.m.pass_ms(60_000)
        self.assertEqual(self.restarts, [])

    def test_locked(self):
        self.start(watchdog.HZ)
        self.writes[watchdog.CTRL](0)
        self.m.pass_ms(1000)
        self.assertEqual(self.restarts, [1000])

    def test_without_restart(self):
        self.start(watchdog.HZ, control=1)
        self.m.pass_ms(5000)
        self.assertEqual(self.restarts, [])
        self.assertEqual(self.w.ticks(), 0)


class Keys(unittest.TestCase):
    def setUp(self):
        self.m = FakeMachine()
        self.k = keypad.Keypad(self.m, Path("no such file"), log=lambda line: None)
        self.write(keypad.INT_EN, 0xff)
        self.write(keypad.CTRL, keypad.ON)

    def write(self, off, value):
        self.m.regs[keypad.KPD_BASE + off] = value
        handler = self.k.registers()[1].get(keypad.KPD_BASE + off)
        if handler:
            handler(value)

    def test_press_release(self):
        m, k = self.m, self.k
        k.press("2")
        self.assertEqual(k.raw, 1)
        index = k.index["2"]
        self.assertEqual(k.status & 0xff, (index % 5) << 4 | index // 5)
        self.assertTrue(m.lines[keypad.IRQ_LINE])
        k.on_clr(0xff)
        self.assertFalse(m.lines[keypad.IRQ_LINE])
        k.release("2")
        self.assertEqual(k.raw, 1 << 4)

    def test_keys_count_while_it_is_on(self):
        self.k.press("1")
        self.write(keypad.CTRL, 0)
        self.k.on_clr(0xff)
        self.k.release("1")
        self.k.press("5")
        self.assertEqual(self.k.raw, 0)
        self.write(keypad.CTRL, keypad.ON)
        self.assertEqual(self.k.raw, 1 << 4 | 1)        # the first went up, and its slot is free for the other
        self.assertEqual(self.k.slots[0], "5")

    def test_each_stage_finds_a_held_key(self):
        """It resets the block, clears the interrupts and switches it on."""
        self.k.press("5")
        for _ in range(2):
            self.k.reset()
            self.assertEqual((self.k.raw, self.k.status), (0, 0))
            self.write(keypad.INT_CLR, 0xfff)
            self.write(keypad.CTRL, self.k.reg(keypad.CTRL) | keypad.ON)
            self.assertEqual(self.k.raw, 1)
            self.assertNotEqual(self.k.status & 0x77, 0)


class Fuses(unittest.TestCase):
    def test_a_word_comes_with_a_read(self):
        m = FakeMachine()
        fuses = efuse.Efuse(m)
        reads, writes = fuses.registers()

        def command(block, value):
            m.regs |= {efuse.BLOCK: block << 16 | block, efuse.COMMAND: value}
            writes[efuse.COMMAND](value)
            return reads[efuse.DATA]()
        self.assertEqual(command(6, 0), 0)
        self.assertEqual(command(6, efuse.READ), efuse.WORDS[6])
        self.assertEqual((m.regs[efuse.COMMAND], reads[efuse.STATUS]()), (0, 0))        # done
        self.assertEqual(command(5, 0), efuse.WORDS[6])                 # still that of the last read
        self.assertEqual(command(5, efuse.READ), efuse.WORDS[5])
        self.assertEqual(command(9, efuse.READ), 0)
        command(5, efuse.BURN)
        self.assertEqual((m.notes, fuses.words), (["burning fuse block 5"], efuse.WORDS))


class InterruptController(unittest.TestCase):
    def test_a_line_is_for_an_irq_or_a_fiq(self):
        """The driver turns it off on the one side and on on the other (0x000166d6, 0x000167bc)."""
        m = FakeMachine()
        m.clock = mock.Mock()
        c = irq.Intc(m)
        reads, writes = c.registers()
        bank = irq.INTC_BANKS[1]
        c.set_fiq(37, True)
        writes[bank + irq.FIQ_EN](1 << 5)
        writes[bank + irq.FIQ_EN](1 << 2)
        self.assertEqual([reads[bank + off]() for off in (irq.FIQ_EN, irq.FIQ_STS, irq.IRQ_EN)], [0x24, 0x20, 0])
        self.assertTrue(c.fiq_pending())
        writes[bank + irq.FIQ_DIS](1 << 5)
        writes[bank + irq.IRQ_EN](1 << 5)
        self.assertEqual([reads[bank + off]() for off in (irq.FIQ_EN, irq.FIQ_STS, irq.IRQ_EN)], [4, 0, 0x20])
        self.assertFalse(c.fiq_pending())


    def test_the_block_hook_knows_what_waits(self):
        """The bits of CPSR that would keep the CPU from taking it."""
        m = FakeMachine()
        m.clock = mock.Mock()
        c = irq.Intc(m)
        writes = c.registers()[1]
        bank = irq.INTC_BANKS[0]
        for act, waits in ((lambda: c.set_fiq(24, True), 0), (lambda: writes[bank + irq.FIQ_EN](1 << 24), arm_exc.CPSR_F),
                           (lambda: writes[bank + irq.IRQ_EN](1 << 12), arm_exc.CPSR_F),
                           (lambda: c.set_line(12, True), arm_exc.CPSR_F | arm_exc.CPSR_I),
                           (lambda: c.set_fiq(24, False), arm_exc.CPSR_I), (lambda: writes[bank + irq.IRQ_DIS](1 << 12), 0)):
            act()
            self.assertEqual(m.clock.pending, waits)


class Alarm(unittest.TestCase):
    """The alarm of the ms counter, used as the firmware does (0x00022c96, 0x00022ce6, 0x00022c48)."""
    LINE = "FIQ", counter.FIQ_LINE

    def setUp(self):
        self.m = FakeMachine()
        self.c = counter.Counter(self.m)
        self.reads, self.writes = self.c.registers()
        self.m.nblocks = 5 * MS + 7

    def write(self, addr, value):
        self.m.regs[addr] = value
        self.writes[addr](value)

    def set(self, ms):
        self.write(counter.TIME, self.reads[counter.MS]() + ms)
        self.write(counter.INT, self.reads[counter.INT]() | counter.INT_EN)

    def cancel(self):
        self.write(counter.INT, self.reads[counter.INT]() & ~counter.INT_EN)
        self.write(counter.INT, self.reads[counter.INT]() | counter.INT_CLR)

    def state(self):
        return self.c.rings, self.reads[counter.INT](), self.m.lines[self.LINE]

    def test_goes_off_and_is_cleared(self):
        self.set(6000)
        self.assertEqual(self.reads[counter.TIME](), 6005)
        self.m.nblocks = 6005 * MS - 1
        self.m.pass_ms(0)
        self.assertEqual(self.state(), (0, counter.INT_EN, False))
        self.m.nblocks += 1
        self.m.pass_ms(0)
        self.assertEqual(self.reads[counter.MS](), 6005)
        self.assertEqual(self.state(), (1, counter.INT_EN | counter.INT_RAW | counter.INT_STS, True))
        self.m.pass_ms(100)
        self.assertEqual(self.state()[2], True, "until it is cleared")
        self.write(counter.INT, 9)      # as the handler: it stays on, with a time that is past
        self.assertEqual(self.state(), (1, counter.INT_EN, False))
        self.m.pass_ms(60_000)
        self.assertEqual(self.state(), (1, counter.INT_EN, False))
        self.set(10)
        self.m.pass_ms(10)
        self.assertEqual(self.state()[::2], (2, True))

    def test_cleared_in_the_ms_it_goes_off(self):
        self.set(1)
        self.m.pass_ms(1)
        self.write(counter.INT, 9)
        self.m.pass_ms(1)
        self.assertEqual(self.state(), (1, counter.INT_EN, False))

    def test_set_again_in_time(self):
        """As the watch over the tasks does every 3 s (0x0403c000): with no
        stale event left, which would end the CPU's sleep."""
        for _ in range(5):
            self.set(6000)
            self.m.pass_ms(3000)
            self.assertEqual(len(self.m.events), 1)
            self.cancel()
            self.assertEqual(self.m.events, [])
        self.m.pass_ms(60_000)
        self.assertEqual(self.state(), (0, 0, False))
        self.set(6000)                  # the time that passed while it was off is forgotten
        self.assertEqual(self.state(), (0, counter.INT_EN, False))

    def test_the_counter_comes_round(self):
        self.m.nblocks = (1 << 32) * MS - 2 * MS
        self.set(5)
        self.m.regs[counter.TIME] &= 0xffffffff
        self.assertEqual(self.m.regs[counter.TIME], 3)
        self.write(counter.TIME, 3)
        self.m.pass_ms(4)
        self.assertEqual(self.c.rings, 0)
        self.m.pass_ms(1)
        self.assertEqual(self.c.rings, 1)


class HeadsetInput(unittest.TestCase):
    def test_a_headset_counts_after_its_time(self):
        """As the firmware opens the input (0x00020b52, 0x0403e3d2): 200 ms."""
        m = FakeMachine()
        e = eic.DigitalEic(m, headset=False)
        reads, writes = e.registers()

        def write(off, value):
            m.regs[e.base + off] = value
            writes[e.base + off](value)
        self.assertEqual(reads[e.base + eic.DATA](), 0)
        for off, value in ((eic.MASK, 2), (eic.IEV, 0), (eic.TIME + 4, eic.TIME_ON | 200), (eic.IE, 2), (eic.TRIG, 2)):
            write(off, value)
        self.assertEqual(reads[e.base + eic.DATA](), 2)
        e.set_headset(True)
        m.pass_ms(199)
        self.assertFalse(m.lines[eic.IRQ_LINE])
        m.pass_ms(1)
        self.assertTrue(m.lines[eic.IRQ_LINE])
        write(eic.CLR, 2)
        m.pass_ms(1000)
        self.assertFalse(m.lines[eic.IRQ_LINE])     # not again without a trigger
        e.reset()
        self.assertEqual(m.regs[e.base + eic.IE], 0)


class WakeInputs(unittest.TestCase):
    """The EIC at 0x8a001080: line 0 of the interrupt controller."""

    def setUp(self):
        self.m = FakeMachine()
        self.eic = eic.DigitalEic(self.m, headset=False)
        self.reads, self.writes = self.eic.registers()

    def write(self, off, value):
        self.m.regs[eic.LATCH_BASE + off] = value
        self.writes[eic.LATCH_BASE + off](value)

    def read(self, off):
        return self.reads[eic.LATCH_BASE + off]()

    def open(self, lines):
        """As 0x00020bba does for a UART."""
        self.write(eic.LATCH_LOW, lines)
        self.write(eic.LATCH_IE, lines)

    def test_a_start_bit_interrupts_until_it_is_cleared(self):
        self.open(eic.UART_0)
        self.assertFalse(self.m.lines[eic.LATCH_IRQ_LINE])
        self.eic.wake.set_level(eic.UART_0, False)
        self.eic.wake.set_level(eic.UART_0, True)
        self.assertTrue(self.m.lines[eic.LATCH_IRQ_LINE])
        self.assertEqual((self.read(eic.LATCH_RIS), self.read(eic.LATCH_MIS)), (1, 1))
        # as the handler does (0x0403e456): off, clear, on again
        self.write(eic.LATCH_IE, 0)
        self.assertFalse(self.m.lines[eic.LATCH_IRQ_LINE])
        self.assertEqual((self.read(eic.LATCH_RIS), self.read(eic.LATCH_MIS)), (1, 0))
        self.write(eic.LATCH_CLR, eic.UART_0)
        self.write(eic.LATCH_IE, eic.UART_0)
        self.assertFalse(self.m.lines[eic.LATCH_IRQ_LINE])
        self.assertEqual(self.read(eic.LATCH_CLR), 0)

    def test_a_level_that_stays_interrupts_again(self):
        self.open(eic.UART_1)
        self.eic.wake.set_level(eic.UART_1, False)
        self.write(eic.LATCH_CLR, eic.UART_1)
        self.assertTrue(self.m.lines[eic.LATCH_IRQ_LINE])

    def test_a_line_that_is_off_does_nothing(self):
        """As all are in this phone, whose firmware opens none."""
        self.open(eic.UART_1)
        self.eic.wake.set_level(eic.UART_0 | eic.UART_0_OTHER, False)
        self.assertFalse(self.m.lines[eic.LATCH_IRQ_LINE])
        self.assertEqual(self.read(eic.LATCH_RIS), 0)

    def test_the_other_polarity(self):
        self.write(eic.LATCH_LOW, 0)
        self.write(eic.LATCH_IE, 1 << 7)
        self.assertEqual(self.read(eic.LATCH_MIS), 1 << 7)

    def test_the_chip_resets_it_with_the_other(self):
        self.open(eic.UART_0)
        self.eic.wake.set_level(eic.UART_0, False)
        self.eic.reset()
        self.assertFalse(self.m.lines[eic.LATCH_IRQ_LINE])
        self.assertEqual([self.m.regs[eic.LATCH_BASE + off] for off in (eic.LATCH_IE, eic.LATCH_LOW)], [0, 0])
        self.assertEqual(self.read(eic.LATCH_RIS), 0)


class Regress(TempDir):
    """tests/regress.py on runs that went wrong."""

    def run_scenario(self, program, timeout=60):
        sys.path.insert(0, str(ROOT / "tests"))
        self.addCleanup(sys.path.remove, str(ROOT / "tests"))
        import regress
        (self.dir / "emu.py").write_text(program)
        with (mock.patch.object(regress, "ROOT", self.dir), mock.patch.object(regress, "OUT", self.dir / "out"),
              mock.patch.object(regress, "TIMEOUT_S", timeout)):
            return regress.run_scenario("tour")[0]

    def test_nonzero_exit(self):
        run = self.run_scenario("print('stop: block budget (1) used up', flush=True); raise SystemExit(1)")
        self.assertIn("exit status 1", run.failure)

    def test_timeout_with_partial_output(self):
        run = self.run_scenario("import sys, time; from pathlib import Path\n"
                                "out = Path(sys.argv[-1]); (out / 'audio.wav').write_bytes(b'RIFF')\n"
                                "(out / 'frames').mkdir(); (out / 'frames/a.png').write_bytes(b'x')\n"
                                "time.sleep(60)", timeout=0.25)
        self.assertIn("still running", run.failure)

    def test_no_update_in_a_worktree(self):
        sys.path.insert(0, str(ROOT / "tests"))
        self.addCleanup(sys.path.remove, str(ROOT / "tests"))
        import regress
        (self.dir / ".git").write_text("gitdir: elsewhere")
        with (mock.patch.object(regress, "ROOT", self.dir), mock.patch.object(regress, "run_scenario") as run,
              mock.patch.object(sys, "argv", ["regress.py", "--update"]),
              contextlib.redirect_stderr(io.StringIO()) as err, self.assertRaises(SystemExit)):
            regress.main()
        run.assert_not_called()
        self.assertIn("main checkout", err.getvalue())


class Worktree(unittest.TestCase):
    """tools/setup_worktree.py"""

    @classmethod
    def setUpClass(cls):
        cls._tmp = tempfile.TemporaryDirectory()
        cls.dir = Path(cls._tmp.name)
        cls.main, cls.tree = cls.dir / "main", cls.dir / "elsewhere" / "tree"
        cls.git("init", "-q", str(cls.main))
        (cls.main / ".gitignore").write_text((ROOT / ".gitignore").read_text())
        cls.git("-C", str(cls.main), "add", ".gitignore")
        cls.git("-C", str(cls.main), "-c", "user.name=test", "-c", "user.email=test", "-c", "commit.gpgsign=false",
                "commit", "-qm", "test")
        cls.git("-C", str(cls.main), "worktree", "add", "-q", str(cls.tree))

    @classmethod
    def tearDownClass(cls):
        cls._tmp.cleanup()

    def setUp(self):
        for path in (self.tree / "dump", self.tree / "tests", self.tree / "analysis",
                     self.dir / "dump", self.dir / "analysis", self.main / "tests"):
            if path.is_symlink() or path.is_file():
                path.unlink()
            elif path.is_dir():
                shutil.rmtree(path)
        self.dump = self.dir / "dump"
        self.dump.mkdir()
        for name in ("flash.bin", "bootrom.bin"):
            (self.dump / name).write_bytes(b"")
        (self.main / "tests" / "reference").mkdir(parents=True)
        (self.main / "tests" / "reference" / "run.json").write_text("recorded")
        patch = mock.patch.dict("os.environ", {"NOKIA_DUMP": ""})
        patch.start()
        self.addCleanup(patch.stop)

    @staticmethod
    def git(*args):
        return subprocess.run(["git", *args], check=True, capture_output=True, text=True).stdout

    def test_finds_the_main_checkout(self):
        for root in (self.main, self.tree):
            self.assertEqual(setup_worktree.main_checkout(root).resolve(), self.main.resolve())

    def test_dump_and_reference(self):
        """Both arrive, again after changes, and git ignores them."""
        reference = self.tree / "tests" / "reference" / "run.json"
        for _ in range(2):
            setup_worktree.link_dump(self.tree, setup_worktree.find_dump(self.main))
            setup_worktree.copy_reference(self.tree, self.main)
            self.assertEqual((self.tree / "dump").resolve(), self.dump.resolve())
            self.assertEqual(reference.read_text(), "recorded")
            self.assertEqual(self.git("-C", str(self.tree), "status", "--short"), "")
            reference.write_text("tampered with")

    def test_a_real_dump_is_left_alone(self):
        (self.tree / "dump").mkdir()
        with self.assertRaises(SystemExit):
            setup_worktree.link_dump(self.tree, self.dump)

    def test_no_dump(self):
        (self.dump / "flash.bin").unlink()
        with self.assertRaises(SystemExit):
            setup_worktree.find_dump(self.main)

    def test_analysis(self):
        (self.dir / "analysis").mkdir()
        lock = self.dir / "analysis" / "nokia.lock"
        lock.write_text("")
        with self.assertRaises(SystemExit):     # open in Ghidra
            setup_worktree.copy_analysis(self.tree, self.main)
        lock.unlink()
        (self.dir / "analysis" / "nokia.gpr").write_text("project")
        setup_worktree.copy_analysis(self.tree, self.main)
        self.assertEqual((self.tree / "analysis" / "nokia.gpr").read_text(), "project")
        self.assertEqual(self.git("-C", str(self.tree), "status", "--short"), "")



HOLD = """
import os, subprocess, sys, time
from pathlib import Path
sys.path.insert(0, sys.argv[1])
import headless
with headless.lock(Path(sys.argv[2])):
    if sys.argv[5] == "hand down":      # to a Ghidra, which goes on when this crashes
        subprocess.Popen([sys.executable, "-c", f"import os, time\\nwhile not os.path.exists({sys.argv[4]!r}): time.sleep(0.01)"],
                         pass_fds=headless.handed_down())
        Path(sys.argv[3]).write_text("held")
        os._exit(3)
    Path(sys.argv[3]).write_text("held")
    while not Path(sys.argv[4]).exists():
        time.sleep(0.01)
    if sys.argv[5] == "crash":
        os._exit(3)
"""

HELD = "import fcntl, os, sys\nfd = os.open(sys.argv[1], os.O_RDWR)\ntry:\n    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)\n" \
       "    print('free')\nexcept BlockingIOError:\n    print('held')\n"


class GhidraLock(TempDir):
    """tools/headless.py: one Ghidra run at a time, for all worktrees."""

    def setUp(self):
        super().setUp()
        self.path, self.go = self.dir / "ghidra.lock", self.dir / "go"
        patch = mock.patch.dict("os.environ", {headless.HOLDER: ""})
        patch.start()
        self.addCleanup(patch.stop)

    def holder(self, how="end"):
        """Another process that holds the lock until self.go exists."""
        held = self.dir / "held"
        held.unlink(missing_ok=True)
        other = subprocess.Popen([sys.executable, "-I", "-c", HOLD, str(ROOT / "tools"), self.path, held, self.go, how])
        self.addCleanup(other.wait)
        self.addCleanup(other.kill)
        while not held.exists():
            self.assertIn(other.poll(), (None, 3))
            time.sleep(0.01)
        return other

    def take(self):
        """Take and free the lock in a thread: what it said, and whether it
        has it after a while."""
        said, got = io.StringIO(), threading.Event()

        def take():
            with headless.lock(self.path, said):
                got.set()
        thread = threading.Thread(target=take)
        thread.start()
        return thread, said, got

    def held(self, **options):
        """What another process finds: whether the lock is held."""
        return subprocess.run([sys.executable, "-I", "-c", HELD, self.path], capture_output=True, text=True,
                              timeout=20, **options).stdout

    def wait_until(self, predicate, timeout=5.0):
        deadline = time.monotonic() + timeout
        while not predicate() and time.monotonic() < deadline:
            time.sleep(0.005)

    def test_waits_for_another_run(self):
        other = self.holder()
        self.assertTrue(self.path.read_text().startswith(f"{other.pid}\t"))
        thread, said, got = self.take()
        self.wait_until(lambda: "waiting for the Ghidra lock" in said.getvalue())
        self.assertFalse(got.wait(0.05))
        self.assertIn(f"waiting for the Ghidra lock ({self.path}): ", said.getvalue())
        self.assertIn(f"(PID {other.pid}, in ", said.getvalue())
        self.go.write_text("")
        self.assertTrue(got.wait(10))
        thread.join()
        self.assertEqual(other.wait(), 0)
        self.assertEqual(self.path.read_text(), "")      # freed, and nobody named

    def test_a_crashed_run_leaves_no_lock(self):
        self.go.write_text("")
        self.assertEqual(self.holder("crash").wait(), 3)
        self.assertNotEqual(self.path.read_text(), "")   # its name is still there
        said = io.StringIO()
        with headless.lock(self.path, said):
            self.assertEqual(self.path.read_text().split("\t")[0], str(os.getpid()))
        self.assertEqual(said.getvalue(), "")

    def test_a_ghidra_keeps_it_when_its_run_crashed(self):
        self.assertEqual(self.holder("hand down").wait(), 3)
        thread, said, got = self.take()
        self.wait_until(lambda: "waiting for the Ghidra lock" in said.getvalue())
        self.assertFalse(got.wait(0.05))
        self.assertIn("waiting for the Ghidra lock", said.getvalue())
        self.go.write_text("")      # the Ghidra ends
        self.assertTrue(got.wait(10))
        thread.join()

    def test_freed_on_failure(self):
        with self.assertRaisesRegex(ValueError, "failed"), headless.lock(self.path):
            raise ValueError("failed")
        thread, said, got = self.take()
        self.assertTrue(got.wait(10))
        thread.join()
        self.assertEqual(said.getvalue(), "")
        self.assertEqual(self.held(), "free\n")

    def test_held_again_inside_and_by_what_it_is_handed_down_to(self):
        code = f"import sys; sys.path.insert(0, {str(ROOT / 'tools')!r}); import headless, pathlib\n" \
               f"with headless.lock(pathlib.Path({str(self.path)!r})): print('inside', headless.handed_down())"
        with headless.lock(self.path), headless.lock(self.path):
            fd = headless.handed_down()[0]
            self.assertEqual(os.environ[headless.HOLDER], str(fd))
            self.assertEqual(subprocess.run([sys.executable, "-I", "-c", code], capture_output=True, text=True,
                                            timeout=20, pass_fds=(fd,)).stdout, f"inside ({fd},)\n")
            thread, said, got = self.take()     # nor another thread of the same process
            self.assertTrue(got.wait(10))
            self.assertEqual(self.held(), "held\n")
            waiting = subprocess.Popen([sys.executable, "-I", "-c", code],
                                       stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
            try:                                                 # not handed down: it waits
                self.assertIn("waiting for the Ghidra lock", waiting.stderr.readline())
                self.assertIsNone(waiting.poll())
            finally:
                waiting.kill()
                waiting.wait()
                waiting.stdout.close()
                waiting.stderr.close()
        thread.join()
        self.assertEqual(headless.handed_down(), ())
        self.assertEqual(self.held(), "free\n")

    def test_a_name_in_the_environment_alone_is_nothing(self):
        other = self.dir / "other"
        other.write_text("")
        self.path.write_text("")
        with open(other) as f, open(self.path) as lock:
            for value in ("", "x", "999", str(f.fileno())):
                with self.subTest(value), mock.patch.dict("os.environ", {headless.HOLDER: value}):
                    self.assertIsNone(headless.inherited(self.path))
            with mock.patch.dict("os.environ", {headless.HOLDER: str(lock.fileno())}):
                self.assertEqual(headless.inherited(self.path), lock.fileno())     # open as the lock: it is held
                self.assertEqual(self.held(), "held\n")

    def test_locked_command(self):
        """make rebuild runs its three steps as one: what it runs holds the lock."""
        out = self.dir / "out"
        code = f"import sys; sys.path.insert(0, {str(ROOT / 'tools')!r}); import headless, pathlib, subprocess\n" \
               f"found = subprocess.run([sys.executable, '-I', '-c', {HELD!r}, {str(self.path)!r}], capture_output=True, text=True)\n" \
               f"pathlib.Path({str(out)!r}).write_text(str(headless.inherited(pathlib.Path({str(self.path)!r}))) + ' ' + found.stdout)"
        with mock.patch.object(headless, "lock_path", lambda root=None: self.path), \
                mock.patch.object(sys, "argv", ["headless.py", "locked", sys.executable, "-I", "-c", code]), \
                self.assertRaises(SystemExit) as end:
            headless.main()
        self.assertEqual(end.exception.code, 0)
        self.assertRegex(out.read_text(), r"^\d+ held\n$")
        self.assertEqual(self.path.read_text(), "")
        self.assertEqual(os.environ[headless.HOLDER], "")
        self.assertEqual(self.held(), "free\n")

    def test_ghidra_holds_it(self):
        (self.dir / "Ghidra").mkdir()
        (self.dir / "Ghidra" / "application.properties").write_text(f"application.version={headless.GHIDRA_VERSION}\n")
        (self.dir / "support").mkdir()
        fake = self.dir / "support" / "analyzeHeadless"
        fake.write_text(f"#!/bin/sh\n{sys.executable} -I -c {shlex.quote(HELD)} {self.path} > {self.dir / 'answer'}\n")
        fake.chmod(0o755)
        with mock.patch.dict("os.environ", {"GHIDRA_HOME": str(self.dir)}), \
                mock.patch.object(headless, "lock_path", lambda root=None: self.path):
            headless.run(self.dir / "nokia.gpr", answer=self.dir / "answer")
        self.assertEqual((self.dir / "answer").read_text(), "held\n")

    def test_every_worktree_shares_it(self):
        main, tree = self.dir / "main", self.dir / "tree"
        git = ["git", "-c", "user.name=test", "-c", "user.email=test", "-c", "commit.gpgsign=false"]
        subprocess.run([*git, "init", "-q", str(main)], check=True)
        subprocess.run([*git, "-C", str(main), "commit", "-q", "--allow-empty", "-m", "test"], check=True)
        subprocess.run([*git, "-C", str(main), "worktree", "add", "-q", str(tree)], check=True)
        self.assertEqual(headless.lock_path(tree).resolve(), (main / ".git" / "ghidra.lock").resolve())
        self.assertEqual(headless.lock_path(main).resolve(), (main / ".git" / "ghidra.lock").resolve())
        self.assertEqual(headless.lock_path(self.dir / "none"), self.dir / "none" / "ghidra.lock")



FAKE_GHIDRA = """
import os, sys, time
from pathlib import Path
args = sys.argv[1:]
requests, asker = Path(args[args.index("Session.java") + 1]), int(args[args.index("Session.java") + 2])
mode = os.environ.get("FAKE_GHIDRA", "")
print("started", " ".join(args[2:args.index("-scriptPath")]), flush=True)
if mode != "import fails":
    Path(args[args.index("-preScript") + 3]).write_text("built")
n = 0
while True:
    request = requests / f"{n}.request"
    while not request.exists():
        time.sleep(0.01)
    script, *rest = request.read_text().splitlines()
    if script == "end":
        break
    if mode == "dies":
        sys.exit(1)
    if mode == "hangs":
        print("hanging", flush=True)
        time.sleep(1000)
    answer = "failed\\nno function at 0x10\\n" if script == "Fail.java" else "ok\\n"
    if answer == "ok\\n":
        Path(rest[-1]).write_text(f"{script} {n}")
    (requests / f"{n}.part").write_text(answer)
    os.rename(requests / f"{n}.part", requests / f"{n}.done")
    n += 1
if "-readOnly" not in args:
    print("REPORT: Save succeeded", flush=True)
"""


class GhidraSession(TempDir):
    """tools/headless.py runs the steps of a build in one Ghidra, which
    tools/ghidra/Session.java keeps open; here a fake with its protocol."""

    def setUp(self):
        super().setUp()
        (self.dir / "Ghidra").mkdir()
        (self.dir / "Ghidra" / "application.properties").write_text(f"application.version={headless.GHIDRA_VERSION}\n")
        (self.dir / "support").mkdir()
        fake = self.dir / "support" / "analyzeHeadless"
        fake.write_text(f"#!{sys.executable}\n{FAKE_GHIDRA}")
        fake.chmod(0o755)
        self.log = self.dir / "ghidra.log"
        for patch in (mock.patch.dict("os.environ", {"GHIDRA_HOME": str(self.dir), "GHIDRA_LOG": str(self.log),
                                                     "FAKE_GHIDRA": "", headless.HOLDER: ""}),
                      mock.patch.object(headless, "lock_path", lambda root=None: self.lock)):
            patch.start()
            self.addCleanup(patch.stop)

    @property
    def lock(self):
        if not hasattr(self, "_lock"):
            tmp = tempfile.TemporaryDirectory()
            self.addCleanup(tmp.cleanup)
            self._lock = Path(tmp.name) / "ghidra.lock"
        return self._lock

    def session(self, write=False):
        (self.dir / "built").unlink(missing_ok=True)
        return headless.Session(self.dir / "p" / "nokia.gpr", "-import", "ps.bin", "-preScript", "Build.java", "plan",
                                self.dir / "built", answer=self.dir / "built", write=write)

    def test_steps_in_one_ghidra(self):
        for write in (False, True):
            with self.subTest(write=write), self.session(write) as ghidra:
                self.assertTrue(self.lock.read_text().startswith(f"{os.getpid()}\t"))   # held
                ghidra.run("Grow.java", "grow", self.dir / "listing0", answer=self.dir / "listing0")
                ghidra.run("Stats.java", self.dir, "calls", self.dir / "ps.bin", answer=self.dir / "ps.bin")
            self.assertEqual(((self.dir / "listing0").read_text(), (self.dir / "ps.bin").read_text()),
                             ("Grow.java 0", "Stats.java 1"))
            self.assertEqual(ghidra.ghidra.returncode, 0)
            self.assertEqual(self.lock.read_text(), "")      # and freed
        log = self.log.read_text()
        self.assertIn("started -import ps.bin -preScript Build.java plan", log)
        self.assertRegex(log, r"\[Grow\.java grow \S+listing0: \d+\.\d s\]")
        self.assertRegex(log, r"ghidra took \d+\.\d s, ended 0\n")

    def test_a_step_that_fails(self):
        with self.assertRaisesRegex(SystemExit, "no function at 0x10\n\nGhidra failed"), self.session() as ghidra:
            ghidra.run("Fail.java", answer=self.dir / "nothing")
        self.assertIsNotNone(ghidra.ghidra.poll())
        with self.assertRaisesRegex(SystemExit, "started"), self.session() as ghidra:     # no answer
            ghidra.run("Grow.java", "grow", self.dir / "listing", answer=self.dir / "elsewhere")

    def test_ghidra_ends_early(self):
        for mode, why in ("dies", "Ghidra ended before Grow.java did"), ("import fails", "the import's script failed"):
            with self.subTest(mode), mock.patch.dict("os.environ", {"FAKE_GHIDRA": mode}), \
                    self.assertRaisesRegex(SystemExit, why), self.session() as ghidra:
                ghidra.run("Grow.java", "grow", self.dir / "listing", answer=self.dir / "listing")

    def wait_hanging(self, sessions, timeout=5.0):
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            ready = True
            for s in sessions:
                with s.adding:
                    if "hanging\n" not in s.lines:
                        ready = False
                        break
            if ready:
                return
            time.sleep(0.005)

    def test_stopped_when_the_block_fails(self):
        with mock.patch.dict("os.environ", {"FAKE_GHIDRA": "hangs"}), self.assertRaises(KeyboardInterrupt), \
                self.session() as ghidra:
            done = ghidra.ask("Grow.java", "grow", "listing")
            self.wait_hanging([ghidra])
            raise KeyboardInterrupt
        self.assertFalse(done.exists())
        self.assertEqual(ghidra.ghidra.poll(), -signal.SIGTERM)
        self.assertEqual(self.lock.read_text(), "")

    def test_stop_all(self):
        """When one build fails, the others side by side stop, and no more start."""
        started, failed, sessions = threading.Barrier(3), [], []

        def build():
            try:
                with self.session() as ghidra:
                    sessions.append(ghidra)
                    started.wait()
                    ghidra.run("Grow.java", "grow", self.dir / "x", answer=self.dir / "x")
            except SystemExit as e:
                failed.append(str(e))
        with mock.patch.dict("os.environ", {"FAKE_GHIDRA": "hangs"}), headless.lock():
            threads = [threading.Thread(target=build) for _ in range(2)]
            for thread in threads:
                thread.start()
            started.wait()
            self.wait_hanging(sessions)
            headless.Session.stop_all()
            for thread in threads:
                thread.join(20)
            with self.assertRaisesRegex(SystemExit, "stopped"):
                self.session()
            headless.Session.stopping = False
        self.assertEqual(len(failed), 2)
        self.assertTrue(all("Ghidra ended before Grow.java did" in why for why in failed))
        self.assertEqual(headless.Session.live, set())

    def test_stopped_when_it_cant_be_ended(self):
        with mock.patch.dict("os.environ", {"FAKE_GHIDRA": "hangs"}), self.assertRaises(OSError), \
                self.session() as ghidra:
            ghidra.requests.rmdir()     # "end" can't be asked
        self.assertEqual(ghidra.ghidra.poll(), -signal.SIGTERM)
        self.assertEqual(self.lock.read_text(), "")

    def test_the_script_has_the_same_protocol(self):
        java = (ROOT / "tools" / "ghidra" / "Session.java").read_text()
        for text in ('n + ".request"', 'n + ".part"', 'n + ".done"', '"end"', '"ok\\n"', '"failed\\n"',
                     "HeadlessContinuationOption.ABORT)", "HeadlessContinuationOption.ABORT_AND_DELETE)", "end(true);"):
            self.assertIn(text, java)


class BuildCache(TempDir):
    """tools/buildcache.py: a build is reused only when nothing it reads changed."""

    def setUp(self):
        super().setUp()
        self.dump, self.symbols, self.home, self.root = (self.dir / n for n in ("dump", "symbols", "ghidra", "repo"))
        (self.dump / "unpacked").mkdir(parents=True)
        (self.dump / "flash.bin").write_bytes(b"flash")
        (self.dump / "unpacked" / "ps.bin").write_bytes(b"ps")
        self.symbols.mkdir()
        (self.symbols / "uart.csv").write_text("address,kind,name,module,level,evidence\n")
        (self.home / "Ghidra").mkdir(parents=True)
        (self.home / "Ghidra" / "application.properties").write_text("application.version=12.1.4\n")
        (self.root / "tools" / "ghidra").mkdir(parents=True)
        (self.root / "tools" / "tracks.py").write_text("BUILDS = 5\n")
        (self.root / "tools" / "ghidra" / "Grow.java").write_text("class Grow {}\n")
        self.programs = [segments.Program("ps.bin", [segments.Segment("ps", 0, 5, b"code")], [], [("bss", 0x100, 4)])]
        self.blocks = {"ps.bin": [(0x10, 1, 4, 1)]}
        self.reads = [("ps.bin", 0x10, 0x20, 4)]
        self.calls = collections.Counter({("ps.bin", 0x10, 1, "ps.bin", 0x40, 1): 2})
        self.where = self.dir / "cache"
        self.jdk = "/jdk\nJAVA_VERSION=\"21.0.2\"\n"
        for patch in (mock.patch.dict("os.environ", {"TRACKS_CACHE": "", "HOME": str(self.dir / "home"),
                                                     "XDG_CONFIG_HOME": ""}),
                      mock.patch.object(buildcache, "java", lambda home: self.jdk)):
            patch.start()
            self.addCleanup(patch.stop)

    def key(self):
        return buildcache.key(self.programs, self.blocks, self.reads, self.calls, self.dump, self.symbols, self.home,
                              self.root)

    def test_every_input_changes_the_key(self):
        changes = {
            "the dump": lambda: (self.dump / "unpacked" / "ps.bin").write_bytes(b"pS"),
            "another file of the dump": lambda: (self.dump / "nvram.bin").write_bytes(b""),
            "a program": lambda: setattr(self, "programs", [self.programs[0]._replace(blank=[("bss", 0x100, 8)])]),
            "a segment's bytes": lambda: setattr(self, "programs", [self.programs[0]._replace(
                parts=[segments.Segment("ps", 0, 5, b"cOde")])]),
            "the ledger": lambda: (self.symbols / "uart.csv").write_text("address,kind,name,module,level,evidence\n\n"),
            "a module of the ledger": lambda: (self.symbols / "lcd.csv").write_text(""),
            "a tool": lambda: (self.root / "tools" / "tracks.py").write_text("BUILDS = 4\n"),
            "a new tool": lambda: (self.root / "tools" / "more.py").write_text(""),
            "a Ghidra script": lambda: (self.root / "tools" / "ghidra" / "Grow.java").write_text("class Grow { }\n"),
            "the blocks": lambda: self.blocks["ps.bin"].append((0x20, 0, 4, 0)),
            "a block's program": lambda: self.blocks.update({"boot1": self.blocks.pop("ps.bin")}),
            "the reads": lambda: self.reads.append(("ps.bin", 0x12, 0x24, 2)),
            "the calls": lambda: self.calls.update([("ps.bin", 0x10, 1, "ps.bin", 0x48, 1)]),
            "Ghidra": lambda: (self.home / "Ghidra" / "application.properties").write_text("application.version=12.1.5\n"),
            "Ghidra's extensions": lambda: self.write(self.home / "Ghidra" / "Extensions" / "more" / "lib.jar", "1"),
            "an extension replaced": lambda: self.write(self.home / "Ghidra" / "Extensions" / "more" / "lib.jar", "22"),
            "a file of Ghidra changed": lambda: self.patch(self.home / "Ghidra" / "Extensions" / "more" / "lib.jar", "23"),
            "a file of Ghidra's own": lambda: self.write(self.home / "Ghidra" / "Processors" / "ARM" / "ARM.ldefs", "1"),
            "a processor changed": lambda: self.patch(self.home / "Ghidra" / "Processors" / "ARM" / "ARM.ldefs", "2"),
            "the user's extensions": lambda: self.write(
                self.dir / "home" / "Library" / "ghidra" / "ghidra_12.1.4_PUBLIC" / "Extensions" / "x" / "x.jar", "1"),
            "the user's extensions elsewhere": lambda: self.write(
                self.dir / "home" / ".config" / "ghidra" / "ghidra_12.1.4_PUBLIC" / "Extensions" / "x" / "x.jar", "1"),
            "Java": lambda: setattr(self, "jdk", "/jdk\nJAVA_VERSION=\"21.0.3\"\n"),
            "Capstone": lambda: mock.patch.object(buildcache, "capstone_version", lambda: "9.9.9").start(),
            "Python": lambda: mock.patch.object(sys, "version", sys.version + "+").start(),
        }
        seen = {self.key(): "nothing"}
        for what, change in changes.items():
            change()
            now = self.key()
            self.assertNotIn(now, seen, f"{what} changes nothing, like {seen.get(now)}")
            seen[now] = what
        mock.patch.stopall()
        self.assertEqual(self.key(), self.key())     # and the same inputs give the same key

    @staticmethod
    def write(path, text):
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)

    @staticmethod
    def patch(path, text):
        """Other bytes, the same size and time."""
        stat = path.stat()
        path.write_text(text)
        assert path.stat().st_size == stat.st_size
        os.utime(path, ns=(stat.st_atime_ns, stat.st_mtime_ns))

    def test_through_symbolic_links(self):
        (self.dir / "elsewhere").mkdir()
        (self.home / "Ghidra").rename(self.dir / "elsewhere" / "Ghidra")
        (self.home / "Ghidra").symlink_to(self.dir / "elsewhere" / "Ghidra")
        (self.home / "Ghidra" / "loop").symlink_to(self.dir / "elsewhere")      # each folder once
        self.write(self.home / "Ghidra" / "Processors" / "ARM.ldefs", "1")
        before = self.key()
        self.patch(self.home / "Ghidra" / "Processors" / "ARM.ldefs", "2")
        self.assertNotEqual(self.key(), before)
        for name in ("A", "B"):         # folders seen before, linked from elsewhere
            self.write(self.home / name / "ARM.ldefs", name)
        (self.home / "Ghidra" / "Processors" / "ARM").symlink_to(self.home / "A")
        before = self.key()
        (self.home / "Ghidra" / "Processors" / "ARM").unlink()
        (self.home / "Ghidra" / "Processors" / "ARM").symlink_to(self.home / "B")
        self.assertNotEqual(self.key(), before)
        (self.home / "Ghidra" / "Processors" / "ARM").unlink()
        (self.home / "Ghidra" / "Processors" / "ARM").symlink_to(self.home / "nothing")
        with self.assertRaises(OSError):        # a link to nothing: no key
            self.key()

    def test_a_folder_that_cant_be_read(self):
        self.write(self.home / "Ghidra" / "Processors" / "ARM" / "ARM.ldefs", "1")
        scandir, unreadable = os.scandir, self.home / "Ghidra" / "Processors" / "ARM"

        def denied(path):
            if Path(path) == unreadable:
                raise PermissionError(path)
            return scandir(path)
        with mock.patch.object(os, "scandir", denied), self.assertRaises(PermissionError):
            self.key()

    def test_no_key_when_java_is_unknown(self):
        self.jdk = None
        self.assertIsNone(self.key())

    def test_kept_and_read_back(self):
        self.assertIsNone(buildcache.load("k", self.where))
        buildcache.save("k", {"ps.bin": "count\terrors\t1\n"}, {"ps.bin": 2}, self.where)
        self.assertEqual(buildcache.load("k", self.where), {"ps.bin": "count\terrors\t1\n"})
        with mock.patch.dict("os.environ", {"TRACKS_CACHE": "0"}):
            self.assertIsNone(buildcache.load("k", self.where))
        (self.where / "k.json").write_text('{"version": 1, "key": "k", "stats": ')
        self.assertIsNone(buildcache.load("k", self.where))      # what can't be read is built
        (self.where / "k.json").write_text(json.dumps(dict(version=0, key="k", stats={})))
        self.assertIsNone(buildcache.load("k", self.where))
        buildcache.save("k", {"ps.bin": "count\terrors\t1\n"}, {"ps.bin": 2}, self.where)
        changed = (self.where / "k.json").read_text().replace("errors\\t1", "errors\\t7")
        (self.where / "k.json").write_text(changed)
        self.assertIsNone(buildcache.load("k", self.where))      # changed since it was kept
        (self.where / "k.json").unlink()
        for n in range(buildcache.KEEP + 3):
            buildcache.save(f"k{n}", {}, {}, self.where)
            os.utime(self.where / f"k{n}.json", (n, n))
        self.assertEqual(sorted(p.name for p in self.where.iterdir()),
                         sorted(f"k{n}.json" for n in range(3, buildcache.KEEP + 3)))
        with contextlib.redirect_stderr(io.StringIO()) as said:
            buildcache.save("k", {}, {}, self.where / "k0.json" / "no")      # not kept, and no failure
        self.assertIn("not kept", said.getvalue())

    def test_in_gits_common_directory(self):
        with mock.patch.object(headless, "lock_path", lambda: self.dir / ".git" / "ghidra.lock"):
            self.assertEqual(buildcache.folder(), self.dir / ".git" / "tracks-cache")

    def test_measured_builds_once_for_the_same_inputs(self):
        built = []

        def build_all(programs, *_):
            built.append([p.name for p in programs])
            return {"ps.bin": f"count\terrors\t{len(built)}\n"}, {"ps.bin": 2}
        with mock.patch.object(tracks, "build_all", build_all), mock.patch.object(buildcache, "folder", lambda: self.where), \
                mock.patch.object(ledger, "SYMBOLS", self.symbols), mock.patch.object(headless, "ghidra_home", lambda: self.home), \
                contextlib.redirect_stderr(io.StringIO()) as said:
            measure = functools.partial(tracks.measured, self.programs, self.blocks, self.reads, self.calls, self.dump)
            self.assertEqual(measure()["ps.bin"].counts, {"errors": 1})
            self.assertEqual(measure()["ps.bin"].counts, {"errors": 1})
            self.assertEqual(len(built), 1)
            self.assertIn("same inputs", said.getvalue())
            (self.symbols / "uart.csv").write_text("address,kind,name,module,level,evidence\n0x04000000,arm,,uart,L0,\n")
            self.assertEqual(measure()["ps.bin"].counts, {"errors": 2})
            self.reads.pop()
            self.assertEqual(measure()["ps.bin"].counts, {"errors": 3})
            with mock.patch.dict("os.environ", {"TRACKS_CACHE": "0"}), \
                    mock.patch.object(buildcache, "key", mock.Mock(side_effect=AssertionError("no key when off"))):
                self.assertEqual(measure()["ps.bin"].counts, {"errors": 4})
            self.assertEqual(len(built), 4)
            self.jdk = None         # which Java runs can't be told: built, and not kept
            self.assertEqual(measure()["ps.bin"].counts, {"errors": 5})
            self.assertEqual(measure()["ps.bin"].counts, {"errors": 6})
            self.jdk = "/jdk\n"
            name = buildcache.key(self.programs, self.blocks, self.reads, self.calls, self.dump, self.symbols, self.home)
            for kept in ("", "segment\tps\n", "body\t10\n"):        # what Stats.java doesn't write: built again
                buildcache.save(name, {"ps.bin": kept}, {"ps.bin": 2}, self.where)
                before = len(built)
                measure()
                self.assertEqual(len(built), before + 1, repr(kept))

    def test_runs_cache_key_and_round_trip(self):
        (self.root / "emu.py").write_text("x = 1\n")
        (self.root / "tracehook.c").write_text("int x = 1;\n")
        (self.root / "third_party").mkdir(parents=True)
        (self.root / "third_party" / "lzmadec.h").write_text("// h\n")
        (self.root / "tests").mkdir(parents=True)
        (self.root / "tests" / "regress.py").write_text("SCENARIOS = {}\n")
        (self.root / "tools" / "coverage.py").write_text("EXTRA = {}\n")
        uc_ver, cs_ver = "(2, 1, 513)", "5.0.6"
        with mock.patch.object(buildcache, "unicorn_version", lambda: uc_ver), \
                mock.patch.object(buildcache, "capstone_version", lambda: cs_ver):
            base = buildcache.runs_key(self.dump, self.root)
            self.assertEqual(base, buildcache.runs_key(self.dump, self.root))
            changes = {
                "dump": lambda: (self.dump / "flash.bin").write_bytes(b"FLASH"),
                "emu.py": lambda: (self.root / "emu.py").write_text("x = 2\n"),
                "tracehook.c": lambda: (self.root / "tracehook.c").write_text("int x = 2;\n"),
                "regress.py": lambda: (self.root / "tests" / "regress.py").write_text("SCENARIOS = {'a': 1}\n"),
                "coverage.py": lambda: (self.root / "tools" / "coverage.py").write_text("EXTRA = {'a': 1}\n"),
                "requirements.txt": lambda: (self.root / "requirements.txt").write_text("capstone>=5.0.7\n"),
                "python": lambda: mock.patch.object(sys, "version", sys.version + "!").start(),
            }
            seen = {base: "nothing"}
            for what, change in changes.items():
                change()
                now = buildcache.runs_key(self.dump, self.root)
                self.assertNotIn(now, seen, f"{what} did not change runs_key")
                seen[now] = what
            uc_ver = "(2, 2, 514)"
            now = buildcache.runs_key(self.dump, self.root)
            self.assertNotIn(now, seen)
            seen[now] = "unicorn"
            cs_ver = "5.0.7"
            self.assertNotIn(buildcache.runs_key(self.dump, self.root), seen)
            cs_ver = None
            self.assertIsNone(buildcache.runs_key(self.dump, self.root))
        mock.patch.stopall()
        self.assertIsNone(buildcache.load_runs("k", self.where))
        prog_data = {"registers": {"20a00000": [1, "modelled"]}, "interrupts": {"enabled": [1], "driven": [1]}}
        buildcache.save_runs("k", self.blocks, self.reads, self.calls, prog_data, self.where)
        loaded = buildcache.load_runs("k", self.where)
        self.assertEqual(loaded, (self.blocks, self.reads, self.calls, prog_data))
        with mock.patch.dict("os.environ", {"TRACKS_CACHE": "0"}):
            self.assertIsNone(buildcache.load_runs("k", self.where))
        tampered = (self.where / "runs-k.json").read_text().replace("modelled", "stubbed!")
        (self.where / "runs-k.json").write_text(tampered)
        self.assertIsNone(buildcache.load_runs("k", self.where))

    def test_program_cache_isolates_boot_programs(self):
        boot = segments.Program("bootrom", [segments.Segment("rom", 0, 5, b"boot")], [], [])
        (self.root / "tools" / "gaps.py").write_text("A = 1\n")
        (self.root / "tools" / "indirect.py").write_text("B = 1\n")
        (self.root / "tools" / "ghidra" / "Build.java").write_text("class Build {}\n")
        (self.symbols / "uart.csv").write_text(
            "address,kind,name,module,level,evidence\n0x04000000,arm,main_fn,uart,L1,\n")
        blocks = {"ps.bin": [(0x10, 1, 4, 1)], "bootrom": [(0x0, 0, 4, 1)]}
        reads = [("ps.bin", 0x10, 0x20, 4)]
        calls = collections.Counter({("ps.bin", 0x10, 1, "ps.bin", 0x40, 1): 1})
        env = buildcache.ghidra_env(self.home)
        boot_before = buildcache.program_key(boot, blocks, reads, calls, self.dump, self.symbols, self.home, self.root, env)
        main_before = buildcache.program_key(self.programs[0], blocks, reads, calls, self.dump, self.symbols, self.home, self.root, env)
        # Main-only changes do not invalidate bootrom
        (self.root / "tools" / "gaps.py").write_text("A = 2\n")
        (self.root / "tools" / "indirect.py").write_text("B = 2\n")
        (self.root / "tools" / "ghidra" / "Grow.java").write_text("class Grow { int x; }\n")
        (self.symbols / "uart.csv").write_text(
            "address,kind,name,module,level,evidence\n0x04000000,arm,main_fn2,uart,L1,\n")
        reads.append(("ps.bin", 0x12, 0x24, 4))
        self.assertEqual(buildcache.program_key(boot, blocks, reads, calls, self.dump, self.symbols, self.home, self.root, env),
                         boot_before)
        self.assertNotEqual(buildcache.program_key(self.programs[0], blocks, reads, calls, self.dump, self.symbols, self.home, self.root, env),
                            main_before)
        # Bootrom changes do invalidate bootrom
        (self.symbols / "uart.csv").write_text(
            "address,kind,name,module,level,evidence\n0x04000000,arm,main_fn2,uart,L1,\nbootrom:0x00000000,arm,rom_entry,uart,L1,\n")
        self.assertNotEqual(buildcache.program_key(boot, blocks, reads, calls, self.dump, self.symbols, self.home, self.root, env),
                            boot_before)
        boot_after_sym = buildcache.program_key(boot, blocks, reads, calls, self.dump, self.symbols, self.home, self.root, env)
        (self.root / "tools" / "ghidra" / "Build.java").write_text("class Build { int y; }\n")
        self.assertNotEqual(buildcache.program_key(boot, blocks, reads, calls, self.dump, self.symbols, self.home, self.root, env),
                            boot_after_sym)

    def test_measured_partial_cache_hit(self):
        boot = segments.Program("bootrom", [segments.Segment("rom", 0, 5, b"boot")], [], [])
        programs = [self.programs[0], boot]
        blocks = {"ps.bin": [(0x10, 1, 4, 1)], "bootrom": [(0x0, 0, 4, 1)]}
        built = []

        def build_all(progs, *_):
            built.append([p.name for p in progs])
            return ({p.name: f"count\terrors\t{len(built)}\n" for p in progs}, {p.name: 2 for p in progs})
        with mock.patch.object(tracks, "build_all", build_all), mock.patch.object(buildcache, "folder", lambda: self.where), \
                mock.patch.object(ledger, "SYMBOLS", self.symbols), mock.patch.object(headless, "ghidra_home", lambda: self.home), \
                contextlib.redirect_stderr(io.StringIO()) as said:
            r1 = tracks.measured(programs, blocks, self.reads, self.calls, self.dump)
            self.assertEqual(built, [["ps.bin", "bootrom"]])
            self.assertEqual((r1["ps.bin"].counts["errors"], r1["bootrom"].counts["errors"]), (1, 1))
            # Change reads (main-only): bootrom is reused from cache, only ps.bin rebuilds
            r2 = tracks.measured(programs, blocks, self.reads + [("ps.bin", 0x14, 0x28, 4)], self.calls, self.dump)
            self.assertEqual(built, [["ps.bin", "bootrom"], ["ps.bin"]])
            self.assertEqual((r2["ps.bin"].counts["errors"], r2["bootrom"].counts["errors"]), (2, 1))
            self.assertIn("reusing cached builds for bootrom", said.getvalue())


class ParallelBuilds(unittest.TestCase):
    """tools/tracks.py builds programs side by side, and still until two agree."""

    def program(self, name):
        return segments.Program(name, [], [], [])

    def build_all(self, texts, n=3):
        """texts: program -> what its builds say, in turn."""
        made, said = collections.defaultdict(int), io.StringIO()
        given = {name: iter(found) for name, found in texts.items()}

        def build_and_ask(program, *_):
            made[program.name] += 1
            text = next(given[program.name])
            if text == "fail":
                raise SystemExit(f"{program.name} failed")
            return f"count\terrors\t{text}\n"
        with mock.patch.object(tracks, "build_and_ask", build_and_ask), contextlib.redirect_stderr(said):
            found = tracks.build_all([self.program(name) for name in texts], {}, [], [], n)
        return found, dict(made), said.getvalue()

    def test_shared_once(self):
        """What one build works out the others that ask the same wait for, and
        an error reaches them all."""
        shared, started, go, made = tracks.Shared(), threading.Event(), threading.Event(), []

        def work(value):
            def w():
                made.append(value)
                started.set()
                go.wait(5)
                if value == "fail":
                    raise SystemExit("failed")
                return [value]
            return w
        for value in ("x", "fail"):
            started.clear(), go.clear()
            got = []

            def ask():
                try:
                    got.append(shared.once(("k", value), work(value)))
                except SystemExit as e:
                    got.append(str(e))
            first = threading.Thread(target=ask, daemon=True)
            first.start()
            self.assertTrue(started.wait(5))
            second = threading.Thread(target=ask, daemon=True)
            second.start()
            second.join(0.03)
            self.assertTrue(second.is_alive())          # waits for the first
            go.set()
            first.join(5), second.join(5)
            self.assertEqual(got, [[value]] * 2 if value == "x" else ["failed"] * 2)
            self.assertIs(*got) if value == "x" else None
        self.assertEqual(made, ["x", "fail"])            # once each
        go.set()
        self.assertEqual(shared.once(("k", "y"), lambda: 1), 1)
        self.assertEqual(shared.once(("k", "y"), lambda: 2), 1)
        self.assertEqual(shared.once(("k", "x", ""), lambda: 3), 3)    # another key

    def test_one_shared_for_the_builds(self):
        given = []

        def build_and_ask(program, blocks, reads, calls, shared):
            given.append(shared)
            return "count\terrors\t1\n"
        with mock.patch.object(tracks, "build_and_ask", build_and_ask):
            tracks.build_all([self.program("ps.bin"), self.program("bootrom")], {}, [], [], 2)
        self.assertEqual(len(given), 4)
        self.assertIsInstance(given[0], tracks.Shared)
        self.assertTrue(all(s is given[0] for s in given))

    def test_the_first_build_that_agrees(self):
        found, made, said = self.build_all({"ps.bin": [1, 1], "bootrom": [1, 2, 1, 3], "boot1": [1, 2, 3, 2, 3]})
        self.assertEqual(found, ({"ps.bin": "count\terrors\t1\n", "bootrom": "count\terrors\t1\n",
                                  "boot1": "count\terrors\t2\n"}, {"ps.bin": 2, "bootrom": 3, "boot1": 4}))
        self.assertEqual(made, {"ps.bin": 2, "bootrom": 3, "boot1": 4})      # no more than needed
        self.assertEqual(sorted(said.splitlines()),
                         sorted(["bootrom: build 2 differs from the one before",
                                 "boot1: build 2 differs from the one before",
                                 "boot1: build 3 differs from those before"]))
        for n in (1, 2, 8):
            self.assertEqual(self.build_all({"ps.bin": [1, 2, 1], "iram": [4, 4]}, n)[0][1], {"ps.bin": 3, "iram": 2})

    def test_a_failed_boot_build_does_not_wait_for_main(self):
        release = threading.Event()

        def build_and_ask(program, *_):
            if program.name == "ps.bin":
                release.wait(10)
                return "count\terrors\t1\n"
            raise SystemExit("bootrom failed")
        with mock.patch.object(tracks, "build_and_ask", build_and_ask), \
                mock.patch.object(headless.Session, "stop_all", side_effect=release.set) as stop_all:
            start = time.monotonic()
            with self.assertRaisesRegex(SystemExit, "bootrom failed"):
                tracks.build_all([self.program("ps.bin"), self.program("bootrom")], {}, [], [], 4)
            elapsed = time.monotonic() - start
        self.assertLess(elapsed, 2.0)
        stop_all.assert_called_once()

    def test_no_two_agree(self):
        with self.assertRaisesRegex(SystemExit, "no two of 5 builds agree"):
            self.build_all({"ps.bin": [1, 1], "iram": [1, 2, 3, 4, 5, 6]})

    def test_a_failed_build_stops_the_others(self):
        with mock.patch.object(headless.Session, "stop_all") as stop_all, self.assertRaisesRegex(SystemExit, "iram failed"):
            self.build_all({"ps.bin": [1, 1], "iram": ["fail", 1]})
        stop_all.assert_called_once()
        self.assertFalse(headless.Session.stopping)

    def test_stopped_while_the_builds_start(self):
        submit, started = concurrent.futures.ThreadPoolExecutor.submit, []

        def interrupted(pool, *args):
            if len(started) == 2:
                raise KeyboardInterrupt
            started.append(submit(pool, *args))
            return started[-1]
        with mock.patch.object(headless.Session, "stop_all") as stop_all, \
                mock.patch.object(concurrent.futures.ThreadPoolExecutor, "submit", interrupted), \
                self.assertRaises(KeyboardInterrupt):
            self.build_all({"ps.bin": [1, 1], "iram": [1, 1]})
        stop_all.assert_called_once()

    def test_how_many_at_once(self):
        def jobs(cores, gb, env="", heap=""):
            with mock.patch.dict("os.environ", {"TRACKS_JOBS": env, "GHIDRA_HEADLESS_MAXMEM": heap, "GHIDRA_MAXMEM": ""}), \
                    mock.patch.object(os, "cpu_count", lambda: cores), \
                    mock.patch.object(os, "sysconf", lambda name: {"SC_PAGE_SIZE": 1 << 14, "SC_PHYS_PAGES": gb << 16}[name]):
                return tracks.jobs()
        self.assertEqual(jobs(10, 16), 4)       # this machine: 12 GB for builds of 2 GB heap and 1 GB beside
        self.assertEqual(jobs(10, 16, heap="4G"), 2)
        self.assertEqual(jobs(10, 16, heap="1024m"), 5)
        self.assertEqual(jobs(10, 64), 5)       # by the cores
        self.assertEqual(jobs(2, 64), 1)
        self.assertEqual(jobs(10, 2), 1)        # at least one
        self.assertEqual(jobs(10, 64, "2"), 2)
        self.assertEqual(jobs(10, 64, "0"), 1)
        with self.assertRaisesRegex(SystemExit, "as in 2G"):
            jobs(10, 16, heap="2 GB")


class GhidraLog(TempDir):
    def test_outside_the_repository(self):
        main, tree = self.dir / "ma\rin", self.dir / "tr\ree"      # git's output is not text
        git = ["git", "-c", "user.name=test", "-c", "user.email=test", "-c", "commit.gpgsign=false"]
        subprocess.run([*git, "init", "-q", str(main)], check=True)
        subprocess.run([*git, "-C", str(main), "commit", "-q", "--allow-empty", "-m", "test"], check=True)
        subprocess.run([*git, "-C", str(main), "worktree", "add", "-q", "--detach", str(tree)], check=True)
        self.assertEqual(headless.lock_path(main), main.resolve() / ".git" / "ghidra.lock")
        with mock.patch.object(headless, "ROOT", main.resolve()):
            for inside in (tree / "out" / "ghidra.log", tree, main / "ghidra.log", main / ".git" / "ghidra.log"):
                with self.subTest(inside), mock.patch.dict("os.environ", {"GHIDRA_LOG": str(inside)}), \
                        self.assertRaisesRegex(SystemExit, "outside"):
                    headless.log_file()
            with mock.patch.dict("os.environ", {"GHIDRA_LOG": str(self.dir / "ghidra.log")}):
                self.assertEqual(headless.log_file(), (self.dir / "ghidra.log").resolve())
        with mock.patch.dict("os.environ", {"GHIDRA_LOG": ""}):
            self.assertIsNone(headless.log_file())
            headless.check_log()
            headless.note("nowhere")

    def test_ghidras_error_comes_first(self):
        """A log that can't be written doesn't hide why Ghidra failed."""
        (self.dir / "Ghidra").mkdir()
        (self.dir / "Ghidra" / "application.properties").write_text(f"application.version={headless.GHIDRA_VERSION}\n")
        (self.dir / "support").mkdir()
        fake = self.dir / "support" / "analyzeHeadless"
        lock = tempfile.TemporaryDirectory()
        self.addCleanup(lock.cleanup)
        for script, why in (("echo no function at 0x10; exit 1", "no function at 0x10\n\nGhidra failed \\(GHIDRA_LOG: "),
                            (f"touch {self.dir / 'answer'}", "^GHIDRA_LOG: ")):
            fake.write_text(f"#!/bin/sh\n{script}\n")
            fake.chmod(0o755)
            with self.subTest(script), mock.patch.dict("os.environ", {"GHIDRA_HOME": str(self.dir),
                                                                      "GHIDRA_LOG": str(self.dir / "none" / "log")}), \
                    mock.patch.object(headless, "lock_path", lambda root=None: Path(lock.name) / "ghidra.lock"), \
                    self.assertRaisesRegex(SystemExit, why):
                headless.run(self.dir / "nokia.gpr", answer=self.dir / "answer")

    def test_the_worktrees_must_be_known(self):
        with mock.patch.object(headless, "ROOT", self.dir), mock.patch.dict("os.environ", {"GHIDRA_LOG": "/x/log"}), \
                self.assertRaisesRegex(SystemExit, "can't list the worktrees"):
            headless.log_file()

    def test_checked_before_the_work(self):
        with mock.patch.dict("os.environ", {"GHIDRA_LOG": str(self.dir / "none" / "ghidra.log")}):
            with self.assertRaisesRegex(SystemExit, "GHIDRA_LOG: .*No such file"):
                headless.check_log()
            with self.assertRaisesRegex(ValueError, "the step's own"), headless.step("scenarios"):
                raise ValueError("the step's own")      # not hidden by the log's

    def test_steps_and_ghidra_output(self):
        log, tmp = self.dir / "ghidra.log", tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        (self.dir / "Ghidra").mkdir()
        (self.dir / "Ghidra" / "application.properties").write_text(f"application.version={headless.GHIDRA_VERSION}\n")
        (self.dir / "support").mkdir()
        (self.dir / "support" / "analyzeHeadless").write_text(f"#!/bin/sh\necho started\ntouch {self.dir / 'answer'}\n")
        (self.dir / "support" / "analyzeHeadless").chmod(0o755)
        with mock.patch.dict("os.environ", {"GHIDRA_LOG": str(log), "GHIDRA_HOME": str(self.dir)}), \
                mock.patch.object(headless, "lock_path", lambda root=None: Path(tmp.name) / "ghidra.lock"):
            with headless.step("scenarios"):
                pass
            headless.run(self.dir / "nokia.gpr", "-process", "ps.bin", answer=self.dir / "answer")
        lines = log.read_text().splitlines()
        self.assertRegex(lines[0], r"^\d\d:\d\d:\d\d step scenarios: 0\.0 s$")
        self.assertRegex(lines[1], r" ghidra -process ps\.bin$")
        self.assertRegex(lines[2], r"^ +\d+\.\d\d started$")
        self.assertRegex(lines[3], r" ghidra took \d+\.\d s, ended 0$")


class Analog(unittest.TestCase):
    def test_read_protocol_and_adc(self):
        m = FakeMachine()
        a = adi.Adi(m, {0x60: 0x400})
        m.regs[adi.RD_CMD] = adi.ANA_BASE + 0x404 & 0xfff
        self.assertEqual(a.read_data(), 0x404 << 16 | 0x1161)
        m.regs[adi.ADC_CHANNEL] = 0x60
        self.assertEqual(a.adc_result(), 0x400)

    def test_conversion(self):
        m = FakeMachine()
        a = adi.Adi(m, {})
        writes, done = a.registers()[1], a.readers[adi.ADC_DONE]
        writes[adi.ADC_CTRL](adi.ADC_START)         # not on
        self.assertEqual(done(), 0)
        writes[adi.ADC_CTRL](adi.ADC_ON | adi.ADC_START)
        self.assertEqual(done(), 1)
        writes[adi.ADC_CLR](1)
        self.assertEqual(done(), 0)

    def test_supplies_start_at_their_first_voltage(self):
        m = FakeMachine()
        a = adi.Adi(m, {})
        m.regs[adi.RD_CMD] = 0x43c
        self.assertEqual(a.read_data(), 0x43c << 16 | 0xa0)

    def test_codec(self):
        self.assertEqual(adi.codec_status(0x6006), 0x6006)
        self.assertEqual(adi.codec_status(0xe006) & 0x1400, 0x1400)
        self.assertEqual(adi.codec_status(0x1a0) & 0x18, 0x18)


class PictureMachine(FakeMachine):
    """With some memory, for the picture block."""
    BASE = 0x04000000

    def __init__(self):
        super().__init__()
        self.uc, self.memory = self, bytearray(0x200000)

    def mem_read(self, address, size):
        at = address - self.BASE
        return bytes(self.memory[at:at + size])

    def mem_write(self, address, data):
        at = address - self.BASE
        self.memory[at:at + len(data)] = data


class PictureBlock(unittest.TestCase):
    """jpeg_hw.py, used as the firmware's driver does, with pictures made here."""
    Y, C, Y2, C2, SCAN, SCAN2, OUT = (PictureMachine.BASE + n * 0x40000 for n in range(7))
    KINDS = {0x22: 0, 0x41: 1, 0x11: 2, 0x21: 3, 0x12: 5, 0x14: 6}

    def setUp(self):
        self.m = PictureMachine()
        self.logged = []
        self.block = jpeg_hw.JpegDecoder(self.m, self.logged.append)
        self.reads, self.writes = self.block.registers()
        self.writes[0x20501040] = self.block.on_reset       # through syscon.py

    def write(self, address, value):
        self.m.regs[address] = value & 0xffffffff
        if address in self.writes:
            self.writes[address](value & 0xffffffff)

    def read(self, address):
        return self.reads[address]() if address in self.reads else self.m.regs.get(address, 0)

    @staticmethod
    def picture(width, height, seed=1):
        """Soft noise, so that every coefficient occurs."""
        dots = random.Random(seed).randbytes(width * height // 16 * 3)
        return Image.frombytes("RGB", (width // 4, height // 4), dots).resize((width, height), Image.BICUBIC)

    @staticmethod
    def jpeg(image, **options):
        out = io.BytesIO()
        image.save(out, "JPEG", **options)
        return out.getvalue()

    @staticmethod
    def segments(data):
        """The segments of a JPEG as (marker, body), and where its scan starts."""
        at, out = 2, []
        while True:
            marker, size = data[at + 1], int.from_bytes(data[at + 2:at + 4], "big")
            out.append((marker, data[at + 4:at + 2 + size]))
            at += 2 + size
            if marker == 0xda:
                return out, at

    def tables(self, data):
        """Read a JPEG as 0x081064ca does and write its tables as 0x080fe908
        does. Gives the size, the kind of sampling and where the scan is."""
        segments, scan = self.segments(data)
        words, restart = [0] * 162, 0x3ffff
        for marker, body in segments:
            if marker == 0xc0:
                height, width, components = struct.unpack(">HHB", body[1:6])
                kind = 4 if components == 1 else self.KINDS[body[7]]
            elif marker == 0xdd:
                restart = int.from_bytes(body, "big")
            elif marker == 0xdb:
                for n in range(0, len(body), 65):
                    table = [0] * 64
                    for i, value in enumerate(body[n + 1:n + 65]):
                        table[jpeg_hw.ZIGZAG[i]] = value
                    for w in range(32):
                        low, high = (table[int(f"{i:06b}"[::-1], 2)] for i in (2 * w, 2 * w + 1))
                        self.write(0x20200300 + 0x80 * body[n] + 4 * w, high << 16 | low)
            elif marker == 0xc4:
                while body:
                    ac, chroma = body[0] >> 4, body[0] & 15
                    counts, body = body[1:17], body[17:]
                    symbols, body = body[:sum(counts)], body[sum(counts):]
                    valid = code = place = room = 0
                    for length, count in enumerate(counts, 1):
                        code <<= 1
                        word = code
                        if count:
                            valid |= 1 << 16 - length
                            word = code + count - 1
                        base = (0x2021090c if ac else 0x2021088c) + 0x40 * chroma
                        self.write(base + 4 * length - 4, word << 8 | place if ac else word)
                        for i in range(count):
                            words[place + i if ac else room + i] |= symbols[place + i] << 8 * chroma + 16 * (not ac)
                        code, place, room = code + count, place + count, room + min(12, 1 << length)
                    lengths = 0x20210888 if ac else 0x20210884
                    self.write(lengths, self.read(lengths) & 0xffff << 16 * chroma | valid << 16 * (not chroma))
        for i, word in enumerate(words):
            self.write(0x20202000 + 4 * i, word)
        self.write(0x20210880, restart)
        return width, height, kind, scan

    def start(self, data, rows=None, skip=0, predictors=(0, 0, 0), scale=0, at=None, band=None, words=None, free=1):
        """Set the block up for a picture, or a slice of it, and start it as
        0x0827ed94 does. Gives (MCUs in a row, rows, dots in a line, lines of a row)."""
        self.write(0x20501040, 8)
        self.write(0x20200000, 9)
        width, height, kind, scan = self.tables(data)
        h, v = jpeg_hw.SAMPLING[kind]
        columns, rows = -(-width // (8 * h)), rows or -(-height // (8 * v))
        for address, value in zip((0x20200040, 0x20200044, 0x20200048, 0x2020004c, 0x20200050, 0x20200054),
                                  (self.Y, self.C, self.Y2, self.C2, self.SCAN, self.SCAN2)):
            self.write(address, value)
        self.write(0x2020000c, 8 * v * rows >> scale << 16 | 8 * h * columns >> scale)
        self.write(0x20211800, scale << 12 | (scale > 0) << 8 | 2)
        self.write(0x20210404, 1 << 31)
        self.write(0x20210004, kind << 24 | rows << 12 | columns)
        self.rest = data[scan if at is None else at:].ljust(0x4000, b"\xff")
        words = words or len(self.rest) // 4
        self.m.mem_write(self.SCAN, self.rest[:4 * words])
        self.rest = self.rest[4 * words:]
        self.write(0x20210400, 1 << 31 | words)
        if skip:
            self.write(0x20210408, skip << 24)
            self.write(0x20210408, skip << 24 | 1)
        self.write(0x20211810, free)
        self.write(0x2021180c, band or columns * rows)
        self.write(0x20211818, 1)
        for address, value in zip((0x20210870, 0x20210874, 0x20210878), predictors):
            self.write(address, value)
        self.write(0x2021087c, columns * rows)
        self.write(0x20210800, 1)
        return columns, rows, 8 * h * columns >> scale, 8 * v >> scale

    def luma(self, width, height, pair=0):
        return self.m.mem_read((self.Y, self.Y2)[pair], width * height)

    @staticmethod
    def decoded(data):
        """What Pillow makes of a JPEG, in the colours of the file."""
        image = Image.open(io.BytesIO(data))
        image.draft("YCbCr", image.size)
        return image

    def assert_decoded(self, data, size, lines_of_colour):
        """The first pair of buffers has the picture, with so many lines of CbCr."""
        width, height = size
        y, *colours = self.decoded(data).split()
        self.assertEqual(self.luma(*size), y.resize(size, Image.BOX).tobytes())
        size = width // 2, lines_of_colour
        pairs = Image.frombytes("LA", size, self.m.mem_read(self.C, 2 * size[0] * size[1]))
        for got, wanted in zip(pairs.split(), colours, strict=True):
            self.assert_like(got, wanted.resize(size, Image.BOX), 1.5)

    def assert_like(self, got, wanted, mean):
        self.assertEqual((got.size, got.mode), (wanted.size, wanted.mode))
        found = max(ImageStat.Stat(ImageChops.difference(got, wanted)).mean)
        self.assertLessEqual(found, mean, self.logged)

    def test_tables_made_for_the_picture(self):
        """Not those of Annex K: optimize makes the shortest codes for each picture."""
        for mode, lines in (("4:2:0", 24), ("4:2:2", 48), ("4:4:4", 48)):
            for restart in (0, 3):
                with self.subTest(mode, restart=restart):
                    data = self.jpeg(self.picture(64, 48), subsampling=mode, quality=92, optimize=True,
                                     restart_marker_blocks=restart)
                    self.start(data)
                    self.assertTrue(self.read(0x20211810) & 4)
                    self.assert_decoded(data, (64, 48), lines)

    def test_grey(self):
        data = self.jpeg(self.picture(48, 40).convert("L"), optimize=True)
        self.start(data)
        self.assertEqual(self.luma(48, 40), self.decoded(data).tobytes())
        self.assertFalse(any(self.m.mem_read(self.C, 48 * 40)))

    def test_rare_kinds_of_sampling(self):
        """MCUs of one colour each, in a stream made here."""
        colours = [(100, 110, 150), (160, 150, 120), (120, 128, 128), (130, 118, 140)]
        head = self.jpeg(Image.new("RGB", (8, 8)))
        codes = jpeg_hw.STD_DC_CODES
        for kind, (h, v) in {1: (4, 1), 5: (1, 2), 6: (1, 4)}.items():
            with self.subTest(kind=kind):
                last, bits = [128] * 3, ""
                for colour in colours:
                    for c in [0] * (h * v) + [1, 2]:
                        step = colour[c] - last[c]      # a DC of 8 / quantiser is one level
                        last[c] = colour[c]
                        size = abs(step).bit_length()
                        bits += codes[c > 0][size] + (f"{step if step > 0 else step + (1 << size) - 1:0{size}b}" if size else "")
                        bits += "00" if c else "1010"   # the end of a block
                bits += "1" * (-len(bits) % 8)
                stream = int(bits, 2).to_bytes(len(bits) // 8, "big").replace(b"\xff", b"\xff\x00") + b"\xff\xd9"
                data = bytearray(head)
                for n in range(2):      # quantisers of 8
                    at = data.index(b"\xff\xdb\x00\x43" + bytes([n]))
                    data[at + 5:at + 69] = bytes([8] * 64)
                at = data.index(b"\xff\xc0")
                data[at + 5:at + 9] = struct.pack(">HH", 16 * v, 16 * h)
                data[at + 11] = h << 4 | v
                columns, rows, width, lines = self.start(bytes(data[:self.segments(data)[1]]) + stream)
                self.assertEqual((columns, rows, width, lines), (2, 2, 16 * h, 8 * v))
                pairs = lines if v == 1 else lines // 2
                for n, colour in enumerate(colours):
                    x, y = n % 2 * 8 * h, n // 2
                    self.assertAlmostEqual(self.m.mem_read(self.Y + (y * lines + 1) * width + x + 1, 1)[0], colour[0], delta=1)
                    got = self.m.mem_read(self.C + (y * pairs + pairs // 2) * width + x + 4 * h, 2)
                    for value, wanted in zip(got, colour[1:]):
                        self.assertAlmostEqual(value, wanted, delta=3)

    def test_bands_go_to_the_buffers_by_turns(self):
        """As 0x080fea56 has them, which waits without interrupts. 0x0827ed94
        asks for one MCU more than a band has."""
        data = self.jpeg(self.picture(64, 48), subsampling="4:2:2")
        whole = self.decoded(data).getchannel(0)
        for more in (0, 1):
            self.write(0x20200024, 0)
            self.start(data, band=4 + more)
            for band in range(6):
                with self.subTest(more=more, band=band):
                    pair = band % 2
                    if band:
                        self.write(0x20211810, 1 << pair)
                    self.assertEqual(self.luma(64, 8, pair), whole.crop((0, 8 * band, 64, 8 * band + 8)).tobytes())
                    self.assertEqual(self.read(0x20211808), band + 1 << 16)
                    self.assertEqual(bool(self.read(0x20211810) & 4), band == 5)
                    self.assertEqual(self.read(0x20200068), 0)
            self.assertFalse(self.m.lines.get(38))

    def test_both_buffers_free_at_once(self):
        data = self.jpeg(self.picture(64, 32), subsampling="4:2:2")
        self.start(data, band=8, free=3)
        whole = self.decoded(data).getchannel(0)
        for pair in (0, 1):
            self.assertEqual(self.luma(64, 16, pair), whole.crop((0, 16 * pair, 64, 16 * pair + 16)).tobytes())
        self.assertTrue(self.read(0x20211810) & 4)

    def test_interrupts(self):
        """The coded picture comes in two buffers by turns: 0x08262e86 fills
        the one that is used up when interrupt 7 says so."""
        data = self.jpeg(self.picture(64, 64), subsampling="4:2:0", quality=95)
        self.write(0x20200024, 0xffff)
        self.start(data, words=128)
        buffer, turns = 0, 0
        while self.read(0x20200020) == 1 << 7:
            self.assertTrue(self.m.lines[38])
            self.write(0x20200028, 1 << 7)
            self.assertFalse(self.m.lines[38])
            self.assertFalse(self.read(0x20211810) & 4)
            buffer ^= 1
            turns += 1
            self.m.mem_write((self.SCAN, self.SCAN2)[buffer], self.rest[:512])
            self.rest = self.rest[512:]
            self.write(0x20210400, self.read(0x20210400) & 0x3fffffff)
            self.write(0x20210400, self.read(0x20210400) | 1 << 31 - buffer)
        self.assertGreater(turns, 2)
        self.assertEqual(self.read(0x20200020), 1 << 9)
        self.assertEqual(self.luma(64, 64), self.decoded(data).getchannel(0).tobytes())
        self.write(0x20501040, 8)       # 0x082817e6 ends with a reset
        self.assertEqual((self.read(0x20200020), self.m.lines[38]), (0, False))

    def test_damaged_stream(self):
        data = self.jpeg(self.picture(64, 48), subsampling="4:2:0")
        at = self.segments(data)[1]
        self.write(0x20200024, 0xffff)
        for name, broken in (("no code", data[:at + 40] + b"\xfe\xff\x00\xff\x00\xff\x00" + data[at + 47:]),
                             ("cut", data[:at + 100] + b"\xff\xd9")):
            with self.subTest(name):
                self.start(broken)
                self.assertTrue(self.read(0x20210800) >> 30 & 1)
                self.assertEqual(self.read(0x20200020), 1 << 13)
                self.assertFalse(self.read(0x20211810) & 4)
        self.start(data)
        self.assertFalse(self.read(0x20210800) >> 30 & 1)
        self.assertTrue(self.read(0x20211810) & 4)

    def stream_position(self, buffer=None):
        """Where the decoder is in the buffer, in bits, as 0x0827ef30 works it out."""
        words, state = self.read(0x20210404) & 0xfffff, self.read(0x20210418)
        self.assertEqual(state >> 4 & 1, buffer == self.SCAN2)
        buffer = buffer or self.SCAN
        left = 32 - (state >> 12 & 31)
        whole = left + 7 >> 3
        at = buffer + 4 * words - 1
        for _ in range(4 * ((state & 15) + 2) + (state >> 8 & 3) + whole):
            at -= 2 if self.m.mem_read(at - 1, 2) == b"\xff\x00" else 1
        return 8 * (at + 1 + whole - buffer) - left

    def test_slices_go_on_where_the_last_one_stopped(self):
        for options in (dict(subsampling="4:2:0", quality=95), dict(subsampling="4:2:2", optimize=True, quality=95),
                        dict(subsampling="4:2:2", restart_marker_rows=1), dict(subsampling="4:2:0", restart_marker_blocks=5)):
            with self.subTest(options):
                data = self.jpeg(self.picture(64, 96), **options)
                whole = self.decoded(data).getchannel(0)
                lines = 16 if options["subsampling"] == "4:2:0" else 8
                scan = position = 8 * self.segments(data)[1]
                predictors, y = (0, 0, 0), 0
                for rows in (1, 2, 3):
                    self.start(data, rows=rows, at=position // 8, skip=position % 8, predictors=predictors)
                    self.assertTrue(self.read(0x20211810) & 4)
                    self.assertEqual(self.luma(64, rows * lines),
                                     whole.crop((0, y, 64, y + rows * lines)).tobytes())
                    position = position // 8 * 8 + self.stream_position()
                    predictors = [self.read(a) for a in (0x20210870, 0x20210874, 0x20210878)]
                    y += rows * lines
                self.assertGreater(position, scan)

    def test_slice_ends_near_the_seam_of_two_buffers(self):
        """Wherever the first buffer ends, also between 0xff and the 0 behind
        it: this picture has them right behind the slice."""
        data = self.jpeg(self.picture(64, 16, seed=314), subsampling="4:2:2", quality=97)
        scan = self.segments(data)[1]
        self.start(data, rows=1)
        end = self.stream_position()
        for words in range(max(1, end // 32 - 14), end // 32 + 3):
            with self.subTest(words=words):
                self.start(data, rows=1, words=words)
                if not self.read(0x20211810) & 4:
                    self.m.mem_write(self.SCAN2, self.rest[:400])
                    self.write(0x20210400, 1 << 30 | 100)
                    self.assertTrue(self.read(0x20211810) & 4)
                    # the driver keeps the end of the buffer before, and puts it in front
                    self.m.mem_write(self.SCAN2 - 160, data[scan:][:4 * words][-160:].rjust(160, b"\1"))
                    self.assertEqual(self.stream_position(self.SCAN2) + 32 * words, end)
                else:
                    self.assertEqual(self.stream_position(), end)

    def test_a_marker_out_of_place_is_an_error(self):
        data = self.jpeg(self.picture(64, 48), subsampling="4:2:2", restart_marker_rows=1)
        lost, interval = data.index(b"\xff\xd4"), data.index(b"\xff\xdd") + 5
        for broken in (data[:lost] + data[lost + 2:], data[:interval] + b"\x08" + data[interval + 1:]):
            self.start(broken)
            self.assertTrue(self.read(0x20210800) >> 30 & 1)

    def test_smaller_pictures(self):
        data = self.jpeg(self.picture(64, 64), subsampling="4:2:0", quality=95)
        for scale in (1, 2):
            with self.subTest(scale=scale):
                self.start(data, scale=scale)
                self.assert_decoded(data, (64 >> scale, 64 >> scale), 32 >> scale)

    def test_making_a_jpeg_is_noted(self):
        self.write(0x20210000, 1 << 12)
        self.start(self.jpeg(self.picture(16, 16)))
        self.assertEqual(self.m.notes, ["the picture block makes a JPEG"])
        self.assertFalse(self.read(0x20211810) & 4)

    # the converter

    def convert(self, given, wanted, size, out, part=None, slice_lines=0, reset=True, order=None):
        """Set the converter up as 0x080102b6 or 0x0801042a do, and start it."""
        if reset:
            self.write(0x20501040, 6)
        self.write(0x20200000, 0x82)
        self.write(0x20200024, 0xffff)
        self.write(0x20200008, given << 4 | wanted)
        for address, (low, high) in ((0x2020000c, size), (0x20200010, out), (0x20200134, (part or (0, 0))[:2]),
                                     (0x20200138, part[2:] if part else size)):
            self.write(address, high << 16 | low)
        for address, value in zip((0x20200040, 0x20200044, 0x20200048, 0x20200050, 0x20200054),
                                  (self.Y, self.C, self.C2, self.OUT, self.OUT + 0x20000)):
            self.write(address, value)
        orders = {4: 0, 5: 2}
        self.write(0x20200064, (orders.get(given, 1) | {2: 2, 3: 0}.get(wanted, 1) << 2) if order is None else order)
        self.assertFalse(self.read(0x20200020))
        control = self.read(0x20200130) & ~8 | 8 * bool(part)
        if slice_lines:
            control |= 4
            self.write(0x2020013c, self.read(0x2020013c) & ~0xfff | slice_lines)
        self.write(0x20200130, control)
        self.assertFalse(self.read(0x20200020))
        self.write(0x20200130, control | 1)

    def result(self, size, mode="BGR;16"):
        count = size[0] * size[1] * (4 if mode == "BGRX" else 2)
        self.assertEqual(self.read(0x20200020), 1 << 4)
        self.write(0x20200028, 1 << 4)
        return Image.frombytes("RGB", size, self.m.mem_read(self.OUT, count), "raw", mode)

    def put(self, image, given):
        """An input for the converter."""
        w, h = image.size
        y, cb, cr = image.convert("YCbCr").split()
        if given == 4:
            self.m.mem_write(self.Y, image.tobytes("raw", "BGRX"))
            return
        if given == 5:
            self.m.mem_write(self.Y, jpeg_hw.rgb565(image))
            return
        self.m.mem_write(self.Y, y.tobytes())
        size = w // 2, h if given == 0 else h // 2
        cb, cr = (c.resize(size, Image.BOX) for c in (cb, cr))
        if given == 3:
            self.m.mem_write(self.C, cb.tobytes())
            self.m.mem_write(self.C2, cr.tobytes())
        elif given != 2:
            self.m.mem_write(self.C, Image.merge("LA", (cb, cr)).tobytes())

    def test_formats(self):
        image = Image.linear_gradient("L").resize((64, 48))
        image = Image.merge("RGB", (image, image.rotate(180), Image.new("L", image.size, 90)))
        for given in jpeg_hw.INPUTS:
            for wanted in jpeg_hw.OUTPUTS:
                with self.subTest(given=given, wanted=wanted):
                    self.put(image, given)
                    self.convert(given, wanted, image.size, image.size)
                    expected = image.convert("L").convert("RGB") if given == 2 else image
                    if wanted >= 2:
                        got = self.result(image.size, "BGRX" if wanted == 3 else "BGR;16")
                    else:
                        size = 32, 48 if wanted == 0 else 24
                        y = Image.frombytes("L", (64, 48), self.m.mem_read(self.OUT, 64 * 48))
                        pairs = Image.frombytes("LA", size, self.m.mem_read(self.OUT + 0x20000, 2 * size[0] * size[1]))
                        got = Image.merge("YCbCr", [y] + [c.resize((64, 48)) for c in pairs.split()]).convert("RGB")
                    self.assert_like(got, expected, 8)
                    self.assertEqual(self.read(0x2020013c) >> 16, 48)
                    self.assertFalse(self.read(0x20200130) & 1)

    def test_part_and_size(self):
        image = self.picture(64, 48)
        self.put(image, 5)
        self.convert(5, 2, (64, 48), (24, 20), part=(8, 12, 24, 20))
        self.assert_like(self.result((24, 20)), image.crop((8, 12, 32, 32)), 5)
        self.convert(5, 2, (64, 48), (32, 24))
        self.assert_like(self.result((32, 24)), image.resize((32, 24), Image.BILINEAR), 5)

    def test_slices_give_what_the_whole_does(self):
        image = self.picture(64, 60)
        for part, out in ((None, (64, 60)), (None, (40, 24)), (None, (80, 90)), ((8, 10, 48, 44), (30, 33))):
            with self.subTest(part=part, out=out):
                self.put(image, 5)
                self.convert(5, 2, image.size, out, part)
                whole = self.result(out)
                x, y, w, h = part or (0, 0, *image.size)
                lines, given = Image.new("RGB", out), 0
                for top in range(0, 60, 20):        # what the decoder has in its buffer
                    skip = max(0, y - top)
                    count = min(20, y + h - top) - skip
                    self.put(image.crop((0, top, 64, top + 20)), 5)
                    self.convert(5, 2, image.size, out, (x, skip, w, h), slice_lines=count, reset=top == 0)
                    total = self.read(0x2020013c) >> 16
                    self.assertGreater(total, given)
                    lines.paste(self.result((out[0], total - given)), (0, given))
                    given = total
                self.assertEqual(given, out[1])
                self.assert_like(lines, whole, 0.5)

    def test_slices_in_half_the_lines_of_colour(self):
        image = self.picture(64, 60)
        self.put(image, 5)
        self.convert(5, 1, image.size, (40, 24))
        whole = self.m.mem_read(self.OUT, 40 * 24), self.m.mem_read(self.OUT + 0x20000, 40 * 12)
        planes, given = [b"", b""], 0
        for top in range(0, 60, 20):
            self.write(0x20200028, 1 << 4)
            self.put(image.crop((0, top, 64, top + 20)), 5)
            self.convert(5, 1, image.size, (40, 24), slice_lines=20, reset=top == 0)
            count, given = (self.read(0x2020013c) >> 16) - given, self.read(0x2020013c) >> 16
            planes[0] += self.m.mem_read(self.OUT, 40 * count)
            planes[1] += self.m.mem_read(self.OUT + 0x20000, 40 * (count // 2))
        for got, wanted in zip(planes, whole):
            self.assertEqual(len(got), len(wanted))
            self.assertLessEqual(max(abs(a - b) for a, b in zip(got, wanted)), 2)
        self.write(0x20200028, 1 << 4)
        self.convert(5, 1, image.size, (40, 1))     # one line has no colours
        self.assertEqual(self.read(0x20200020), 1 << 4)

    def test_slices_too_small_for_a_line(self):
        image = self.picture(64, 64)
        given = []
        for top in range(0, 64, 8):
            self.put(image.crop((0, top, 64, top + 8)), 5)
            self.convert(5, 2, (64, 64), (4, 4), slice_lines=8, reset=top == 0)
            self.assertEqual(self.read(0x20200020), 1 << 4)
            self.write(0x20200028, 1 << 4)
            given.append(self.read(0x2020013c) >> 16)
        self.assertEqual(given, [0, 1, 1, 2, 2, 3, 3, 4])

    def test_the_reset_ends_slices(self):
        """The driver sets the bit for slices and never clears it."""
        image = self.picture(64, 48)
        self.put(image, 5)
        self.convert(5, 2, (64, 48), (64, 48), slice_lines=16)
        self.assertLess(self.read(0x2020013c) >> 16, 48)
        self.convert(5, 2, (64, 48), (64, 48))
        self.assert_like(self.result((64, 48)), image, 5)

    def test_unknown_format_is_noted(self):
        self.convert(5, 2, (16, 16), (16, 16), order=0)
        self.assertEqual(self.read(0x20200020), 0)
        self.assertEqual(len(self.m.notes), 1)


class Lzma(unittest.TestCase):
    def test_literals(self):
        """Spreadtrum's variant only differs in literals after a match, and
        bytes that never repeat have none."""
        data = bytes(range(64))
        stream = lzma.compress(data, format=lzma.FORMAT_ALONE)
        rc, _, out = lzma_engine.decode(stream, len(data))
        self.assertEqual(out, data)

    def test_bad_stream_is_an_error(self):
        rc, _, out = lzma_engine.decode(bytes(32), 64)
        self.assertFalse(rc == 0 and len(out) == 64 and any(out))

    def test_line(self):
        """Line 45 needs one of the low bits of +0x08, which the firmware
        leaves off; bits 8 to 12 clear it (flash 0x22788)."""
        m = FakeMachine()
        out = bytes(range(64))
        m.uc, m.read_span = mock.Mock(), lambda *_: lzma.compress(out, format=lzma.FORMAT_ALONE)
        engine = lzma_engine.LzmaEngine(m)
        reads, writes = engine.registers()
        status, start = lzma_engine.LZMA_BASE + lzma_engine.INT, lzma_engine.LZMA_BASE + lzma_engine.START
        m.regs[lzma_engine.LZMA_BASE + lzma_engine.DST_LEN] = len(out)
        for enabled in (0, 1):
            with self.subTest(enabled):
                m.regs[status] = 0x1f00 | enabled
                writes[status](0x1f00 | enabled)
                self.assertFalse(m.lines[lzma_engine.IRQ_LINE])
                with contextlib.redirect_stdout(io.StringIO()):
                    writes[start](lzma_engine.CTRL_START)
                self.assertEqual(m.lines[lzma_engine.IRQ_LINE], bool(enabled))
                self.assertEqual(reads[status](), 1 << 24 | enabled << 16 | enabled)
        writes[status](reads[status]() | 0x100)
        self.assertFalse(m.lines[lzma_engine.IRQ_LINE])


class FakeMemory:
    """Physical memory and CP15 for arm_exc's page-table walks."""

    def __init__(self, sctlr, ttbr, dacr):
        self.cp = {1: sctlr, 2: ttbr, 3: dacr}
        self.mem = {}

    def reg_read(self, _, t):
        return self.cp[t[3]]

    def mem_read(self, pa, n):
        return bytes(self.mem.get(pa + i, 0) for i in range(n))

    def write(self, pa, data):
        self.mem.update((pa + i, b) for i, b in enumerate(data))


class PageTables(unittest.TestCase):
    def setUp(self):
        self.uc = FakeMemory(sctlr=1, ttbr=0x4000, dacr=1)
        # a fine table for the first megabyte, with two 1 KB pages that are
        # not next to each other in memory, and the third one unmapped
        self.uc.write(0x4000, struct.pack("<I", 0x8000 | 3))
        self.uc.write(0x8000, struct.pack("<II", 0x10000 | 0x33, 0x20000 | 0x33))
        self.uc.write(0x10000 + 0x3fe, b"ab")
        self.uc.write(0x20000, b"cd")

    def test_reads_across_1k_pages(self):
        self.assertEqual(arm_exc.read_virt(self.uc, 0x3fe, 4), b"abcd")

    def test_unmapped(self):
        with self.assertRaises(arm_exc.UcError):
            arm_exc.read_virt(self.uc, 0x7fe, 4)
        self.assertEqual(len(arm_exc.read_mapped(self.uc, 0x7fe, 4)), 2)
        self.assertEqual(arm_exc.walk(self.uc, 0x800), (None, arm_exc.FSR_TRANS_PAGE))


class BootPath(MachineCase):
    """tools/boot.py: the steps of a boot and the memory map on the way."""

    def map(self, first=(), second=()):
        """The ranges of a table with these entries, and of its second-level
        tables."""
        words = [0] * 4096
        for i, word in first:
            words[i] = word
        tables = {at: dict(entries) for at, entries in second}
        return boot.ranges(words, lambda at, n: [tables[at].get(i, 0) for i in range(n)])

    def test_sections_that_follow_each_other_are_one_range(self):
        rw, cached = 3 << 10 | 2, 3 << 2
        self.assertEqual(self.map([(0, rw), (1, 1 << 20 | rw), (2, 2 << 20 | rw | cached), (3, 9 << 20 | rw | cached),
                                   (5, 10 << 20 | rw | cached)]),
                         [boot.Range(0, 2 << 20, 0, "section", 3, 0),
                          boot.Range(2 << 20, 1 << 20, 2 << 20, "section", 3, 3),
                          boot.Range(3 << 20, 1 << 20, 9 << 20, "section", 3, 3),
                          boot.Range(5 << 20, 1 << 20, 10 << 20, "section", 3, 3)])

    def test_pages_that_come_and_go(self):
        # two read-only pages among 1,024 and another megabyte without any
        found = self.map([(8, 0x8000 | 3), (9, 0x9000 | 3)],
                         [(0x8000, {7: 0x5000 | 2 << 2 | 3, 9: 0x4400 | 2 << 2 | 3}), (0x9000, {})])
        self.assertEqual(found, [boot.Range(8 << 20, 2 << 20, 0x4400, "1 KB", 0, 2, 2)])
        self.assertEqual(found[0].text(), "0x00800000-0x009fffff 0x00004400 00 10 2 pages of 1 KB")

    def test_pages_that_stay(self):
        entries = {i: 0x10000 + (i << 12) | 0x30 | 2 for i in range(256)}
        entries[255] = 0x70000 | 0x30 | 2
        self.assertEqual(self.map([(0, 0x8000 | 1)], [(0x8000, entries)]),
                         [boot.Range(0, 255 << 12, 0x10000, "4 KB", 3, 0),
                          boot.Range(255 << 12, 1 << 12, 0x70000, "4 KB", 3, 0)])

    def test_hash_of_the_first_stage(self):
        flash = bytearray(range(64))
        struct.pack_into("<I", flash, boot.HASHED_WORDS, 12)     # words
        swapped = b"".join(bytes(flash[i:i + 4][::-1]) for i in range(0, 48, 4))
        words = struct.unpack("<5I", hashlib.sha1(swapped).digest())
        self.assertEqual(boot.boot_hash(bytes(flash)), [word | 1 << 31 for word in words])
        flash[63] ^= 1                                           # behind them
        self.assertEqual(boot.boot_hash(bytes(flash)), [word | 1 << 31 for word in words])

    def test_what_it_watches(self):
        rows = [ledger.Row("0x00000010", "arm", "step", "boot", "L3", ""),
                ledger.Row("0x00000020", "label", "table", "boot", "L1", ""),
                ledger.Row("0x00000030", "arm", "", "boot", "L0", ""),
                ledger.Row("0x00000040", "thumb", "other", "uart", "L2", ""),
                ledger.Row("0x00000050", "thumb", "kernel_step", "kernel", "L2", ""),
                ledger.Row("bootrom:0x00000050", "thumb", "elsewhere", "kernel", "L2", ""),
                ledger.Row("bootrom:0x00000010", "arm", "rom_step", "boot", "L3", "")]
        self.assertEqual(boot.watched(rows, {"boot"}, {0x50}),
                         {(emu.MAIN_PROGRAM, 0x10): "step", (emu.MAIN_PROGRAM, 0x50): "kernel_step",
                          ("bootrom", 0x10): "rom_step"})

    def boot_run(self, program, case, watched, calls):
        with contextlib.redirect_stdout(io.StringIO()):
            m = boot.BootRun(self.args(program, "--slow", "--max-blocks", "100"), case, watched, calls=calls)
        return self.run_machine(self.closing(m))

    # mov r0, #5; bl 0x14; sleep; and at 0x14 a function that writes r0 to a
    # register and returns 7
    PROGRAM = [0xe3a00005, 0xe3a01000, 0xeb000001, *LOOP_WFI,
               0xe59f1008, 0xe5810000, 0xe3a00007, 0xe12fff1e, 0x8b000228]

    def test_a_call(self):
        step = ("bootrom", 0x14)
        m = self.boot_run(self.PROGRAM, "normal", {step: "note"}, True)
        self.assertEqual([s.text() for s in m.steps],
                         ["        2 bootrom:0x00000014 note(0x5, 0x0, 0x0, 0x0) -> 0x7 in 3 W8b000228=5"])
        m = self.boot_run(self.PROGRAM, "normal", {step: "note"}, False)
        self.assertEqual([s.text() for s in m.steps], ["        2 bootrom:0x00000014 note"])

    def test_a_case_changes_what_the_hardware_shows(self):
        normal, strap = (self.boot_run(self.PROGRAM, case, {}, False).regs[emu.REMAP_REG]
                         for case in ("normal", "strap"))
        self.assertEqual(normal ^ strap, 2)
        self.assertEqual(strap & 2, 0)


class Tracer(MachineCase):
    """tools/messages.py watching stubs that stand for the kernel's functions."""

    RETURN = 0xe12fff1e             # bx lr
    SIGNAL_SEND = 0x04002000
    QUEUE, SIGNAL, THREAD, MESSAGE = 0x04003000, 0x04003100, 0x04003200, 0x04003300
    NAMES = {0x04003400: b"inbox", 0x04003420: b"worker"}

    @staticmethod
    def call(function, **registers):
        """Loads registers and calls a function, all from literals."""
        code = []
        for name, value in registers.items():
            code += [0xe59f0000 | (13 if name == "sp" else int(name[1:])) << 12, 0xea000000, value]     # ldr; b over it
        return [*code, 0xe1a0e00f, 0xe59ff000, 0xea000000, function]                # mov lr, pc; ldr pc; b over it

    def trace(self, program, state=0):
        with mock.patch.object(messages, "SIGNAL_SEND", self.SIGNAL_SEND), contextlib.redirect_stdout(io.StringIO()):
            m = self.closing(messages.Tracer(self.args([*program, *LOOP_WFI], "--max-blocks", "100")))
        for address, words in {self.SIGNAL_SEND: [self.RETURN], messages.QUEUE_CREATE: [self.RETURN],
                               messages.QUEUE_SEND: [self.RETURN],
                               messages.QUEUE_RECEIVE: [0xe1a00002, self.RETURN],       # mov r0, r2: the status asked for
                               self.QUEUE: [threadx.QUEUE_ID, 0x04003400], self.MESSAGE: [self.SIGNAL],
                               self.SIGNAL: [0x00101234], self.THREAD + 0x28: [0x04003420],
                               threadx.CURRENT: [self.THREAD], threadx.SYSTEM_STATE: [state]}.items():
            m.uc.mem_write(address, struct.pack(f"<{len(words)}I", *words))
        for address, name in self.NAMES.items():
            m.uc.mem_write(address, name + b"\0")
        return self.run_machine(m)

    def test_a_message_goes_in_and_out(self):
        sending = self.call(self.SIGNAL_SEND)
        m = self.trace([*sending, *self.call(messages.QUEUE_SEND, r0=self.QUEUE, r1=self.MESSAGE),
                        *self.call(messages.QUEUE_RECEIVE, r0=self.QUEUE, r1=self.MESSAGE, r2=0, sp=0x04008000),
                        *self.call(messages.QUEUE_RECEIVE, r0=self.QUEUE, r1=self.MESSAGE, r2=10)])
        self.assertEqual(m.sent, {("inbox", 0x1234, "worker", 4): 1}, "from the call of the function that sends signals")
        self.assertEqual(m.received, {("inbox", 0x1234, "worker"): 1}, "an empty queue gives nothing")

    def test_who_sends(self):
        send = [*self.call(self.SIGNAL_SEND), *self.call(messages.QUEUE_SEND, r0=self.QUEUE, r1=self.MESSAGE)]
        for state, sender in ((1, messages.INTERRUPT), (threadx.INITIALIZING, messages.SETUP)):
            self.assertEqual(list(self.trace(send, state).sent), [("inbox", 0x1234, sender, 4)])

    def test_queues(self):
        m = self.trace([*poke(0x04008000, 80),
                        *self.call(messages.QUEUE_CREATE, r1=0x04003400, r2=2, sp=0x04008000)])
        self.assertEqual(m.queues, {"inbox": 10})


class Asleep(MachineCase):
    """What ends a wait for an interrupt."""

    def test_only_an_interrupt_does(self):
        at = emu.PSRAM_BASE
        for argv in ((), ("--slow",)):
            m = self.machine([WFI, *poke(at, 1), *LOOP_WFI], "--max-blocks", str(20 * MS), *argv)
            seen = []
            m.schedule(5 * MS, lambda: seen.append(self.word(m, at)))       # an event without one
            m.schedule(10 * MS, lambda: seen.append(self.word(m, at)))
            m.schedule(10 * MS, lambda: (m.intc.write(0, irq.IRQ_EN, 1 << 4), m.intc.set_line(4, True)))
            m.schedule(15 * MS, lambda: seen.append(self.word(m, at)))
            self.run_machine(m)
            self.assertEqual(seen, [0, 0, 1])


class Machines(MachineCase):
    def test_sleep_ends_at_the_budget(self):
        # something is always scheduled: the RTC's minute tick, at 60 s
        m = self.run_machine(self.machine(LOOP_WFI, "--max-blocks", str(5000 * MS)))
        self.assertEqual(m.stop_reason, f"block budget ({5000 * MS}) used up")
        self.assertEqual(m.nblocks, 5000 * MS)

    def test_error_in_an_event_still_saves_and_reports(self):
        state = self.dir / "state" / "flash.bin"
        m = self.machine(LOOP_WFI, "--state", str(state))

        def boom():
            m.flash[0x1000] = b"\x12"
            raise ValueError("device model bug")
        m.schedule(100 * MS, boom)
        self.run_machine(m)
        self.assertTrue(m.failed)
        self.assertIn("python error in run", m.stop_reason)
        self.assertIn("device model bug", (m.args.out / "errors.log").read_text())
        self.assertEqual(state.read_bytes()[0x1000], 0x12)
        self.assertTrue((m.args.out / "report.txt").exists())

    def test_error_that_cannot_be_logged(self):
        state = self.dir / "state" / "flash.bin"
        m = self.machine(LOOP_WFI, "--state", str(state))

        class FullDisk:
            def write(self, text):
                raise OSError("disk full")
            flush = close = lambda self: self.write("")
        m.errors.close()
        m.errors = FullDisk()

        def boom():
            m.flash[0x1000] = b"\x12"
            raise ValueError("device model bug")
        m.schedule(100 * MS, boom)
        m.vbc.close = lambda: 1 / 0
        # nor printed: the log's disk is stdout's too
        with mock.patch("builtins.print", side_effect=OSError("disk full")):
            m.run()
        self.assertEqual(m.saved.battery(), round(m.battery.mv))
        self.assertIn("python error in run", m.stop_reason)
        self.assertEqual(state.read_bytes()[0x1000], 0x12)
        self.assertTrue((m.args.out / "report.txt").exists())

    def test_error_in_a_register_handler(self):
        m = self.machine(poke(0x80000008, 1) + LOOP_WFI)

        def boom(value):
            raise ValueError("handler bug")
        m.write_handlers[0x80000008] = boom
        self.run_machine(m)
        self.assertTrue(m.failed)
        self.assertIn("handler bug", (m.args.out / "errors.log").read_text())

    def test_failing_to_finish_one_thing_does_not_lose_the_rest(self):
        state = self.dir / "state" / "flash.bin"
        m = self.machine(LOOP_WFI, "--state", str(state), "--max-blocks", str(100 * MS))
        m.flash[0x1000] = b"\x12"
        m.vbc.close = lambda: 1 / 0
        self.run_machine(m)
        self.assertEqual(state.read_bytes()[0x1000], 0x12)
        self.assertTrue((m.args.out / "report.txt").exists())
        self.assertIn("ZeroDivisionError", (m.args.out / "errors.log").read_text())

    def test_autosave_survives_a_full_disk(self):
        m = self.machine(LOOP_WFI, "--state", str(self.dir / "state" / "flash.bin"))
        m.on_flash_change()
        m.nblocks = (emu.AUTOSAVE_MS + 1) * MS

        def full(data):
            raise OSError("disk full")
        m.saved.save = full
        with contextlib.redirect_stdout(io.StringIO()):
            m.autosave()
        self.assertEqual(m.flash_changed_at, m.nblocks, "tried again later")

    def polls(self, addr, *argv, reading=0x20100010):
        """Read a register over and over, writing to addr each time."""
        loop = peek(reading, emu.IRAM_BASE) + poke(addr, 1)
        loop.append(0xea000000 | (-(len(loop) + 2) & 0xffffff))
        return self.run_machine(self.machine(loop, "--poll-limit", "100", "--max-blocks", "5000", *argv))

    def test_polling_stops_unless_something_is_written(self):
        self.assertEqual(self.polls(emu.IRAM_BASE).stop_reason,
                         "endless wait for register 0x20100010 (DMA controller)")
        for addr in (0x20200000, sfc.SFC_BASE + sfc.CMD):
            self.assertIn("block budget", self.polls(addr).stop_reason)

    def test_polling_the_flash_controller(self):
        status = sfc.SFC_BASE + sfc.STATUS
        native = self.polls(emu.IRAM_BASE, reading=status)
        python = self.polls(emu.IRAM_BASE, "--slow", reading=status)
        self.assertIsNotNone(native.sfc.page)
        self.assertIsNone(python.sfc.page)
        self.assertEqual(native.stop_reason, "endless wait for register 0x20a00010 (SPI flash controller: status)")
        self.assertEqual((native.stop_reason, native.sfc.stats()[status][0]),
                         (python.stop_reason, python.stats[status][0]))
        for addr in (0x20200000, sfc.SFC_BASE + sfc.CMD):
            self.assertIn("block budget", self.polls(addr, reading=status).stop_reason)

    def test_image_rotator_is_no_empty_address(self):
        m = self.run_machine(self.machine([0xe59f0004, 0xe5901000, 0xeafffffe, 0x98000404],     # ldr r0; ldr r1, [r0]; b .
                                          "--max-blocks", "100"))
        self.assertIn("block budget", m.stop_reason)

    def test_stuck_loop_stops(self):
        m = self.run_machine(self.machine([0xeafffffe], "--poll-limit", "1000"))     # b .
        self.assertIn("spinning", m.stop_reason)

    def test_deterministic(self):
        runs = [self.run_machine(self.machine(SPIN, "--max-blocks", "100000", "--poll-limit", "1000000"))
                for _ in range(2)]
        regs = [m.uc.reg_read(emu.arm.UC_ARM_REG_R0) for m in runs]
        self.assertEqual(regs[0], regs[1])

    def test_known_registers_and_remap(self):
        m = self.run_machine(self.machine(
            peek(0x8b000360, emu.IRAM_BASE) + peek(emu.REMAP_REG, emu.IRAM_BASE + 4) + LOOP_WFI,
            "--max-blocks", "1000"))
        self.assertEqual(self.word(m, emu.IRAM_BASE), 0x53433635)
        self.assertEqual(self.word(m, emu.IRAM_BASE + 4), 3)

    def flash_id(self, *argv):
        """Read the flash ID through the controller: one command byte out,
        three bytes in."""
        base = sfc.SFC_BASE
        program = (poke(base + sfc.TBUF_CLR, 1)
                   + poke(base + sfc.CMD, 0x9f) + poke(base + sfc.CMD + 4, 0)
                   + poke(base + sfc.TYPE_INFO, 0x01 | (0x01 | 2 << 3 | sfc.OP_READ << 5) << 8)
                   + poke(base + sfc.SOFT_REQ, 1)
                   + peek(base + sfc.CMD + 4, emu.IRAM_BASE) + peek(base + sfc.STATUS, emu.IRAM_BASE + 4)
                   + poke(base + sfc.INT_CLR, 1) + peek(base + sfc.STATUS, emu.IRAM_BASE + 8)
                   + peek(base + sfc.SOFT_REQ, emu.IRAM_BASE + 12) + poke(base + sfc.TBUF_CLR, 1)
                   + peek(base + sfc.TYPE_INFO, emu.IRAM_BASE + 16) + peek(base + sfc.CMD, emu.IRAM_BASE + 20)
                   + LOOP_WFI)
        m = self.run_machine(self.machine(program, "--max-blocks", "1000", *argv))
        table = [line for line in (m.args.out / "report.txt").read_text().splitlines()
                 if line.startswith("  20a000")]
        return m, [self.word(m, emu.IRAM_BASE + 4 * i) for i in range(6)], table

    def test_flash_controller(self):
        native, words, table = self.flash_id()
        self.assertIsNotNone(native.sfc.page)
        self.assertEqual(words, [0xef401600, 3, 2, 0, 0, 0])
        python, words2, table2 = self.flash_id("--trace-after", "0", "--trace-addrs", "0x20a00000:0x20a00fff")
        self.assertIsNone(python.sfc.page)
        self.assertEqual(words2, words)
        self.assertEqual(table2, table, "both count register accesses alike")
        self.assertTrue(table)
        self.assertIn("20a00004", (python.args.out / "mmio_trace.log").read_text())

    def test_error_in_a_flash_command(self):
        sfc_transaction, sfc.SpiFlash.transaction = sfc.SpiFlash.transaction, lambda *a: 1 / 0
        self.addCleanup(setattr, sfc.SpiFlash, "transaction", sfc_transaction)
        m, _, _ = self.flash_id()
        self.assertTrue(m.failed)
        self.assertIn("ZeroDivisionError", (m.args.out / "errors.log").read_text())

    def test_interrupt(self):
        """A keypress wakes the sleeping CPU into the IRQ vector."""
        handler = poke(emu.IRAM_BASE, 0x1234) + [0xeafffffe]
        start = 0x80 // 4
        rom = [0xea000000 | (start - 2)] + [0xeafffffe] * 5 + [0xea000000]     # reset; ...; IRQ: b 0x20
        rom += [0xeafffffe] + handler
        rom += [0xeafffffe] * (start - len(rom))
        rom += poke(0x80000008, 1 << keypad.IRQ_LINE) + poke(keypad.KPD_BASE + keypad.INT_EN, 0xff)
        rom += poke(keypad.KPD_BASE + keypad.CTRL, keypad.ON)
        rom += [0xe3a00053, 0xe121f000]      # mov r0, #0x53; msr cpsr_c, r0 (IRQs on)
        rom += LOOP_WFI
        m = self.run_machine(self.machine(rom, "--keys", "50:2", "--max-blocks", str(100 * MS),
                                          "--poll-limit", str(1 << 30)))
        self.assertEqual(self.word(m, emu.IRAM_BASE), 0x1234, m.stop_reason)
        self.assertEqual(m.intc.delivered, {keypad.IRQ_LINE: 1})

    def every_way(self, program, *argv):
        """The machine after the program: with either native hook, and with every access in Python."""
        modes = [], ["--calls", str(self.dir / "calls.txt")], ["--trace-limit", "1"], ["--slow"]
        return [(mode, self.run_machine(self.machine(program, "--poll-limit", str(1 << 30), *argv, *mode))) for mode in modes]

    def test_the_alarm_of_the_ms_counter(self):
        """It comes as a FIQ, before an IRQ that waits too, and once: the
        handler clears it as the firmware's does, with 9."""
        ram = emu.IRAM_BASE
        def handler(at, *more):         # count at `at`, note the ms
            return [0xe59f000c, 0xe5901000, 0xe2811001, 0xe5801000, 0xea000000, at,
                    *peek(counter.MS, at + 4), *more, 0xe25ef004]           # subs pc, lr, #4
        fiq = handler(ram, *peek(counter.INT, ram + 8), *poke(counter.INT, 9), *peek(counter.INT, ram + 12))
        off = poke(irq.TIMER_BASES[0] + irq.INT, irq.INT_CLR)
        rom = [0xea000000 | 0x100 // 4 - 2, *[0xeafffffe] * 5, 0xea000000 | (0x200 - 0x18) // 4 - 2, *fiq]      # reset, IRQ, FIQ
        self.assertLessEqual(len(rom), 0x100 // 4)
        rom += [0] * (0x100 // 4 - len(rom))
        rom += [*poke(irq.INTC_BANKS[0] + irq.FIQ_EN, 1 << 24), *poke(irq.INTC_BANKS[0] + irq.IRQ_EN, 1 << 4),
                *poke(irq.TIMER_BASES[0] + irq.LOAD, 0), *poke(irq.TIMER_BASES[0] + irq.INT, irq.INT_EN),
                *poke(irq.TIMER_BASES[0] + irq.CTL, irq.CTL_RUN),
                *poke(counter.TIME, 3), *poke(counter.INT, 1)]
        busy = [0xe3a03000 | 0xa05, 0xe2533001, 0x1afffffd]     # r3 = 0x5000; subs r3, #1; bne: 5 ms with both masked
        rom += [*busy, 0xe321f01f]                              # msr cpsr_c, #0x1f
        for what, end in (("busy", SPIN), ("asleep", LOOP_WFI)):
            program = rom + end
            self.assertLessEqual(len(program), 0x200 // 4)
            program += [0] * (0x200 // 4 - len(program)) + handler(ram + 0x10, *off)
            for mode, m in self.every_way(program, "--max-blocks", str(50 * MS)):
                with self.subTest(what, mode=mode):
                    found = [self.word(m, ram + at) for at in (0, 4, 8, 12, 0x10, 0x14)]
                    self.assertEqual(found, [1, 5, 7, 1, 1, 5], m.stop_reason)
                    self.assertEqual((m.intc.fiqs_delivered, m.intc.delivered, m.exc.counts), ({24: 1}, {4: 1}, {"fiq": 1, "irq": 1}))

    def test_the_alarm_wakes_the_cpu(self):
        rom = [0xea000000 | 0x100 // 4 - 2, *[0xeafffffe] * 6, *peek(counter.MS, emu.IRAM_BASE), *poke(counter.INT, 9),
               0xe25ef004]
        rom += [0] * (0x100 // 4 - len(rom))
        rom += [*poke(irq.INTC_BANKS[0] + irq.FIQ_EN, 1 << 24), *poke(counter.TIME, 30), *poke(counter.INT, 1), 0xe321f01f]
        for mode, m in self.every_way(rom + LOOP_WFI, "--max-blocks", str(50 * MS)):
            self.assertEqual((self.word(m, emu.IRAM_BASE), m.counter.rings), (30, 1), mode)

    def test_the_counters_are_the_same_every_way(self):
        """C answers for them in fast mode: whole and in part, and counted."""
        def part(code, addr, to):       # ldrb or ldrh, and nothing else
            return [code if word == 0xe5902000 else word for word in peek(addr, to)]
        reads = [*peek(counter.MS, emu.IRAM_BASE), *peek(counter.TICKS, emu.IRAM_BASE + 4),
                 *part(0xe5d02000, counter.MS + 1, emu.IRAM_BASE + 8), *part(0xe1d020b0, counter.TICKS + 2, emu.IRAM_BASE + 12),
                 *peek(counter.TIME, emu.IRAM_BASE + 16), *peek(counter.BASE + 0x10, emu.IRAM_BASE + 20)]
        start = [*poke(counter.TIME, 0x1234567), *poke(counter.BASE + 0x10, 7),
                 0xe3a03a7d, 0xe2533001, 0x1afffffd]            # r3 = 512,000; subs r3, #1; bne: 128 ms
        end = [0xe3a00000, *LOOP_WFI]                           # r0 = 0: the report reads where it points
        seen = []
        for mode, m in self.every_way([*start, *reads, *end], "--max-blocks", str(300 * MS)):
            words = [self.word(m, emu.IRAM_BASE + 4 * i) for i in range(6)]
            self.assertEqual(words, [128, 128 * 32768 // 1000, 0, 0, 0x1234567, 7], mode)
            table = {a: s for a, s in m.accesses().items() if a >> 12 == counter.BASE >> 12}
            self.assertEqual({a: s[:2] for a, s in table.items()},
                             {counter.MS: [1, 0], counter.TICKS: [1, 0], counter.MS + 1: [1, 0], counter.TICKS + 2: [1, 0],
                              counter.TIME: [1, 1], counter.BASE + 0x10: [1, 1]}, mode)
            seen.append(table)
        self.assertEqual(seen, seen[:1] * len(seen))

    def test_switched_on_again(self):
        m = self.machine(LOOP_WFI, "--keys", "5000:end:4000", "--max-blocks", str(1000 * MS), "--tasks", "7",
                         "--state", str(self.dir / "state" / "flash.bin"))
        m.eic.set_headset(True)
        with contextlib.redirect_stdout(io.StringIO()):
            m.battery.set_mv(3700)
            m.battery.plug(True)
        self.run_machine(m)
        with contextlib.redirect_stdout(io.StringIO()):
            again = self.closing(m.successor(off_for=60))
            third = self.closing(again.successor(charger=False))
        self.assertTrue(again.eic.headset)
        self.assertTrue(again.battery.plugged)
        self.assertFalse(third.battery.plugged)
        self.assertAlmostEqual(again.battery.mv, m.battery.mv, delta=1)
        self.assertEqual(again.args.keys, [])
        self.assertFalse(again.looks)
        self.assertEqual(again.pmic.clock(), datetime.datetime(2026, 1, 1, 0, 1, 1))
        self.assertEqual([x.args.out for x in (m, again, third)],
                         [self.dir / "out", self.dir / "out" / "boot2", self.dir / "out" / "boot3"])

    def test_restarted_by_the_watchdog(self):
        """The program starts it with 33 ticks and hangs. The next boot finds
        the RAM and the marks, but the one that such a restart clears."""
        rom = (poke(emu.IRAM_BASE, 0x1234) + poke(pmic.MARKS[0], 0x1f1f) + poke(pmic.MARKS[1], 0x1f1f)
               + poke(watchdog.LOCK, watchdog.UNLOCK) + poke(watchdog.LOAD_LO, 33)
               + poke(watchdog.CTRL, watchdog.CTRL_RUN | watchdog.CTRL_RESTART) + LOOP_WFI)
        m = self.run_machine(self.machine(rom, "--max-blocks", str(1000 * MS)))
        self.assertEqual(m.stop_reason, emu.RESTARTED)
        self.assertTrue(m.restarted)
        with contextlib.redirect_stdout(io.StringIO()):
            again = self.closing(m.successor())
        self.assertEqual(self.word(again, emu.IRAM_BASE), 0x1234)
        self.assertEqual([again.regs.get(a, 0) for a in pmic.MARKS[:2]], [0x1f1f, 0])
        self.assertEqual([self.closing(again.successor()).regs.get(a, 0) for a in pmic.MARKS[:2]], [0, 0])

    def test_out_is_created(self):
        self.machine(LOOP_WFI, "--out", str(self.dir / "a" / "b"))
        self.assertTrue((self.dir / "a" / "b" / "errors.log").exists())


class Kernel:
    """RAM with kernel objects in it, laid out as threadx.py reads them."""

    def __init__(self, flash=b""):
        self.ram = bytearray(emu.PSRAM_SIZE)
        self.names = threadx.Names(flash)
        self.next = threadx.RAM + 0x1000

    def put(self, address, *words):
        struct.pack_into(f"<{len(words)}I", self.ram, address - threadx.RAM, *words)

    def room(self, size):
        at, self.next = self.next, self.next + (size + 7 & ~7)
        return at

    def text(self, text):
        at = self.room(len(text) + 1)
        self.ram[at - threadx.RAM:at - threadx.RAM + len(text)] = text.encode()
        return at

    def object(self, size, words):
        """An object with words at these offsets; a str is stored first."""
        at = self.room(size)
        for offset, value in words.items():
            self.put(at + offset, self.text(value) if isinstance(value, str) else value)
        return at

    def link(self, addresses, offset):
        """Make a circular list of objects; its first."""
        for a, b in zip(addresses, addresses[1:] + addresses[:1]):
            self.put(a + offset, b)
        return addresses[0]

    def created(self, where, link, *addresses):
        self.put(where[0], self.link(list(addresses), link))
        self.put(where[1], len(addresses))

    def task(self, name, state=0, stack=256, used=0, most=0, **words):
        """A task that uses `used` bytes of its stack now and used `most` once."""
        start = self.room(stack)
        end = start - threadx.RAM + stack
        self.ram[end - stack:end - most] = b"\x5a" * (stack - most)
        self.room(8)    # for the block of the layer above
        return self.object(0xbc, {0: threadx.THREAD_ID, 8: start + stack - used, 0xc: start, 0x10: start + stack - 1,
                                  0x14: stack, 0x28: name, 0x30: state,
                                  **{int(offset[1:], 16): value for offset, value in words.items()}})

    def snapshot(self, ms=0, sp=0):
        return threadx.Snapshot(bytes(self.ram), ms, self.names, sp)


class ThreadX(unittest.TestCase):
    def tasks(self, kernel, *tasks, **snapshot):
        kernel.created(threadx.THREADS, 0xa8, *tasks)
        return {t.name: t for t in kernel.snapshot(**snapshot).tasks()}

    def test_tasks(self):
        k = Kernel()
        queue = k.object(0x38, {0: threadx.QUEUE_ID, 4: "inbox"})
        k.put(threadx.TICK_OFFSET, 30)
        idle = k.task("idle", used=40, most=100, x2c=9, x4=7)
        k.put(idle - 8, 0x20021201, 12)
        found = self.tasks(
            k, idle,
            k.task("waiter", 5, x8c=queue, x68=1530, x78=1),
            k.task("patient", 5, x8c=queue, x68=0xffffffff),
            k.task("sleeper", 4, x68=1031, x78=1),
            k.task("late", 4, x68=900, x78=1),
            k.task("paused", 3), k.task("done", 1), k.task("killed", 2), k.task("odd", 77), ms=1000)
        self.assertEqual(found["idle"], threadx.Task(idle, "idle", 12, 9, "ready", "", None, 7, 256, 40, 100))
        self.assertEqual([(t.state, t.waits_for, t.timeout_ms) for t in found.values()][1:],
                         [("waits: queue", "inbox", 500), ("waits: queue", "inbox", None), ("sleeping", "", 1),
                          ("sleeping", "", 0), ("suspended", "", None), ("completed", "", None),
                          ("terminated", "", None), ("state 77", "", None)])
        self.assertIsNone(found["waiter"].id, "not made by the layer above the kernel")

    def test_deadlines_go_round(self):
        """They are 32 bits, and the counter goes past them after 49 days."""
        k = Kernel()
        k.put(threadx.TICK_OFFSET, 0xfffffff0)
        self.assertEqual(self.tasks(k, k.task("t", 4, x68=0x10, x78=1), ms=8)["t"].timeout_ms, 0x18)

    def test_the_running_task(self):
        k = Kernel()
        at = k.task("t", used=8, most=100)
        k.put(threadx.CURRENT, at)
        end = k.snapshot().word(at + 0xc) + 256
        task = self.tasks(k, at, sp=end - 60)["t"]
        self.assertEqual((task.state, task.stack_used), ("running", 60), "by the CPU's stack pointer")
        self.assertIsNone(self.tasks(k, at, sp=0x40000100)["t"].stack_used, "in an interrupt, on another stack")
        k.put(at + 0x30, 5)
        k.put(at + 0x8c, at)
        self.assertEqual(self.tasks(k, at)["t"].state, "waits: queue", "it has given up the CPU already")

    def test_objects(self):
        k = Kernel()
        a, b = k.task("a"), k.task("b")
        k.link([a, b], 0x90)
        k.created(threadx.QUEUES, 0x30, k.object(0x38, {0: threadx.QUEUE_ID, 4: "q", 8: 2, 0xc: 10, 0x10: 3,
                                                        0x28: a, 0x2c: 2}))
        k.created(threadx.SEMAPHORES, 0x14,
                  k.object(0x1c, {0: threadx.SEMAPHORE_ID, 4: "s1", 8: 4}),
                  k.object(0x1c, {0: threadx.SEMAPHORE_ID, 4: "s2", 0xc: b, 0x10: 2}))
        k.created(threadx.MUTEXES, 0x24,
                  k.object(0x2c, {0: threadx.MUTEX_ID, 4: "m1", 8: 1, 0xc: a, 0x1c: b, 0x20: 1}),
                  k.object(0x2c, {0: threadx.MUTEX_ID, 4: "m2", 0xc: a}))
        k.created(threadx.EVENT_FLAGS, 0x18, k.object(0x20, {0: threadx.EVENT_FLAGS_ID, 4: "e", 8: 0x81}))
        k.created(threadx.TIMERS, 0x28,
                  k.object(0x30, {0: threadx.TIMER_ID, 4: "on", 8: 250, 0xc: 100, 0x18: 1}),
                  k.object(0x30, {0: threadx.TIMER_ID, 4: "off", 8: 250}))
        s = k.snapshot(ms=200)
        self.assertEqual([q[1:] for q in s.queues()], [("q", 8, 3, 10, ["a", "b"])])
        self.assertEqual([x[1:] for x in s.semaphores()], [("s1", 4, []), ("s2", 0, ["b", "a"])])
        self.assertEqual([m[1:] for m in s.mutexes()], [("m1", 1, "a", ["b", "a"]), ("m2", 0, "", [])])
        self.assertEqual([e[1:] for e in s.event_flags()], [("e", 0x81, [])])
        self.assertEqual([t[1:] for t in s.timers()], [("on", 50, 100), ("off", None, 0)])
        self.assertEqual(s.problems, [])

    def test_byte_pools(self):
        k = Kernel()
        k.created(threadx.BYTE_POOLS, 0x2c,
                  k.object(0x48, {0: threadx.BYTE_POOL_ID, 4: "p", 8: 300, 0xc: 5, 0x1c: 1000, 0x38: 100}),
                  k.object(0x48, {0: threadx.BYTE_POOL_ID, 4: "new", 8: 992, 0xc: 2, 0x1c: 1000, 0x38: 0xffffffff}))
        self.assertEqual([p[1:] for p in k.snapshot().pools()],
                         [("p", "byte pool", 1000, 300, 900, 5, []), ("new", "byte pool", 1000, 992, 0, 2, [])])

    def heap(self, k, name, pieces):
        """A heap of pieces (size, whether it is used); the last is the top."""
        at = k.room(0x44)
        state = k.room(0x1cc)
        size = sum(n for n, _ in pieces)
        base = k.room(size + 8)
        k.put(at, threadx.HEAP_ID, size, state)
        k.ram[at + 0xc - threadx.RAM:at + 0xc - threadx.RAM + len(name)] = name.encode()
        piece = base
        for n, used in pieces:
            k.put(piece + 4, n | 1 | used << 1)
            k.put(state + 0x18, piece)
            piece += n
        k.put(state + 0x1bc, base, size + 8, 0)
        for head in (at + 0x34, at + 0x3c):
            k.put(head, head)
        return at

    def test_heaps(self):
        k = Kernel()
        outer = self.heap(k, "outer", [(0x40, True), (0x20, False), (0x18, True), (0x100, False)])
        inner = self.heap(k, "inner", [(0x40, True), (0x80, False)])
        k.put(threadx.HEAPS, outer + 0x3c)
        k.put(outer + 0x3c, threadx.HEAPS)
        k.put(outer + 0x34, inner + 0x34)
        k.put(inner + 0x34, outer + 0x34)
        s = k.snapshot()
        self.assertEqual([p[1:] for p in s.pools()], [("outer", "heap", 0x178, 0x120, None, 2, []),
                                                      ("inner", "heap in it", 0xc0, 0x80, None, 1, [])])
        self.assertEqual(s.problems, [])
        k.put(inner, 0)
        s = k.snapshot()
        self.assertEqual([p.name for p in s.pools()], ["outer"])
        self.assertIn("heaps: ", s.problems[0])

    def test_damaged_lists_are_cut_off_and_noted(self):
        def problems(change):
            k = Kernel()
            tasks = [k.task(name) for name in "abc"]
            k.created(threadx.THREADS, 0xa8, *tasks)
            change(k, tasks)
            s = k.snapshot()
            self.assertIn("damaged:", s.text())
            return [t.name for t in s.tasks()], s.problems[-1]
        self.assertEqual(problems(lambda k, t: k.put(threadx.THREADS[1], 4)),
                         (["a", "b", "c"], "tasks: 3 in the list, 4 by the kernel's count"))
        for change in (lambda k, t: k.put(t[1] + 0xa8, 0), lambda k, t: k.put(t[1] + 0xa8, 0x20000000),
                       lambda k, t: k.put(t[2] + 0xa8, t[1])):
            names, problem = problems(change)
            self.assertEqual(names, [])
            self.assertIn("tasks: ", problem)
        names, problem = problems(lambda k, t: k.put(t[1], 0))
        self.assertEqual(names, ["a"])
        self.assertIn("is none", problem)

    def test_no_kernel(self):
        k = Kernel()
        self.assertIn("isn't running yet", k.snapshot().text())
        k.created(threadx.THREADS, 0xa8, k.task("t"))
        self.assertIn("  t ", k.snapshot().text())
        k.put(threadx.SYSTEM_STATE, threadx.INITIALIZING)
        self.assertIn("isn't running yet", k.snapshot().text())

    def test_names_in_the_flash_and_in_paged_code(self):
        pages = [bytearray(threadx.PAGE), bytearray(0x100)]
        pages[0][-4:], pages[1][:3] = b"long", b"ed\0"
        flash = bytearray(b"\xff" * 0x40000)
        flash[0x100:0x106] = b"plain\0"
        table = threadx.USER_PAGES + 0x1000
        struct.pack_into("<2I", flash, threadx.USER_PAGES + 8, 0x1000, len(pages))
        struct.pack_into("<2I", flash, table, 0x10, 0x800)
        k = Kernel(flash)
        streams = {bytes(flash[threadx.USER_PAGES + 0x10:threadx.USER_PAGES + 0x800]): bytes(pages[0]),
                   bytes(flash[threadx.USER_PAGES + 0x800:table]): bytes(pages[1])}
        with mock.patch.object(lzma_engine, "decode", side_effect=lambda data, size: (0, 0, streams[data])) as decode:
            s = k.snapshot()
            self.assertEqual(s.name(0x100), "plain")
            self.assertEqual(s.name(threadx.USER + 0xffc), "longed", "over the end of a page")
            self.assertEqual(s.name(threadx.USER + 0x1001), "d")
            self.assertEqual(s.name(threadx.USER + 0x2000), "0x08002000", "past the last page")
            self.assertEqual(decode.call_count, 2, "a page is decoded once")
        self.assertEqual(s.name(0), "-")
        self.assertEqual(s.name(0x20000000), "0x20000000")
        self.assertEqual(s.name(0x200), "0x00000200", "not text")


class Looks(MachineCase):
    """Looking at the kernel while the machine runs."""

    def kernel(self, m, name="worker"):
        k = Kernel()
        k.created(threadx.THREADS, 0xa8, k.task(name))
        m.uc.mem_write(emu.PSRAM_BASE, bytes(k.ram))

    def listing(self, m):
        return (m.args.out / "threadx.txt").read_text()

    def test_a_look_changes_nothing(self):
        """SPIN counts its rounds in r0, and the hook the times a block
        re-enters itself, which end this run."""
        def run(*argv):
            m = self.machine(SPIN, "--max-blocks", str(20 * MS), "--poll-limit", str(17 * MS), *argv)
            self.kernel(m)
            self.run_machine(m)
            return m, (m.stop_reason, m.nblocks, m.uc.reg_read(emu.arm.UC_ARM_REG_R0))
        for slow in [], ["--slow"]:
            with self.subTest(slow):
                _, without = run(*slow)
                m, with_looks = run("--tasks", ",".join(map(str, range(1, 40))), *slow)
                self.assertIn("spinning", without[0])
                self.assertEqual(with_looks, without)
                text = self.listing(m)
                for ms in range(1, 17):
                    self.assertIn(f"ThreadX at {ms} ms\n", text)
                self.assertIn("not reached: 39 ms", text)
                self.assertEqual(text.count("  worker  "), text.count("ThreadX at"))
                self.assertIn("At the end of the run:\nThreadX at 17 ms", text)

    def test_looks_while_the_phone_sleeps(self):
        m = self.machine(LOOP_WFI, "--max-blocks", str(1000 * MS), "--tasks", "10,20,999")
        self.kernel(m)
        self.run_machine(m)
        self.assertEqual([line for line in self.listing(m).splitlines() if "ThreadX" in line],
                         [f"ThreadX at {ms} ms" for ms in (10, 20, 999, 1000)])
        self.assertEqual(m.nblocks, 1000 * MS)
        self.assertEqual(m.wfi_blocks // MS, 999, "and it slept as long")

    def test_a_look_for_another_thread(self):
        """The live window's: at once, though the phone is asleep or busy."""
        for program in LOOP_WFI, SPIN:
            with self.subTest(program):
                m = self.machine(program, "--max-blocks", str(1 << 62), "--poll-limit", str(1 << 30),
                                 "--power-key-ms", "60000")     # nothing else wakes it for a while
                self.kernel(m)
                m.realtime = True
                thread = threading.Thread(target=self.run_machine, args=(m,))
                thread.start()
                try:
                    for _ in range(2):
                        before = m.kernel
                        m.request_look()
                        until = time.monotonic() + 10
                        while m.kernel is before and time.monotonic() < until:
                            time.sleep(0.01)
                        self.assertIsNot(m.kernel, before)
                        self.assertEqual([t.name for t in m.kernel.tasks()], ["worker"])
                finally:
                    m.stop("enough")
                    m.input_ready.set()
                    thread.join(10)
                self.assertFalse(m.failed)


class Firmware:
    """A small flash image to fail in, with the assertion where the phone's
    firmware has it. ARM code at 0 calls through a veneer into Thumb code: the
    task's function, which calls the check at CHECK or the wait at WAIT."""
    TASK, CHECK, WAIT, READ, MESSAGE, FILE = 0x1000, 0x1100, 0x1200, 0x1300, 0x2000, 0x2040
    SWITCH = threadx.RAM + 0x300000     # CHECK fails once this isn't 0
    LINE = 77
    STATUS = 0x8200135c                 # what WAIT waits for, behind the ADI

    def __init__(self, calls):
        self.flash = bytearray(b"\xff" * 0x20000)
        self.stack = None
        # ldr sp, =stack; mov lr, pc; ldr pc, =veneer; b .; the literals
        self.arm(0, 0xe59fd008, 0xe1a0e00f, 0xe59ff004, 0xeafffffe, 0, 0x40)
        self.arm(0x40, 0xe51ff004, self.TASK | 1)
        # push {r4, lr}; sub sp, #16; 1: bl calls; b 1b
        self.thumb(self.TASK, 0xb510, 0xb084, *self.bl(self.TASK + 4, calls), 0xe7fc)
        # push {r0, r1}; push {r4, lr}; ldr r0, =SWITCH; ldr r0, [r0]; cmp r0, #0; beq 1f;
        # ldr r0, =MESSAGE; ldr r1, =FILE; movs r2, #LINE; bl ASSERT_AT; 1: pop {r4}; pop {r3}; add sp, #8; bx r3
        self.thumb(self.CHECK, 0xb403, 0xb510, 0x4806, 0x6800, 0x2800, 0xd004, 0x4805, 0x4906, 0x2200 | self.LINE,
                   *self.bl(self.CHECK + 0x12, faults.ASSERT_AT), 0xbc10, 0xbc08, 0xb002, 0x4718)
        self.arm(self.CHECK + 0x20, self.SWITCH, self.MESSAGE, self.FILE)
        # push {lr}; 1: bl READ; lsls r0, r0, #31; beq 1b; pop {pc}
        self.thumb(self.WAIT, 0xb500, *self.bl(self.WAIT + 2, self.READ), 0x07c0, 0xd0fb, 0xbd00)
        # push {r4, lr}; sub sp, #8; ldr r1, =ADI; ldr r2, =STATUS's offset; str r2, [r1, #8];
        # ldr r0, [r1, #12]; add sp, #8; pop {r4, pc}
        self.thumb(self.READ, 0xb510, 0xb082, 0x4902, 0x4a03, 0x608a, 0x68c8, 0xb002, 0xbd10)
        self.arm(self.READ + 0x10, 0x82000000, self.STATUS & 0xfff)
        # push {r4, lr}; movs r3, #0; bl ASSERT; pop {r4, pc}
        self.thumb(faults.ASSERT_AT, 0xb510, 0x2300, *self.bl(faults.ASSERT_AT + 4, faults.ASSERT), 0xbd10)
        # push {r0-r7, lr}; b .
        self.thumb(faults.ASSERT, 0xb5ff, 0xe7fe)
        for at, text in (self.MESSAGE, b"count <\n  limit\0"), (self.FILE, b"src/check.c\0"):
            self.flash[at:at + len(text)] = text

    def arm(self, at, *words):
        struct.pack_into(f"<{len(words)}I", self.flash, at, *words)

    def thumb(self, at, *halves):
        struct.pack_into(f"<{len(halves)}H", self.flash, at, *halves)

    @staticmethod
    def bl(at, target):
        offset = target - at - 4
        return 0xf000 | offset >> 12 & 0x7ff, 0xf800 | offset >> 1 & 0x7ff


class Drivers(MachineCase):
    """tools/drivers.py: what the functions of the drivers do in a run."""
    OUTER, INNER, WAIT, DONE = 0x00010500, 0x00010600, drivers.BORROWED, 0x04300000

    def program(self, *firmware, vector=(), **code):
        """A boot ROM and a flash that run firmware, in ARM code, past the
        first stage, which calls OUTER too; code: address -> instructions."""
        rom = [*poke(0x40000020, 0xe5810000), *poke(0x40000024, 0xe3a0f000),    # str r0, [r1]; mov pc, #0
               0xe3a00000, 0xe59f1004, 0xe59f2004, 0xe12fff12, emu.REMAP_REG, 0x40000020]
        flash = bytearray(b"\xff" * 0x400000)
        parts = {0: [0xea00000e], FIQ_VECTOR: vector,                   # b 0x40
                 0x40: [0xe3a0d642, self.bl(0x44, self.OUTER), 0xe51ff004, emu.FIRST_STAGE_END],
                 emu.FIRST_STAGE_END: [0xe3a0d642, *firmware, *LOOP_WFI],       # mov sp, #0x04200000
                 # push {lr}; bl INNER; pop {pc}
                 self.OUTER: [0xe92d4000, self.bl(self.OUTER + 4, self.INNER), 0xe8bd8000],
                 self.INNER: [*poke(0x8a000100, 5), 0xe3a00007, 0xe12fff1e],     # mov r0, #7; bx lr
                 self.WAIT: [0x47704770]}                                       # bx lr, in Thumb code
        for at, words in {**parts, **{int(k[1:], 16): v for k, v in code.items()}}.items():
            flash[at:at + 4 * len(words)] = struct.pack(f"<{len(words)}I", *words)
        args = self.args(rom, "--max-blocks", str(20 * MS))
        (args.dump / "flash.bin").write_bytes(flash)
        return args

    @staticmethod
    def bl(at, to):
        return 0xeb000000 | (to - at - 8 >> 2) & 0xffffff

    def run_case(self, args, case, functions=()):
        """A run with that function as its case."""
        with mock.patch.object(drivers.CaseRun, "case_test", case, create=True), contextlib.redirect_stdout(io.StringIO()):
            m = self.closing(drivers.CaseRun(args, {a: drivers.Function(a, f"f{a:x}") for a in functions}, "test"))
            m.run()
        self.assertFalse(m.failed, m.stop_reason)
        return m

    def test_follows_functions(self):
        start = emu.FIRST_STAGE_END + 4
        args = self.program(self.bl(start, self.OUTER), self.bl(start + 4, self.OUTER))
        functions = {a: drivers.Function(a, name) for a, name in ((self.OUTER, "outer"), (self.INNER, "inner"))}
        with contextlib.redirect_stdout(io.StringIO()):
            m = self.closing(drivers.DriverRun(args, functions))
            m.run()
        outer, inner = functions.values()
        self.assertEqual((outer.runs, inner.runs), (2, 2))      # not the first stage's call
        self.assertEqual([(c.result, c.touched) for f in (outer, inner) for c in f.calls], [(7, {"W8a000100": 5})] * 4)
        self.assertEqual((outer.calls[0].calls, inner.calls[0].calls), ({self.INNER: "inner"}, {}))
        self.assertRegex(outer.text(), r"^0x00010500 outer x2\(.*\) -> 0x7 W8a000100=5 calls inner$")

    def test_borrows_a_thread(self):
        """A call of a case is made with its arguments, by a thread that goes
        on as if nothing had been."""
        add = 0x00010800
        call = [0xe3a00055, 0xe59fc000, 0xea000000, self.WAIT | 1,  # r0 = 0x55; ip = WAIT
                0xe1a0e00f, 0xe12fff1c, 0xe59f1000, 0xea000000, self.DONE, 0xe5810000]   # call it; keep r0
        results = []
        m = self.run_case(self.program(*call, x10800=[0x47703001]),     # adds r0, #1; bx lr
                          lambda m: (m.call(add, 7, then=results.append), m.call(add, 9, then=results.append)), [add])
        self.assertEqual((results, self.word(m, self.DONE)), ([8, 10], 0x55))
        self.assertEqual([c.result for c in m.functions[add].calls], [8, 10])

    def test_more_arguments_and_arm_code(self):
        """The fifth argument and the sixth lie on the stack, which is as
        before afterwards; a function of ARM code is called as such."""
        last_two, arm_code = 0x00010800, 0x00010900
        call = [0xe59fc000, 0xea000000, self.WAIT | 1,              # ip = WAIT
                0xe1a0e00f, 0xe12fff1c, 0xe59f1000, 0xea000000, self.DONE, 0xe581d000]   # call it; keep sp
        results = []
        m = self.run_case(self.program(*call, x10800=[0x99019800, 0x47701840],      # ldr r0, [sp]; ldr r1, [sp, #4]; adds; bx lr
                                       x10900=[0xe2800002, 0xe12fff1e]),        # add r0, r0, #2; bx lr
                          lambda m: (m.call(last_two, 1, 2, 3, 4, 50, 6, then=results.append),
                                     m.call(arm_code, 7, then=results.append, thumb=False)))
        self.assertEqual((results, self.word(m, self.DONE)), ([56, 9], 0x04200000))

    def test_fiq(self):
        """It comes when its line asks, is enabled and the CPU takes FIQs, once
        if the handler ends it."""
        clear, handler = 0x81003008, 0x00010700
        enable = [*poke(irq.INTC_BANKS[0] + irq.FIQ_EN, 1 << 24), 0xe321f01f]      # msr cpsr_c, #0x1f
        count = [0xe59f0004, 0xe5901000, 0xea000000, self.DONE, 0xe2811001, 0xe5801000,
                 *poke(clear, 9), 0xe25ef004]                           # one more at DONE; subs pc, lr, #4

        def case(m):
            m.on_write(clear, lambda _: m.fiq(24, False))
            m.at(2, m.fiq, 24)
        vector = [self.bl(FIQ_VECTOR, handler) & ~(1 << 24)]
        for what, firmware, times in (("taken", enable, 1), ("not enabled", enable[-1:], 0), ("masked", enable[:-1], 0)):
            with self.subTest(what):
                m = self.run_case(self.program(*poke(self.DONE, 0), *firmware, *SPIN, vector=vector, x10700=count), case)
                self.assertEqual(self.word(m, self.DONE), times)

    def test_watched(self):
        """The named functions of the modules asked for, and the tasks of those."""
        task = next(iter(drivers.TASKS))
        rows = [ledger.Row("0x00000010", "thumb", "a", "gpio", "L2", "x"), ledger.Row("0x00000020", "label", "b", "gpio", "L1", "x"),
                ledger.Row("0x00000030", "thumb", "", "gpio", "L0", "x"), ledger.Row("boot1:0x00000040", "arm", "c", "gpio", "L2", "x"),
                ledger.Row("0x00000050", "thumb", "d", "mmi", "L2", "x"), ledger.Row(f"0x{task:08x}", "thumb", "e", "tasks", "L2", "x"),
                ledger.Row("0x00000060", "thumb", "f", "tasks", "L2", "x")]
        self.assertEqual(drivers.watched(rows), {0x10: "a", task: "e"})
        self.assertEqual(drivers.watched(rows, {"gpio"}), {0x10: "a"})

    def test_handlers(self):
        """The records of the tables that are in use, without the Thumb bit."""
        m = mock.Mock()
        tables = {drivers.IRQ_TABLE: drivers.RECORD.pack(17, 0, 1 << 17, 0x1001, 0x2001, 0x3001),
                  drivers.IRQ_TABLE + drivers.RECORD.size: drivers.RECORD.pack(1, 0, 2, 0, 0, 0x3001),
                  drivers.FIQ_TABLE: drivers.RECORD.pack(24, 0, 1 << 24, 0x5001, 0, 0x3001),
                  drivers.DEFERRED_TABLE: drivers.DEFERRED.pack(0x4001, 0, 0, 0, 0)}
        m.uc.mem_read = lambda a, n: tables.get(a, bytes(n))
        self.assertEqual(drivers.handlers(m), [("IRQ", 17, 0x1000, 0x2000, 0x4000), ("FIQ", 24, 0x5000, 0, 0)])


class StackRuns(unittest.TestCase):
    """Which function made a call, for the runs of the protocol stack. Three
    functions: an outer one, one that it calls, and a busy one between them
    that isn't followed any more."""
    OUTER, BUSY, INNER = 0x08001000, 0x08001100, 0x08001200

    def caller(self, call, *running):
        follower = stack_runs.Follower(mock.Mock(), {}, [self.OUTER, self.BUSY, self.INNER])
        follower.open = [(drivers.Function(address, f"f{address:x}"), of) for address, of in running]
        return follower.caller(call)

    def setUp(self):
        self.outer = drivers.Call(0x04300100, 0x08005000, ())

    def test_it_returns_into_the_one_that_called(self):
        call = drivers.Call(0x043000e0, self.OUTER + 0x20, ())
        self.assertIs(self.caller(call, (self.OUTER, self.outer)), self.outer)

    def test_a_call_of_one_that_is_not_followed_is_not_the_outer_ones(self):
        call = drivers.Call(0x043000c0, self.BUSY + 0x20, ())
        self.assertIsNone(self.caller(call, (self.OUTER, self.outer)))

    def test_a_jump_at_the_end_leaves_the_return_to_it(self):
        call = drivers.Call(self.outer.sp, self.outer.back, ())
        self.assertIs(self.caller(call, (self.OUTER, self.outer)), self.outer)

    def test_another_stack_is_another_thread(self):
        call = drivers.Call(0x04380000, self.OUTER + 0x20, ())
        self.assertIsNone(self.caller(call, (self.OUTER, self.outer)))


class DriverIds(TempDir):
    """tools/driver_ids.py: who raises which ID."""
    BASE, LOG = 0x04003000, 0x0400451a

    @staticmethod
    def bl(at, to, blx=False):
        """A Thumb bl, or a blx to ARM code, as two halfwords."""
        off = to - (at + 4 & ~3 if blx else at + 4)
        return [0xf000 | off >> 12 & 0x7ff, (0xe800 if blx else 0xf800) | off >> 1 & 0x7ff]

    def lines(self, code, *names):
        """The table for code at BASE, whose functions are at names."""
        part = segments.Segment("kern", self.BASE, segments.PF_R | segments.PF_X, code)
        rows = [ledger.Row(f"0x{at:08x}", kind, name, module, "L2", "x") for at, kind, name, module in names]
        return driver_ids.table([part], rows, {"gpio"})

    def test_thumb(self):
        base, veneer = self.BASE, self.BASE + 0x40
        code = [0xb510, 0x2405,                 # push {r4, lr}; movs r4, #5
                0x1c20, 0x2101,                 # adds r0, r4, #0; movs r1, #1
                *self.bl(base + 8, self.LOG),
                0x2800, 0xd000, 0x2407,         # cmp r0, #0; beq past the next one; movs r4, #7
                0x2103, 0x1c20,                 # movs r1, #3; adds r0, r4, #0: 5 or 7
                *self.bl(base + 0x16, self.LOG),
                *self.bl(base + 0x1a, veneer, blx=True),
                0xbd10]                         # pop {r4, pc}
        code = struct.pack(f"<{len(code)}H", *code).ljust(0x40, b"\0")
        code += struct.pack("<2I", 0xe51ff004, faults.ASSERT_WITHOUT_TEXT | 1)
        thing = "gpio", f"0x{base:08x}", "thing_open"
        logged = [(*thing, "log", "* 0x3", f"0x{base + 0x16:08x}"), (*thing, "log", "0x5 0x1", f"0x{base + 8:08x}")]
        self.assertEqual(self.lines(code, (base, "thumb", "thing_open", "gpio")),
                         [(*thing, "assert", "", f"0x{base + 0x1a:08x}"), *logged])
        # an assertion is listed for drivers only, the log for all
        self.assertEqual([line[3] for line in self.lines(code, (base, "thumb", "thing_open", "mmi"))], ["log", "log"])
        self.assertEqual([line[0] for line in self.lines(code)], ["", ""])

    def test_switch(self):
        """The cases are where the table behind the call of the helper says."""
        base = tracks.SWITCH8 - 0x1000
        code = [0xb500, 0x2009, *self.bl(base + 4, tracks.SWITCH8, blx=True),
                4 << 8 | 1, 4,                  # one case, 4 halfwords from here, and what else at the same
                0xffff, 0xffff,
                0x2106, *self.bl(base + 0x12, self.LOG), 0xbd00]
        code = struct.pack(f"<{len(code)}H", *code)
        known = driver_ids.constants(faults.Code(lambda at, n: code[at - base:][:n] if at >= base else b""), base)
        self.assertEqual(known[base + 0x12][:2], (None, 6))
        self.assertNotIn(base + 0xc, known)

    def test_arm(self):
        base = self.BASE
        off = self.LOG - (base + 0x18)
        code = [0xe92d4000, 0xe59f000c, 0xe3a01002,             # push {lr}; ldr r0, [pc, #12]; mov r1, #2
                0x03a01003,                                     # moveq r1, #3: 2 or 3
                0xfa000000 | (off & 2) << 23 | off >> 2 & 0xffffff, 0xe8bd8000, 0x20090506]     # blx; pop {pc}
        found = self.lines(struct.pack("<7I", *code), (base, "arm", "picture", "jpeg"))
        self.assertEqual(found, [("jpeg", f"0x{base:08x}", "picture", "log", "0x20090506 *", f"0x{base + 0x10:08x}")])

    def test_compare(self):
        """What a run raises against the file: another ID, another kind and an
        entry of an unknown place are problems; an assertion of others isn't."""
        listed = {0x10: ("log", "0x5 *"), 0x20: ("log", "* 0x3"), 0x30: ("trace", "0x30"), 0x40: ("assert", "")}
        self.assertEqual(driver_ids.compare(listed, {(0x10, "log", 5), (0x20, "log", 9), (0x30, "trace", 0x30),
                                                     (0x40, "assert", 1), (0x50, "assert", 1)}, "x"), [])
        for seen in (0x10, "log", 6), (0x30, "trace", 0x40), (0x40, "log", 0), (0x50, "log", 5):
            with self.subTest(seen):
                self.assertEqual(len(driver_ids.compare(listed, {seen}, "x")), 1)

    def test_file(self):
        """docs/driver-ids.csv has the ledger's names."""
        rows = {row.address: row for row in ledger.load()}
        with open(driver_ids.FILE, newline="", encoding="utf-8") as file:
            for line in csv.DictReader(file):
                row = rows.get(line["function"])
                self.assertEqual((line["module"], line["name"]), (
                    drivers.TASKS.get(int(row.address, 16), row.module), row.name) if row else ("", ""), line["function"])

    def test_dump_next_to_the_checkout(self):
        """As the main checkout has it: only a worktree has a link to the dump in itself."""
        checkout, dump, asked = self.dir / "checkout", self.dir / "dump", []
        checkout.mkdir(), dump.mkdir()

        def load(folder):
            asked.append(folder)
            raise SystemExit("enough")
        with mock.patch.object(options, "ROOT", checkout), mock.patch.dict(os.environ), \
                mock.patch.object(segments, "load", load):
            os.environ.pop("NOKIA_DUMP", None)
            with mock.patch.object(sys, "argv", ["driver_ids.py"]), self.assertRaisesRegex(SystemExit, "enough"):
                driver_ids.main()
            with mock.patch.object(sys, "argv", ["resources.py"]), self.assertRaisesRegex(
                    SystemExit, re.escape(f"{dump / 'unpacked' / 'rsrc.bin'} not found")):
                resources.main()
        self.assertEqual(asked, [dump])


class Faults(MachineCase):
    """Runs that hang, and what their report says (faults.py)."""

    def hang(self, calls, *argv, setup=lambda firmware: None):
        firmware, k = Firmware(calls), Kernel()
        task = k.task("worker", stack=0x400, _2c=7)
        k.created(threadx.THREADS, 0xa8, task)
        k.put(threadx.CURRENT, task)
        start, = struct.unpack_from("<I", k.ram, task + 0xc - threadx.RAM)
        firmware.arm(0x10, start + 0x400)       # the stack its code runs on
        setup(firmware)
        (self.dir / "dump").mkdir(exist_ok=True)
        (self.dir / "dump" / "flash.bin").write_bytes(bytes(firmware.flash).ljust(0x400000, b"\xff"))
        m = self.machine([0], "--start", "flash", "--max-blocks", str(1000 * MS), *argv)
        m.uc.mem_write(emu.PSRAM_BASE, bytes(k.ram))
        with mock.patch.object(faults.WaitWatch, "WAIT_BLOCKS", 300 * MS):
            self.run_machine(m)
        report = m.args.out / "fault.txt"
        return m, report.read_text() if report.exists() else ""

    def calls(self, text):
        return [int(line.split()[0], 16) for line in text.splitlines() if line.startswith("    0x")]

    def test_a_forced_assertion(self):
        F = Firmware
        for slow in [], ["--slow"]:
            with self.subTest(slow):
                m, text = self.hang(F.CHECK, "--force", f"5:{F.SWITCH:#x}=1", *slow)
                self.assertEqual(m.stop_reason, "assertion: count < limit (src/check.c:77)")
                self.assertFalse(m.failed)
                self.assertIn(m.stop_reason, (m.args.out / "report.txt").read_text())
                lines = [line.strip() for line in text.splitlines()]
                self.assertEqual(lines[0], m.stop_reason)
                self.assertTrue(lines[1].startswith("at         5 ms, block 20"), lines[1])
                self.assertEqual(lines[2:6], ["message    count < limit", "file       src/check.c", "line       77",
                                              "task       worker (priority 7)"])
                # from the failed check outwards, the assertion's own functions left out
                self.assertEqual(self.calls(text), [F.CHECK + 0x12, F.TASK + 4, 8])
                self.assertIn(f"in function 0x{F.CHECK:08x}", text)
                self.assertNotIn("?", text)

    def test_nothing_forced_nothing_reported(self):
        m, text = self.hang(Firmware.CHECK, "--max-blocks", str(1000 * MS))
        self.assertIn("block budget", m.stop_reason)
        self.assertEqual(text, "")

    def test_a_forced_wait_for_hardware(self):
        """Behind the ADI, whose own registers are written on each round."""
        F = Firmware
        m, text = self.hang(F.WAIT, "--force", f"0:{F.STATUS:#x}=0")
        self.assertEqual(m.stop_reason, "endless wait for register 0x8200135c (PMIC: ADC done)")
        self.assertIn("register   0x8200135c (PMIC: ADC done), always 0x0\n", text)
        self.assertNotIn("0x8200000", text, "the bus is only the way there")
        self.assertIn("task       worker (priority 7)", text)
        # from the instruction that reads, in the block that moved sp
        self.assertEqual(self.calls(text), [F.READ + 0xa, F.WAIT + 2, F.TASK + 4, 8])
        self.assertRegex(text, r"waited     30\d ms\n")
        self.assertLess(m.nblocks, 610 * MS)

    def test_a_run_that_ends_in_a_wait(self):
        """It may have a time limit, as the one for a PC on the USB port."""
        F = Firmware
        with mock.patch.object(faults.WaitWatch, "LONG_BLOCKS", 100 * MS):
            m, text = self.hang(F.WAIT, "--force", f"0:{F.STATUS:#x}=0", "--max-blocks", str(200 * MS))
        self.assertIn("block budget", m.stop_reason)
        self.assertIn("the run ended in a wait for register 0x8200135c (PMIC: ADC done)\n", text)
        self.assertEqual(self.calls(text)[-3:], [F.WAIT + 2, F.TASK + 4, 8])

    def test_an_assertion_without_text(self):
        """As most of the firmware's are: the call tells which."""
        m, text = self.hang(Firmware.CHECK, "--force", f"5:{Firmware.SWITCH:#x}=1",
                            setup=lambda f: f.arm(f.CHECK + 0x24, 0, 0))
        self.assertEqual(m.stop_reason, "assertion in function 0x00001100, called at 0x00001112")
        self.assertIn("message    none", text)

    def test_an_assertion_that_fails_in_itself(self):
        def again(firmware):        # push {r0-r7, lr}; bl ASSERT
            firmware.thumb(faults.ASSERT, 0xb5ff, *firmware.bl(faults.ASSERT + 2, faults.ASSERT))
        with mock.patch.object(emu.threadx, "Snapshot", wraps=threadx.Snapshot) as looks:
            m, text = self.hang(Firmware.CHECK, "--force", f"5:{Firmware.SWITCH:#x}=1", "--max-blocks",
                                str(5 * MS + 1000), setup=again)
        self.assertEqual(text.count("message"), 1)
        self.assertRegex(text, r"and \d+ more failed while the firmware dealt with it")
        self.assertLess(looks.call_count, 20, "a copy of the RAM for each would take for ever")

    def test_a_cpu_fault(self):
        """The assertion with a message of the CPU faults': it is about the
        place of the fault."""
        F = Firmware
        m, _ = self.hang(F.CHECK, "--max-blocks", "100")
        sp = m.uc.reg_read(emu.arm.UC_ARM_REG_SP)
        fault = faults.Fault("data abort pc 00001300 far f0000000 fsr 0x5 write",
                             faults.Cpu(F.READ | 1, sp, F.WAIT + 6 | 1), tuple(range(13)))
        with contextlib.redirect_stdout(io.StringIO()):
            m.explain.assertion(m.look(0), 0, faults.Cpu(faults.ASSERT | 1, 0, 0), faults.CPU_FAULTS[3], 0, 0, fault)
        report = m.explain.reports[-1]
        self.assertEqual(report.title, "CPU fault: data abort at 0x00001300, which wrote 0xf0000000, status 0x5")
        self.assertIn("r12=0000000c", report.text())
        self.assertEqual(self.calls(report.text())[:2], [F.READ, F.WAIT + 2])

    def test_a_jump_to_nowhere(self):
        # blx to a register that holds an address without memory
        m, text = self.hang(Firmware.CHECK, setup=lambda f: (f.thumb(f.CHECK, 0xb510, 0x4801, 0x4780, 0xbd10, 0, 0),
                                                             f.arm(f.CHECK + 8, 0x50000001)))
        self.assertIn("unmapped fetch", m.stop_reason)
        self.assertEqual(self.calls(text), [0x50000000, 0x1104, Firmware.TASK + 4, 8])

    def test_a_loop_on_the_ram(self):
        m, text = self.hang(Firmware.CHECK, "--poll-limit", "1000", setup=lambda f: f.thumb(f.CHECK, 0xe7fe))
        self.assertIn("spinning: block 00001100", m.stop_reason)
        self.assertEqual(self.calls(text), [0x1100, Firmware.TASK + 4, 8])

    def test_forcing(self):
        self.assertEqual(options.parse_force("5:0x4000000=1,10:0x82001000=0xffffffff"),
                         [(5, 0x4000000, 1), (10, 0x82001000, 0xffffffff)])
        for wrong in "5", "5:1", "5=1", "-1:0=0", "0:0=0x100000000":
            with self.subTest(wrong), self.assertRaises(argparse.ArgumentTypeError):
                options.parse_force(wrong)
        for addr in 0x1000, 0x4000001, counter.TICKS, counter.MS, sfc.SFC_BASE, dsp.SHARED:
            with self.subTest(addr), self.assertRaises(SystemExit):
                self.machine([0], "--force", f"0:{addr:#x}=0")
        self.machine([0], "--force", f"0:{counter.INT:#x}=0")   # the rest of the counters' page can be
        # a register of a peripheral reads as told, from then on
        m = self.machine(LOOP_WFI, "--max-blocks", str(20 * MS), "--force", "10:0x20100010=7")
        self.assertEqual(m._mmio_read(m.uc, 0x100010, 4, 0x20000000), 0)
        self.run_machine(m)
        self.assertEqual(m._mmio_read(m.uc, 0x100010, 4, 0x20000000), 7)


class WaitLimit(unittest.TestCase):
    def test_the_longest_wait_that_ends(self):
        """17 s awake, when the phone started by a cable waits for a PC."""
        self.assertGreater(faults.WaitWatch.WAIT_BLOCKS, 20_000 * MS)


class WaitLoops(unittest.TestCase):
    """What faults.WaitWatch takes for a loop that waits for ever."""

    def setUp(self):
        patch = mock.patch.object(faults.WaitWatch, "WAIT_BLOCKS", 3000 * MS)     # the phone's would take long
        patch.start()
        self.addCleanup(patch.stop)

    def watch(self, reads, ms, sleep=lambda ms: False):
        """Sample reads(ms), a list for each ms, until a loop is found: (ms, registers)."""
        watch = faults.WaitWatch()
        for now in range(ms):
            if sleep(now):
                watch.slept()
            for i, read in enumerate(reads(now)):
                block = now * MS + i
                if block >= watch.next:
                    loop = watch.sample(block, faults.Read(*read))
                    if loop:
                        return now, faults.waited_for(loop)
        return None

    def test_a_loop(self):
        ms, registers = self.watch(lambda ms: [(0x20100010, 0, 0x100, 0x200)] * 40, 4000)
        self.assertEqual(registers, [(0x20100010, 0)])
        self.assertAlmostEqual(ms, 3000, delta=5)

    def test_a_loop_that_is_interrupted(self):
        self.assertTrue(self.watch(lambda ms: [(0x20100010, 0, 0x100, 0x200)] * 36 +
                                   [(0x81000004, ms, 0x500, 0x900)] * 4, 4000))

    def test_what_is_no_loop(self):
        wait = [(0x20100010, 0, 0x100, 0x200)] * 40
        self.assertIsNone(self.watch(lambda ms: wait, 4000, sleep=lambda ms: ms % 1700 == 0), "it sleeps")
        self.assertIsNone(self.watch(lambda ms: [(0x81000004, ms, 0x100, 0x200)] * 40, 4000), "the value moves")
        self.assertIsNone(self.watch(lambda ms: wait if ms < 2500 else [(0x20100010, ms, 0x100, 0x200)] * 40, 4000),
                          "it ended")
        self.assertIsNone(self.watch(lambda ms: [(0x20100010, 0, 0x100 + i + ms % 100 * 64, 0x200) for i in range(40)],
                                     4000), "it reads all over the place")

    def test_a_wait_that_the_run_ends_in(self):
        read = faults.Read(0x20100010, 0, 0x100, 0x200)
        watch = faults.WaitWatch()
        self.assertIsNone(watch.unfinished(0))
        for ms in range(2900):
            self.assertIsNone(watch.sample(ms * MS, read))
        self.assertIsNone(watch.unfinished(2900 * MS), "too short to mention")
        self.assertEqual(watch.unfinished(3000 * MS), [read])
        watch.slept()
        self.assertIsNone(watch.unfinished(3000 * MS))

    def test_which_register(self):
        def loop(*registers):
            return faults.waited_for([faults.Read(r, 0, 0, 0) for r in registers])
        self.assertEqual(loop(0x80000000, 0x82000004, 0x820011b4, 0x820011b4), [(0x820011b4, 0), (0x80000000, 0)])
        self.assertEqual(loop(0x82000004), [(0x82000004, 0)], "the bus itself is stuck")


class CallChains(unittest.TestCase):
    """The parts of faults.Code that the programs above have no use for."""

    def code(self, *parts):
        memory = bytearray(0x4000)
        for at, size, values in parts:
            struct.pack_into(f"<{len(values)}{size}", memory, at, *values)
        return faults.Code(lambda address, size: bytes(memory[address:address + size]))

    def test_calls(self):
        code = self.code((0x100, "I", [0xeb00003e, 0xebffffbd, 0xfa00003c, 0xfb00003b, 0xe12fff33]),  # to 0x200, 0, 0x200 twice
                         (0x300, "H", [*Firmware.bl(0x300, 0x200), 0xf7ff, 0xef7c, 0x4798, 0x46c0]),
                         (0x208, "H", [0x4778, 0x46c0]), (0x20c, "I", [0xe51ff004, 0x345]),
                         (0x400, "H", Firmware.bl(0x400, 0x208)))
        self.assertEqual([code.call_before(r) for r in (0x104, 0x108, 0x10c, 0x110, 0x114)],
                         [(0x100, 0x200), (0x104, 0), (0x108, 0x201), (0x10c, 0x203), (0x110, None)])
        self.assertEqual(code.call_before(0x305), (0x300, 0x201))
        self.assertEqual(code.call_before(0x309), (0x304, 0x200), "blx to ARM code")
        self.assertEqual(code.call_before(0x30b), (0x308, None), "blx r3")
        self.assertEqual(code.call_before(0x405), (0x400, 0x345), "through bx pc and a veneer")
        for wrong in 0, 0x102, 0x204, 0x201, 0x30d, 0x9001:
            self.assertIsNone(code.call_before(wrong), hex(wrong))

    def test_arm_frames(self):
        # push {r0-r3}; push {r4, r5, lr}; sub sp, sp, #0x400
        code = self.code((0x100, "I", [0xe92d000f, 0xe92d4030, 0xe24ddb01, 0xe1a00000]))
        self.assertEqual(code.prologue(0x110), (0x100, 0x408, 0x41c))

    def test_a_function_that_pushes_nothing(self):
        code = self.code((0x100, "H", [0xb500, *Firmware.bl(0x102, 0x200), 0xbd00]), (0x200, "H", [0x46c0, 0x46c0]))
        self.assertEqual(code.calls(0x203, 0x1000, 0x107, {}.get),
                         [faults.Frame(0x202, 0x201, True), faults.Frame(0x102, 0x101, True)])

    def test_a_known_start(self):
        code = self.code((0x100, "H", [0xb510, 0xbd10, 0x46c0, 0x46c0]))
        self.assertEqual(code.prologue(0x109), (0x101, 4, 8))
        code.starts = [0x104]
        self.assertEqual(code.prologue(0x109), (0x105, None, None))

    def test_a_return_address_that_is_only_guessed(self):
        """In a frame of unknown size: the first on the stack with a call before it."""
        code = self.code((0x100, "H", [0xb500, 0x4485, 0x46c0, 0x46c0]), (0x3000, "H", [0x4798]))
        stack = {0x1000: 0x123, 0x1004: 0x3003}      # only the second has one
        self.assertEqual(code.calls(0x107, 0x1000, 0, stack.get),
                         [faults.Frame(0x106, 0x101, True), faults.Frame(0x3000, None, False)])
        self.assertEqual(code.calls(0x107, 0x1000, 0, {0x1000: 0x123}.get), [faults.Frame(0x106, 0x101, True)])


class Progress(MachineCase):
    KEYPAD_CLEAR, ADI_READ, ADI_DATA = 0x87000010, 0x82000008, 0x8200000c
    STORAGE, RESULT = 0x8c000000, 0x40000100

    def measure(self, *programs):
        program = [word for p in programs for word in p] + LOOP_WFI
        return progress.measure(self.args(program, "--max-blocks", str(5 * MS)))

    def setUp(self):
        super().setUp()
        # these programs use real registers: a row added for one changes nothing here
        self.proven = []
        self.enterContext(mock.patch.object(storage, "read", lambda: self.proven))

    def merged(self, *programs):
        with mock.patch.object(progress, "source_digest", lambda: "x"):
            return progress.merge([self.measure(p) for p in programs])

    def test_states(self):
        run = self.measure(poke(self.KEYPAD_CLEAR, 0xff), poke(self.STORAGE, 5), poke(0x30000100, 1))
        data = progress.merge([run])
        states = progress.states(data, run["handled"])
        self.assertEqual(states, {self.KEYPAD_CLEAR: (progress.MODELLED, 1), self.STORAGE: (progress.UNSEEN, 1)})
        self.assertEqual(data["summary"], dict(registers=2, modelled=1, proven=0, accesses=2, modelled_accesses=1,
                                               interrupts=0, driven=0))

    def test_analog_registers(self):
        """The ADI passing on plain storage doesn't make it modelled."""
        run = self.measure(poke(self.ADI_READ, 0x7f0), peek(self.ADI_DATA, self.RESULT),
                           poke(self.ADI_READ, 0x35c), peek(self.ADI_DATA, self.RESULT))
        states = progress.states(progress.merge([run]), run["handled"])
        self.assertEqual(states[0x820017f0], (progress.UNSEEN, 1))
        self.assertEqual(states[adi.ADC_DONE], (progress.MODELLED, 1))

    def test_interrupts(self):
        data = self.merged(poke(0x80000008, 1 << 12 | 1 << 17))
        self.assertEqual(data["interrupts"]["enabled"], [12, 17])

    def test_runs_add_up(self):
        data = self.merged(poke(self.STORAGE, 5), poke(self.STORAGE, 6) + poke(self.STORAGE, 7))
        self.assertEqual(data["registers"][f"{self.STORAGE:08x}"], [3, ""])
        self.assertEqual(json.loads(progress.dump_json(data)), data)

    def test_watching_changes_nothing(self):
        before = irq.Intc.write, irq.Intc.set_line, adi.Adi.read_data
        self.measure(poke(self.STORAGE, 5))
        self.assertEqual((irq.Intc.write, irq.Intc.set_line, adi.Adi.read_data), before)

    def test_a_new_handler_counts_without_measuring(self):
        data = self.merged(poke(self.STORAGE, 5))
        self.assertEqual(progress.summary(data, {})["modelled"], 0)
        self.assertEqual(progress.summary(data, {self.STORAGE: progress.MODELLED})["modelled"], 1)

    def test_proven_storage(self):
        """A proof moves a register that nothing handles from not looked at to
        proven, and the number modelled stays."""
        def row(addr):
            return "x.csv:2", storage.Row(f"{addr:#010x}", "0x00010c74", "observed")

        programs = poke(self.KEYPAD_CLEAR, 0xff), poke(self.STORAGE, 5), poke(self.STORAGE + 4, 5)
        before = self.merged(*programs)["summary"]
        self.proven = [row(self.STORAGE), row(self.KEYPAD_CLEAR)]
        data = self.merged(*programs)
        self.assertEqual(data["summary"], dict(before, proven=1))
        self.assertEqual({a: s for a, (s, _) in progress.states(data, progress.handled_now()).items()},
                         {self.KEYPAD_CLEAR: progress.MODELLED, self.STORAGE: progress.PROVEN,
                          self.STORAGE + 4: progress.UNSEEN})
        self.assertEqual(progress.counts(data["summary"]),
                         {progress.MODELLED: 1, progress.PROVEN: 1, progress.UNSEEN: 1})
        self.assertEqual(progress.bars(data["summary"])[0][1:], (2, 3))
        # the other row is for a register that is handled
        self.assertEqual([p.partition(": ")[2].partition(" already")[0] for p in progress.storage_problems(data, progress.handled_now())],
                         [f"{self.KEYPAD_CLEAR:#010x} is modelled"])
        # one that a model only sets a value for has no handler: the measurement knows
        self.proven = [row(self.STORAGE)]
        self.assertEqual(progress.storage_problems(data, {}), [])
        data["registers"][f"{self.STORAGE:08x}"][1] = progress.MODELLED
        self.assertEqual(len(progress.storage_problems(data, {})), 1)

    def test_a_wrong_proof_writes_nothing(self):
        data_file = self.dir / "progress.json"
        data_file.write_text("before")
        data = self.merged(poke(self.KEYPAD_CLEAR, 0xff))
        self.proven = [("x.csv:2", storage.Row(f"{self.KEYPAD_CLEAR:#010x}", "0x00010c74", "observed"))]
        out = io.StringIO()
        with (mock.patch.object(progress, "DATA", data_file), mock.patch.object(progress, "check_and_measure", lambda: data),
              mock.patch.object(sys, "argv", ["progress.py", "--regress"]), contextlib.redirect_stdout(out)):
            self.assertEqual(progress.main(), 1)
        self.assertEqual(data_file.read_text(), "before")
        self.assertIn("x.csv:2: 0x87000010 is modelled already", out.getvalue())

    def test_older_history(self):
        """Measurements from before the first proof count as having none, and one
        that only says so is no change."""
        old = dict(registers=4, modelled=2, stubbed=1, accesses=9, modelled_accesses=5, interrupts=2, driven=1)
        git = ["git", "-C", str(self.dir), "-c", "user.name=x", "-c", "user.email=x@example.com", "-c", "commit.gpgsign=false"]
        subprocess.run([*git, "init", "-q"], check=True)
        (self.dir / "docs").mkdir()
        data_file = self.dir / "docs" / "progress.json"
        for summary in old, dict(old, proven=0), dict(old, proven=1):
            data_file.write_text(json.dumps(dict(summary=summary)))
            subprocess.run([*git, "add", "docs"], check=True)
            subprocess.run([*git, "commit", "-qm", "x"], check=True)
        with mock.patch.object(progress, "ROOT", self.dir), mock.patch.object(progress, "DATA", data_file):
            rows = [row for _, _, row in progress.history()]
        self.assertEqual(rows, [dict(old, proven=1), dict(old, proven=0)])
        self.assertEqual([progress.bars(row)[0][1:] for row in rows], [(3, 4), (2, 4)])

    def test_the_blocks_have_names(self):
        """Every register that a scenario touches is in a block that is known."""
        data = json.loads(progress.DATA.read_text())
        self.assertEqual([a for a in data["registers"] if not progress.block_of(int(a, 16))[1]], [])
        self.assertEqual([progress.block_of(a)[0] for a in (0x20000094, 0x8b002068, 0x8d200040, 0x8f000018)],
                         ["PSRAM controller", "APB global registers", "Clock sources", "PCM port"])
        self.assertEqual(progress.block_of(0x8d101000), ("Unidentified 0x8d101000", False))

    def test_native_sfc_registers(self):
        """Native sfcregs.c produces the same progress numbers as Python SFC."""
        program = (poke(sfc.SFC_BASE + sfc.TBUF_CLR, 1)
                   + poke(sfc.SFC_BASE + sfc.CMD, 0x9f)             # JEDEC ID
                   + poke(sfc.SFC_BASE + sfc.TYPE_INFO, (1 << 0) | (0 << 3) | (0 << 5) | (1 << 7)
                          | ((1 << 0) | (2 << 3) | (1 << 5)) << 8)
                   + poke(sfc.SFC_BASE + sfc.SOFT_REQ, 1)
                   + poke(sfc.SFC_BASE + sfc.INT_CLR, 1)
                   + poke(sfc.SFC_BASE + 0x00, 0x1234)              # plain storage in SFC page
                   + LOOP_WFI)
        native = progress.measure(self.args(program, "--max-blocks", str(5 * MS)))
        python = progress.measure(self.args(program, "--max-blocks", str(5 * MS), "--trace-limit", "1"))
        self.assertEqual(native["accesses"], python["accesses"])
        self.assertEqual(native["used"], python["used"])
        self.assertEqual(native["handled"], python["handled"])
        self.assertEqual(progress.states(progress.merge([native]), native["handled"]),
                         progress.states(progress.merge([python]), python["handled"]))

    def test_counter_page(self):
        """The registers of the ms counter and its alarm count, though C answers
        for some: as with --slow, which sees every access."""
        program = [*poke(counter.TIME, 9), *poke(counter.INT, 1), *peek(counter.MS, self.RESULT), *peek(counter.MS, self.RESULT),
                   *peek(counter.TICKS, self.RESULT), *peek(counter.INT, self.RESULT), *LOOP_WFI]
        fast, slow = (progress.measure(self.args(program, "--max-blocks", str(5 * MS), *argv)) for argv in ([], ["--slow"]))
        self.assertEqual(progress.states(progress.merge([fast]), fast["handled"]),
                         {addr: (progress.MODELLED, n) for addr, n in
                          ((counter.TIME, 1), (counter.TICKS, 1), (counter.INT, 2), (counter.MS, 2))})
        for what in "accesses", "used", "handled":
            self.assertEqual(fast[what], slow[what])

    def test_regress_skips_write_on_failure(self):
        """--regress does not touch docs/progress.json when a scenario fails."""
        data_file = self.dir / "progress.json"
        data_file.write_text("before")
        with (mock.patch.object(progress, "DATA", data_file),
              mock.patch.object(progress, "check_and_measure", lambda: None),
              mock.patch.object(sys, "argv", ["progress.py", "--regress"])):
            self.assertEqual(progress.main(), 1)
        self.assertEqual(data_file.read_text(), "before")

    def test_page(self):
        """The page renders from the committed numbers."""
        with contextlib.redirect_stdout(io.StringIO()):
            progress.render(self.dir / "site")
        page = (self.dir / "site" / "index.html").read_text()
        self.assertEqual(page.count('title="0x'), json.loads(progress.DATA.read_text())["summary"]["registers"])
        self.assertIn("<li>Keypad input</li>", page)
        self.assertIn("<li>No vibration</li>", page)
        self.assertIn("Pin mux", page)
        self.assertNotIn("Unidentified 0x8c000000", page)
        picture = "".join(ElementTree.parse(self.dir / "site" / "progress.svg").getroot().itertext())
        summary = json.loads((self.dir / "site" / "progress.json").read_text())["summary"]
        for state, n in progress.counts(summary).items():
            self.assertEqual(page.count(f'<i class="{state}" title='), n)
            self.assertIn(f'<i class="{state}"></i>{progress.STATES[state]} ({n:,})', page)
            self.assertIn(f"{n:,} {progress.STATES[state]}", picture)
            self.assertIn(f"i.{state}{{" if state != progress.UNSEEN else "var(--unseen)}", page)
        url = progress.site_url()
        self.assertIn(f'<link rel="canonical" href="{url}">', page)
        self.assertIn('<meta name="description" content="', page)
        self.assertIn(f'<meta property="og:image" content="{url}social-preview.png">', page)
        self.assertIn('<meta name="twitter:card" content="summary_large_image">', page)
        self.assertIn('"@type": "SoftwareSourceCode"', page)
        self.assertIn('docs/HARDWARE.md', page)
        self.assertIn(f"Sitemap: {url}sitemap.xml", (self.dir / "site" / "robots.txt").read_text())
        sitemap = ElementTree.parse(self.dir / "site" / "sitemap.xml").getroot()
        locs = [el.text for el in sitemap.iter("{http://www.sitemaps.org/schemas/sitemap/0.9}loc")]
        self.assertEqual(locs, [url])
        self.assertEqual((self.dir / "site" / progress.GOOGLE_SITE_VERIFICATION).read_text(),
                         f"google-site-verification: {progress.GOOGLE_SITE_VERIFICATION}")
        self.assertTrue((self.dir / "site" / "social-preview.png").is_file())


class ProvenStorage(TempDir):
    """registers/*.csv: which rows hold."""
    GOOD = storage.Row("0x8b00004c", "0x00010c74 bootrom:0x00001fdc", "it is asked back; inferred: from its code")

    def problems(self, *rows, handled=()):
        return storage.problems([(f"x.csv:{n}", row) for n, row in enumerate(rows, 2)],
                                {"0x00010c74", "bootrom:0x00001fdc"}, dict(handled))

    def test_the_committed_rows_hold(self):
        self.assertEqual(progress.storage_problems(json.loads(progress.DATA.read_text()), progress.handled_now()), [])
        self.assertTrue(storage.addresses(storage.read()))

    def test_a_good_row(self):
        self.assertEqual(self.problems(self.GOOD, self.GOOD._replace(register="0x8b000050")), [])
        self.assertEqual(storage.addresses([("", self.GOOD)]), {0x8b00004c})

    def test_wrong_rows(self):
        for change, message in ((dict(proof=""), "no firmware address"), (dict(proof=" "), "no firmware address"),
                                (dict(reason=" "), "has no reason"), (dict(reason="nothing went wrong"), "what is observed"),
                                (dict(proof="0x00010c74 0x00010c78"), "0x00010c78 has no row in the ledger"),
                                (dict(proof="0x8b00004c"), "0x8b00004c has no row in the ledger"),
                                (dict(register="0x8b00004e"), "whole word"), (dict(register="8b00004c"), "whole word"),
                                (dict(register="0x8B00004C"), "whole word")):
            with self.subTest(change):
                found = self.problems(self.GOOD._replace(**change))
                self.assertEqual(len(found), 1, found)
                self.assertIn(message, found[0])
        self.assertIn("already in x.csv:2", self.problems(self.GOOD, self.GOOD)[0])

    def test_a_handled_register(self):
        found = self.problems(self.GOOD, handled={0x8b00004c: progress.MODELLED, 0x8b000050: progress.MODELLED})
        self.assertEqual(len(found), 1)
        self.assertIn("0x8b00004c is modelled already", found[0])

    def test_files(self):
        (self.dir / "a.csv").write_text('register,proof,reason\n0x8b00004c,0x00010c74,"one, two"\n')
        (self.dir / "b.csv").write_text("register,proof,reason\n")
        self.assertEqual(storage.read(self.dir), [("a.csv:2", storage.Row("0x8b00004c", "0x00010c74", "one, two"))])
        for text, message in (("", "b.csv:1: the first line"), ("address,proof,reason\n", "b.csv:1: the first line"),
                              ("register,proof,reason\n0x8b00004c,0x00010c74\n", "b.csv:2: 2 fields")):
            (self.dir / "b.csv").write_text(text)
            with self.subTest(text), self.assertRaisesRegex(SystemExit, message):
                storage.read(self.dir)

    def test_branches_merge(self):
        """Two branches that add rows to a file, or the same new file, don't conflict."""
        def git(*args):
            subprocess.run(["git", "-C", str(self.dir), "-c", "user.name=x", "-c", "user.email=x@example.com",
                            "-c", "commit.gpgsign=false", *args], check=True, capture_output=True)

        def commit(register):
            for name in "old.csv", f"{register}.csv", "new.csv":
                path = folder / name
                path.write_text((path.read_text() if path.exists() else head) + f"{register},0x00010c74,observed\n")
            git("add", ".")
            git("commit", "-qm", "x")

        head, folder = "register,proof,reason\n", self.dir / "registers"
        git("init", "-q", "-b", "main")
        folder.mkdir()
        (self.dir / ".gitattributes").write_text((progress.ROOT / ".gitattributes").read_text())
        (folder / "old.csv").write_text(head + "0x8b000000,0x00010c74,observed\n")
        git("add", ".")
        git("commit", "-qm", "x")
        git("branch", "other")
        commit("0x8b000004")
        git("checkout", "-q", "other")
        commit("0x8b000008")
        git("merge", "-q", "main")
        rows = [(where.partition(":")[0], int(row.register, 16) & 0xff) for where, row in storage.read(folder)]
        self.assertEqual(sorted(rows), [("0x8b000004.csv", 4), ("0x8b000008.csv", 8), ("new.csv", 4), ("new.csv", 8),
                                        ("old.csv", 0), ("old.csv", 4), ("old.csv", 8)])


class Tracks(MachineCase):
    """tools/tracks.py and what it runs, with a stand-in for Ghidra."""
    PS = segments.Segment("ps", 0, segments.PF_R | segments.PF_X, bytes(0x40))
    KERN = segments.Segment("kern", 0x04000000, segments.PF_R | segments.PF_X, bytes(0x100))
    KERN_DATA = segments.Segment("kern_data", 0x040c0800, segments.PF_R | segments.PF_X, bytes(0x10))
    USER = segments.Segment("user", 0x08000000, segments.PF_R | segments.PF_X, bytes(0x80))
    STATS = """\
segment\tps\t00000000\t64\t16\t4\t1
segment\tkern\t04000000\t256\t60\t20\t2
segment\tkern_data\t040c0800\t16\t8\t0\t0
segment\tuser\t08000000\t128\t0\t0\t0
body\t00000010\t00000010\t0000001f
body\t04000000\t04000000\t0400000f
body\t04000000\t04000040\t0400004f
body\t04000020\t04000020\t0400002f
body\t04300000\t04300000\t0430000f
io\t20a00000\t04000000
io\t20a00002\t04000020
io\t20a00010\t04000000
io\t2b000000\t04000000
io\t30000004\t04000000
count\tindirect_calls\t7
count\terrors\t0
count\tdecompiler_sample\t2
count\tdecompiled\t2
count\tdecompiled_bad_data\t0
count\tdecompiled_warnings\t1
"""
    # in ps, in the second part of a function, past the end of one, in no segment
    BLOCKS = [(0x10, 0, 4, 1), (0x0400004e, 1, 2, 0), (0x04000050, 1, 2, 0), (0x04200000, 0, 4, 1)]
    ROWS = [ledger.Row("0x00000010", "arm", "vector", "boot", "L3", "observed: here"),
            ledger.Row("0x04000000", "thumb", "", "unsorted", "L0", ""),
            ledger.Row("0x04000004", "thumb", "stray", "uart", "L1", ""),
            ledger.Row("0x04000020", "label", "place", "uart", "L1", ""),
            ledger.Row("bootrom:0x04000020", "arm", "boot", "bootrom", "L1", "")]

    # a program that shares its flash with the main one: a function and a block
    # in the flash, which the main program counts, and two functions of its own,
    # one of which runs, in two blocks; a third block is in no function
    BOOT = segments.Program("boot1", [PS, segments.Segment("iram0", 0x40000000, segments.PF_R | segments.PF_X, bytes(0x30))],
                            ["ps"], [("iram0_bss", 0x40000030, 0x10)])
    BOOT_STATS = """\
segment\tps\t00000000\t64\t16\t4\t1
segment\tiram0\t40000000\t48\t20\t4\t2
body\t00000010\t00000010\t0000001f
body\t40000000\t40000000\t4000000f
body\t40000010\t40000010\t40000013
count\terrors\t0
"""
    BOOT_BLOCKS = [(0x40000000, 0, 4, 1), (0x40000008, 0, 4, 0), (0x40000020, 1, 2, 0)]
    BOOT_ROWS = [ledger.Row("boot1:0x40000000", "arm", "start", "boot", "L1", ""),
                 ledger.Row("boot1:0x40000010", "arm", "", "unsorted", "L0", ""),
                 ledger.Row("boot1:0x40000020", "thumb", "stray", "boot", "L1", ""),
                 ledger.Row("iram:0x40000010", "arm", "other", "boot", "L1", "")]

    def count(self):
        found = tracks.count(tracks.parse_stats(self.STATS), self.BLOCKS, self.ROWS, 100, 0x400000)
        found["programs"] = {"boot1": tracks.count_program(self.BOOT, tracks.parse_stats(self.BOOT_STATS), self.BOOT_BLOCKS,
                                                           [*self.ROWS, *self.BOOT_ROWS])}
        return found

    def registers(self):
        data = dict(source="x", scenarios={}, interrupts=dict(enabled=[4, 9], driven=[4]),
                    registers={"20a00000": [3, ""], "20a00010": [1, progress.MODELLED], "87000000": [1, ""]})
        return data, {0x87000000: progress.PROVEN}

    def test_count(self):
        found = self.count()
        self.assertEqual((found["defined"], found["size"]), (100, 448))     # without kern_data
        self.assertEqual((found["functions"], found["executed"]), (4, 2))
        self.assertEqual((found["blocks"], found["blocks_outside"]), (4, 2))
        self.assertEqual({n: p["executed"] for n, p in found["segments"].items()},
                         {"ps": 1, "kern": 1, "kern_data": 0, "user": 0})
        self.assertEqual(found["levels"], {"L0": 1, "L1": 0, "L2": 0, "L3": 1})
        self.assertEqual(found["strays"], ["0x04000004"])
        # by word as the touched ones are, and without the DSP's memory
        self.assertEqual(found["registers_in_code"], {"SPI flash controller": [2, 2], "Unidentified 0x2b000000": [1, 1]})
        self.assertEqual((found["dsp_words"], found["flash"], found["indirect_calls"]), (100, 0x400000, 7))

    def test_rows(self):
        data, now = self.registers()
        rows = {r.track: r for r in progress.track_rows(self.count(), progress.summary(data, now))}
        self.assertEqual(len(rows), 10)
        self.assertEqual({name: (r.part, r.whole) for name, r in rows.items() if r.part is not None},
                         {"Code discovery": (100, 448), "Understanding": (1, 4), "Execution": (2, 4),
                          "Registers": (2, 3), "Interrupts": (1, 2), "Data formats": formats.count(formats.load())})
        self.assertEqual(progress.track_number(rows["Execution"]), "50.0% (2 / 4)")
        self.assertEqual(progress.track_number(rows["Bytes"]), "not measured")
        found = dict(self.count(), named=0x300000)
        bytes_row = progress.track_rows(found, progress.summary(data, now))[0]
        self.assertEqual(progress.track_number(bytes_row), "75.0% (3,145,728 / 4,194,304)")

    def test_report(self):
        """The registers by block are those of the page, which the source as it
        is now decides."""
        data, now = self.registers()
        lines = [line.split() for line in tracks.report(self.count(), data, now).splitlines()]
        self.assertIn("SPI flash controller 2 1 0 1 2 2".split(), lines)
        self.assertIn("Keypad 1 0 1 0 0 0".split(), lines)
        self.assertIn("Unidentified 0x2b000000 0 0 0 0 1 1".split(), lines)
        self.assertIn("kern 256 60 20 31.2% 2 1".split(), lines)
        self.assertIn("functions in none of these: 1".split(), lines)
        self.assertIn("Interrupts enabled without a model: 9 TIMER5".split(), lines)

    def test_other_programs_are_counted_alone(self):
        """The main program's numbers don't depend on them, and what is the
        main program's is not counted again."""
        alone = tracks.count(tracks.parse_stats(self.STATS), self.BLOCKS, [*self.ROWS, *self.BOOT_ROWS], 100, 0x400000)
        found = self.count()
        self.assertEqual({k: v for k, v in found.items() if k != "programs"}, alone)
        self.assertEqual(found["programs"]["boot1"], dict(
            defined=24, size=48, functions=2, executed=1, blocks=3, blocks_outside=1,
            levels={"L0": 1, "L1": 1, "L2": 0, "L3": 0}, strays=["boot1:0x40000020"],
            segments={"iram0": dict(size=48, code=20, data=4, functions=2, executed=1)},
            errors=0, error_kinds={}, errors_cleared=0, errors_explained={}, errors_open=0))

    def test_other_programs_are_printed(self):
        lines = [" ".join(line.split()) for line in tracks.report(self.count(), *self.registers()).splitlines()]
        at = lines.index("boot1: defined 50.0% (24 / 48), executed 50.0% (1 / 2)")
        self.assertEqual(lines[at + 1:], ["bytes code data defined functions executed", "iram0 48 20 4 50.0% 2 1",
                                          "functions in none of these: 0", "executed blocks: 3, of them in no function: 1",
                                          "in the ledger: L0 1, L1 1, L2 0, L3 0; rows that match no function: boot1:0x40000020",
                                          "errors noted by Ghidra: 0 (none); in docs/errors.csv 0 cleared, 0 explained, 0 open"])
        self.assertIn("ps 64 16 4 31.2% 1 1", lines[:at])     # the main program's, once
        self.assertFalse([line for line in lines[at:] if line.startswith("ps ")])

    def test_function_list(self):
        stats = {"boot1": tracks.parse_stats(self.BOOT_STATS.replace("\tps\t", "\tflash\t")), ledger.MAIN: tracks.parse_stats(self.STATS)}
        self.assertEqual(tracks.function_list(stats),
                         ["0x00000010", "0x04000000", "0x04000020", "0x04300000",
                          "boot1:0x40000000", "boot1:0x40000010"])

    def test_plan_of_another_program(self):
        """Its own segments get its blocks, the shared ones the main program's."""
        blocks = {ledger.MAIN: [(0x10, 0, 4, 1), (0x40000004, 0, 4, 1), (0x50, 0, 4, 1)], "boot1": self.BOOT_BLOCKS,
                  "bootrom": [(0x20, 0, 4, 1)]}
        rows = [*self.ROWS, *self.BOOT_ROWS, ledger.Row("0x40000018", "arm", "", "unsorted", "L0", "")]
        lines = [line.split("\t") for line in tracks.plan(self.BOOT, blocks, Path("in"), rows).splitlines()]
        self.assertEqual(lines[:3], [["first", "ps"], ["bytes", "iram0", "0x40000000", "rx", "in/iram0"],
                                     ["blank", "iram0_bss", "0x40000030", "rw", "0x10"]])
        self.assertEqual([line[1:] for line in lines if line[0] == "run"],
                         [["0x40000000", "0", "4"], ["0x40000008", "0", "4"], ["0x40000020", "1", "2"], ["0x10", "0", "4"]])
        self.assertEqual([line[1:] for line in lines if line[0] == "entry"],
                         [["0x10", "0"], ["0x40000000", "0"], ["0x40000010", "0"], ["0x40000020", "1"]])
        self.assertEqual([line for line in lines if line[0] in ("data", "call", "fixup")], [["data", "0x20", "56"]])
        alone = self.BOOT._replace(shared=[])       # 0x20 is something else then
        self.assertNotIn("data", tracks.plan(alone, blocks, Path("in"), rows))

    # code with a switch in it, a veneer, and a far jump; all made up
    CODE = 0x04010000

    @staticmethod
    def bl(at, target, exchange=False):
        """A Thumb call."""
        offset = (target - ((at + 4) & ~3 if exchange else at + 4))
        return struct.pack("<2H", 0xf000 | offset >> 12 & 0x7ff, (0xe800 if exchange else 0xf800) | offset >> 1 & 0x7ff)

    def code(self, parts):
        data = bytearray(0x100)
        for at, put in parts.items():
            data[at:at + len(put)] = put
        return segments.Segment("kern", self.CODE, segments.PF_R | segments.PF_X, bytes(data))

    def planned(self, segment, blocks=(), rows=()):
        helper = segments.Segment("kern_data", tracks.SWITCH8, segments.PF_R | segments.PF_X, bytes(0x10))
        program = segments.Program(ledger.MAIN, [segment, helper], [], [])
        lines = tracks.plan(program, {ledger.MAIN: blocks}, Path("in"), rows).splitlines()
        found = collections.defaultdict(list)
        for kind, *line in (line.split("\t") for line in lines):
            found[kind].append(line)
        return found

    def test_switches(self):
        """The helper's calls, right through it or a veneer, with a table."""
        at, veneer = self.CODE, struct.pack("<2I", tracks.VENEER, tracks.SWITCH8)
        found = self.planned(self.code({
            0x10: veneer,
            0x22: self.bl(at + 0x22, at + 0x10, True) + bytes([3, 4, 8, 8, 0x10, 0]),   # not on a word
            0x40: self.bl(at + 0x40, tracks.SWITCH8, True) + bytes([1, 2, 3, 0]),
            0x60: self.bl(at + 0x60, at + 0x10, True) + bytes([1, 2, 0xff, 0]),         # out of the segment
            0x70: self.bl(at + 0x70, at + 0x10, True) + bytes([2, 1, 2, 3]),            # into the table
            0x80: self.bl(at + 0x80, at + 0x10) + bytes([1, 2, 3, 0]),                  # a bl stays Thumb
            0x90: self.bl(at + 0x90, at + 0x14, True) + bytes([1, 2, 3, 0])}))          # something else
        self.assertEqual(found["fixup"], [[hex(tracks.SWITCH8), tracks.FIXUP], [hex(at + 0x10), tracks.FIXUP]])
        self.assertEqual(found["switch"], [
            [hex(at + 0x22), hex(at + 0x26), "5", hex(at + 0x2e), hex(at + 0x36), hex(at + 0x46)],
            [hex(at + 0x40), hex(at + 0x44), "3", hex(at + 0x48), hex(at + 0x4a)]])
        for table in [3, 4, 8], []:     # it doesn't fit, or isn't there
            end = self.code({0x10: veneer, 0x80: self.bl(at + 0x80, at + 0x10, True) + bytes(table)})
            self.assertEqual(self.planned(end._replace(data=end.data[:0x84 + len(table)]))["switch"], [])

    def test_far_jumps(self):
        """A bl to a label is one, whichever way it goes; one to a function or
        through a veneer is not."""
        at = self.CODE
        segment = self.code({0x10: self.bl(at + 0x10, at + 0x80), 0x20: self.bl(at + 0x20, at + 0x90),
                             0x30: self.bl(at + 0x30, at + 0xa0), 0xc0: self.bl(at + 0xc0, at + 0x80),
                             0xd0: self.bl(at + 0xd0, at + 0x80, True)})
        rows = [ledger.Row(f"0x{at + 0x80:08x}", "label", "", "unsorted", "L0", ""),
                ledger.Row(f"0x{at + 0x90:08x}", "thumb", "", "unsorted", "L0", "")]
        self.assertEqual(self.planned(segment, rows=rows)["jump"], [[hex(at + 0x10)], [hex(at + 0xc0)]])
        self.assertEqual(self.planned(segment._replace(flags=segments.PF_R), rows=rows)["jump"], [])    # no code

    def test_entries(self):
        """What was called, a veneer that ran, what the ledger has: not a label,
        a block that was only run, or a veneer that wasn't."""
        at, veneer = self.CODE, struct.pack("<2I", tracks.VENEER, 0x08000000)
        segment = self.code({0x10: veneer, 0x20: veneer, 0x30: veneer})
        blocks = [(at, 1, 4, 1), (at + 4, 1, 4, 0), (at + 0x10, 0, 4, 0), (at + 0x20, 1, 4, 0), (at + 0x40, 1, 2, 1)]
        rows = [ledger.Row(f"0x{at + 0x40:08x}", "label", "", "unsorted", "L0", ""),
                ledger.Row(f"0x{at + 0x50:08x}", "arm", "", "unsorted", "L0", ""),
                ledger.Row(f"0x{at + 0x60:08x}", "thumb", "", "unsorted", "L0", ""),
                ledger.Row(f"iram:0x{at + 0x70:08x}", "thumb", "", "unsorted", "L0", "")]
        self.assertEqual(self.planned(segment, blocks, rows)["entry"],
                         [[hex(at), "1"], [hex(at + 0x10), "0"], [hex(at + 0x50), "0"], [hex(at + 0x60), "1"]])

    def test_tail_calls(self):
        """An unconditional branch to a push of lr, forwards and backwards, when both ran."""
        at, push, branch = self.CODE, struct.pack("<H", 0xb510), lambda a, b: struct.pack("<H", 0xe000 | (b - a - 4) >> 1 & 0x7ff)
        arm = lambda a, b, condition=0xe: struct.pack("<I", condition << 28 | 0xa000000 | (b - a - 8) >> 2 & 0xffffff)
        segment = self.code({
            0x10: push, 0x22: branch(0x22, 0x10), 0x24: branch(0x24, 0x30), 0x30: push,
            0x40: branch(0x40, 0x50), 0x50: struct.pack("<H", 0xb410),                  # pushes no lr
            0x52: branch(0x52, 0x58), 0x58: push,                                       # didn't run
            0x60: struct.pack("<H", 0xd002), 0x68: push,                                # a condition
            0x80: arm(0x80, 0xa0), 0xa0: struct.pack("<I", 0xe92d4010),
            0x84: arm(0x84, 0xa4, 0), 0xa4: struct.pack("<I", 0xe92d4010)})
        blocks = [(at + a, 1, 2, 0) for a in (0x10, 0x22, 0x24, 0x30, 0x40, 0x50, 0x52, 0x60, 0x68)]
        blocks += [(at + a, 0, 4, 0) for a in (0x80, 0x84, 0xa0, 0xa4)]
        self.assertEqual(self.planned(segment, blocks)["entry"], [[hex(at + 0x10), "1"], [hex(at + 0x30), "1"], [hex(at + 0xa0), "0"]])

    def test_calls_made_with_a_jump(self):
        (call, end), = tracks.CALLS.items()
        segment = segments.Segment("kern", call & ~0xff, segments.PF_R | segments.PF_X, bytes(0x100))
        self.assertEqual(self.planned(segment)["call"], [[hex(call), hex(end)]])
        self.assertEqual(self.planned(self.code({}))["call"], [])

    def test_code_mode(self):
        """CODE_MODE emits a pre-analysis code line only for its own program."""
        target = "bootrom:0x000027ac"
        thumb = tracks.CODE_MODE[target]
        program_name, address = segments.split(target)
        rom = segments.Segment("rom", address & ~0xff, segments.PF_R | segments.PF_X, bytes(0x100))
        own = segments.Program(program_name, [rom], [], [])
        other = segments.Program("boot1", [rom], [], [])
        lines = lambda p: [line.split("\t") for line in tracks.plan(p, collections.defaultdict(list), self.dir).splitlines()]
        self.assertIn(["code", hex(address), str(thumb)], lines(own))
        self.assertFalse([f for f in lines(other) if f[0] == "code"])
        self.assertEqual(self.planned(self.code({}))["code"], [])

    def test_terminal_calls_match_target_and_mode(self):
        for at, dest in tracks.TERMINAL_CALLS.items():
            def plan(target, exchange=False):
                call = self.bl(at, target, exchange)
                segment = segments.Segment("ps", at - 8, segments.PF_R | segments.PF_X, bytes(8) + call)
                return self.planned(segment)
            self.assertEqual(plan(dest)["terminal"], [[hex(at)]])
            if at == 0x00025154:
                self.assertEqual(plan(dest)["interwork"], [[hex(at - 4), hex(at)]])
            self.assertFalse(plan(dest + 4)["terminal"])
            self.assertFalse(plan(dest, True)["terminal"])

    def test_called(self):
        """(address, Thumb, size, lr, mode, called) of blocks one after another."""
        a, b, c, near, sys_, abort = 0x04000000, 0x04001000, 0x08000000, 0x04001100, 0x1f, 0x17
        for what, blocks in {
                "a call, and its return": [(a, 1, 8, 0, sys_, 0), (b, 1, 4, a + 8 | 1, sys_, 1),
                                           (a + 8, 1, 2, a + 8 | 1, sys_, 0)],
                "an ARM call": [(a, 0, 8, 0, sys_, 0), (b, 0, 4, a + 8, sys_, 1)],
                "a jump": [(a, 1, 8, 0, sys_, 0), (b, 1, 4, 0x1235, sys_, 0)],
                "lr from before": [(a, 1, 8, 0, sys_, 0), (b, 1, 8, a + 8 | 1, sys_, 1), (b + 0x20, 1, 4, a + 8 | 1, sys_, 0)],
                "a veneer": [(a, 1, 8, 0, sys_, 0), (b, 0, 4, a + 8 | 1, sys_, 1), (c, 1, 4, a + 8 | 1, sys_, 1)],
                "a near one": [(a, 1, 8, 0, sys_, 0), (b, 1, 2, a + 8 | 1, sys_, 1), (near, 1, 4, a + 8 | 1, sys_, 1)],
                "a veneer that changes lr": [(a, 1, 8, 0, sys_, 0), (b, 0, 4, a + 8 | 1, sys_, 1), (c, 1, 4, 0x55, sys_, 0)],
                "a veneer to ARM right behind": [(a, 1, 8, 0, sys_, 0), (b, 1, 2, a + 8 | 1, sys_, 1),
                                                 (b + 4, 0, 4, a + 8 | 1, sys_, 1)],
                "a function that starts with a branch": [(a, 1, 8, 0, sys_, 0), (b, 1, 2, a + 8 | 1, sys_, 1),
                                                          (b + 0x40, 1, 4, a + 8 | 1, sys_, 0)],
                "a lone jump nobody called": [(a, 1, 8, 0, sys_, 0), (b, 0, 4, 0x55, sys_, 0), (c, 1, 4, 0x55, sys_, 0)],
                "a call to the next instruction": [(a, 1, 8, 0, sys_, 0), (a + 8, 1, 4, a + 8 | 1, sys_, 0)],
                "a page fault at the entry": [(a, 1, 8, 0, sys_, 0), (b, 0, 8, a + 8 | 1, abort, 0),
                                              (c, 1, 4, a + 8 | 1, sys_, 1)],
                "one in the middle": [(a, 1, 8, 0x04000009, sys_, 0), (b, 0, 8, a + 4, abort, 0),
                                      (a + 4, 1, 4, 0x04000009, sys_, 0)],
                "a block cut at a page's end": [(a, 1, 4, 0, sys_, 0), (a + 4, 1, 4, a + 4 | 1, sys_, 0)]}.items():
            machine = coverage.Recorder.__new__(coverage.Recorder)
            machine.last = {}
            with self.subTest(what):
                self.assertEqual([int(machine.called(mode, addr, thumb, size, lr, lambda: [near | 1]))
                                  for addr, thumb, size, lr, mode, _ in blocks],
                                 [called for *_, called in blocks])

    def test_called_around_an_interrupt(self):
        """One that comes before a block is run: the block isn't what's before
        the next one of its mode, perhaps of another thread."""
        machine = coverage.Recorder.__new__(coverage.Recorder)
        machine.last, machine.executed, machine.running = {}, set(), lambda addr: "x"
        cpu, interrupt = {}, []
        uc = mock.Mock(reg_read=cpu.get)
        machine.reg = cpu.get
        a, b = 0x04000000, 0x04001000

        def run(addr, size, mode, lr):
            cpu.update({coverage.UC_ARM_REG_CPSR: mode | coverage.THUMB, coverage.UC_ARM_REG_LR: lr})
            machine._on_block(uc, addr, size, None)

        with mock.patch.object(emu.Machine, "_on_block", lambda *_: interrupt and cpu.update(
                {coverage.UC_ARM_REG_CPSR: interrupt.pop()})):
            run(a, 4, 0x1f, 0)
            interrupt.append(0x12)
            run(b, 4, 0x1f, a + 4 | 1)          # called, but not run yet
            run(0x18, 4, 0x12, b + 4 | 1)
            run(b + 0x100, 4, 0x1f, b + 4 | 1)
            run(b, 4, 0x1f, a + 4 | 1)
            run(b + 0x200, 4, 0x1f, b + 4 | 1)
        self.assertEqual(sorted((addr, called) for _, addr, _, _, called in machine.executed),
                         [(0x18, 0), (a, 0), (b, 0), (b, 1), (b + 0x100, 0), (b + 0x200, 1)])

    def test_build_of_every_program(self):
        """One import each, named like the program."""
        self.assertFalse([p for p, ((_, address, *_), *_) in segments.PROGRAMS.items() if segments.split(address)[1]])   # at 0
        alone = segments.Program("bootrom", [self.PS], [], [])
        seen = []

        class Session(Steps):
            def __init__(self, project, flag, file, *args, answer, write):
                super().__init__(lambda script, folder, answer: answer.write_text(f"{script} of {file.name}"))
                seen.append((flag, file.name, file.read_bytes(), sorted(p.name for p in answer.parent.iterdir()), write))

            def __enter__(self):
                return self

            def __exit__(self, *_):
                seen.append("ended")

        with mock.patch.object(headless, "Session", Session):
            self.assertEqual(tracks.build(self.dir / "p" / "nokia.gpr", [self.BOOT, alone], collections.defaultdict(list)), {})
            self.assertEqual(seen, [("-import", "boot1", bytes(0x40), ["iram0", "plan"], True), "ended",
                                    ("-import", "bootrom", bytes(0x40), ["plan"], True), "ended"])
            self.assertEqual(tracks.build(self.dir / "q" / "nokia.gpr", [alone], collections.defaultdict(list), measure=True),
                             {"bootrom": "Stats.java of bootrom"})
            self.assertEqual(seen[-2][-1], False)       # read-only: Ghidra keeps nothing

    def test_a_kept_project_gets_the_names_of_every_program(self):
        alone, done = self.BOOT._replace(name="alone"), []
        rows = [ledger.Row("boot1:0x00000010", "arm", "entry", "boot", "L1", "")]

        class Session(Steps):
            def __init__(self, project, flag, file, *args, answer, write):
                prog = file.name

                def run(script, asked, out, mode, answer):
                    done.append((prog, script, mode, asked.read_text()))
                    if mode == "read":
                        answer.write_text("0x00000010\tarm\t\t\t\t\n")
                    else:
                        answer.write_text("0x00000010\tarm\tboot\tentry\tboot\tentry\n")
                super().__init__(run)
                done.append(("built", prog, write))

            def __enter__(self):
                return self

            def __exit__(self, *_):
                pass

        with (mock.patch.object(headless, "Session", Session),
              mock.patch.object(ledger, "load", lambda: rows),
              mock.patch.object(ledger, "load_noreturn", lambda rows: []),
              mock.patch.object(headless, "run", mock.Mock(side_effect=AssertionError("ledger ran outside Session"))),
              contextlib.redirect_stdout(io.StringIO())):
            tracks.keep(self.dir / "nokia.gpr", [self.BOOT, alone], collections.defaultdict(list))
        self.assertEqual(done, [("built", "boot1", True),
                                ("boot1", "Ledger.java", "read", "0x00000010\n"),
                                ("boot1", "Ledger.java", "write", "0x00000010\tboot\tentry\n"),
                                ("built", "alone", True),
                                ("alone", "Ledger.java", "read", "")])

    def test_statistics_have_to_come(self):
        """Ghidra ends well when Stats.java failed, for one program or all."""
        def run(project, *args, answer):
            (answer.parent / "boot1").write_text(self.BOOT_STATS)
            if not answer.exists():
                raise SystemExit(f"no {answer.name}")

        with mock.patch.object(headless, "run", run):
            self.assertEqual(tracks.ask(self.dir / "nokia.gpr", "boot1"), {"boot1": tracks.parse_stats(self.BOOT_STATS)})
            with self.assertRaisesRegex(SystemExit, f"no {ledger.MAIN}"):
                tracks.ask(self.dir / "nokia.gpr")

    def test_boot_programs(self):
        """tools/segments.py cuts the programs out of the dump's files."""
        files = {}
        for rows in segments.PROGRAMS.values():
            for *_, file, at, size in rows:
                files[file] = max(files.get(file, 0), at + (size or 0x40))
        for file, size in files.items():
            path = self.dir / file
            path.parent.mkdir(exist_ok=True)
            path.write_bytes(bytes(i * 7 % 251 for i in range(size)))
        found = {p.name: p for p in segments.programs(self.dir)}
        self.assertEqual({name: p.shared for name, p in found.items()}, {"bootrom": [], "boot1": ["flash"], "iram": ["ps"]})
        self.assertEqual(found["bootrom"].parts[1].data, (self.dir / "bootrom.bin").read_bytes()[0x2c10:0x2c30])
        data, rest = (next(s for s in found["boot1"].parts if s.name == name).data for name in ("iram3", "iram9"))
        self.assertEqual(data + rest, (self.dir / "unpacked" / "init_40003000.bin").read_bytes())
        self.assertEqual(found["iram"].parts[0].data, (self.dir / "unpacked" / "ps.bin").read_bytes())
        for p in found.values():        # what is cleared follows what is loaded, and nothing overlaps
            self.assertLessEqual({a for _, a, _ in p.blank}, {s.address + len(s.data) for s in p.parts})
            spans = sorted([(s.address, s.address + len(s.data)) for s in p.parts] + [(a, a + size) for _, a, size in p.blank])
            self.assertTrue(all(end <= start for (_, end), (start, _) in zip(spans, spans[1:])), spans)
        (self.dir / "unpacked" / "init_40003000.bin").write_bytes(b"short")
        with self.assertRaisesRegex(SystemExit, "init_40003000.bin ends before 0x6000"):
            segments.programs(self.dir)
        (self.dir / "bootrom.bin").unlink()
        with self.assertRaisesRegex(SystemExit, "lacks bootrom.bin"):
            segments.programs(self.dir)

    def test_other_programs_keep_out_of_shared_flash(self):
        """A name in the flash a program shares is the main program's."""
        for row in ledger.load():
            for name, start, _, _, _, size in segments.PROGRAMS.get(row.program, ()):
                program, address = segments.split(start)
                self.assertFalse(not program and address <= row.key[1] < address + (size or 0x400000), row.address)
                self.assertIn(program, ("", row.program), name)

    def test_plan(self):
        program = segments.Program(ledger.MAIN, [self.PS, self.KERN, self.KERN_DATA, self.USER], [], [("bss", *tracks.BSS)])
        lines = [line.split("\t") for line in
                 tracks.plan(program, {ledger.MAIN: self.BLOCKS, "boot1": [(0x14, 0, 4, 0)]}, Path("in")).splitlines()]
        self.assertIn(["blank", "bss", "0x4309190", "rw", "0x93b04"], lines)
        self.assertEqual(lines[:4], [["first", "ps"], ["bytes", "kern", "0x4000000", "rx", "in/kern"],
                                     ["bytes", "kern_data", "0x40c0800", "rw", "in/kern_data"],
                                     ["bytes", "user", "0x8000000", "rx", "in/user"]])
        self.assertIn(["blank", "io_30000000", "0x30000000", "rwv", "0x10000"], lines)
        self.assertEqual([line for line in lines if line[0] == "run"],      # not those in no segment
                         [["run", "0x10", "0", "4"], ["run", "0x400004e", "1", "2"], ["run", "0x4000050", "1", "2"]])

    def test_builds_have_to_agree(self):
        good, odd, other = (tracks.parse_stats(self.STATS.replace("0400004f", last)) for last in
                            ("0400004f", "04000047", "04000043"))
        builds = iter([odd, good, other, good, odd])
        self.assertEqual(tracks.agreed(builds), good)
        self.assertEqual(list(builds), [odd])       # no more than needed
        with self.assertRaisesRegex(SystemExit, "no two of 3 builds agree"):
            tracks.agreed([odd, good, other])

    def test_build_replaces_no_project(self):
        (self.dir / "nokia.gpr").write_text("project")
        with mock.patch.object(headless, "run") as run, self.assertRaisesRegex(SystemExit, "already there"):
            tracks.build(self.dir / "nokia.gpr", [self.BOOT], {})
        run.assert_not_called()

    def test_executed_blocks(self):
        """By boot stage: the same address is another program's in each."""
        call_both = [0xe3a00404, 0xe3800001,                # r0 = 0x04000001
                     0xe1a0e00f, 0xe12fff10,                # call it
                     0xe3a00101, 0xe1a0e00f, 0xe12fff10]    # call 0x40000000
        rom = [*poke(0x04000000, 0x47704770),               # bx lr, twice
               *poke(0x40000000, 0xe12fff1e),               # bx lr
               *poke(0x40000020, 0xe5810000),               # str r0, [r1]
               *poke(0x40000024, 0xe3a0f000),               # mov pc, #0
               *call_both,
               0xe3a00000, 0xe59f1004, 0xe59f2004, 0xe12fff12, emu.REMAP_REG, 0x40000020]    # turn the ROM off from there
        first = [*call_both, 0xe59ff000, 0, emu.FIRST_STAGE_END]   # ldr pc, the literal behind the next word
        flash = bytearray(b"\xff" * 0x400000)
        for at, code in (0, first), (emu.FIRST_STAGE_END, [*call_both, *LOOP_WFI]):
            flash[at:at + 4 * len(code)] = struct.pack(f"<{len(code)}I", *code)
        args = self.args(rom, "--max-blocks", str(MS))
        (args.dump / "flash.bin").write_bytes(flash)
        blocks, reads, *_ = coverage.record(args)
        self.assertIsNone(reads)
        found = {program: {a for p, a, *_ in blocks if p == program} for program in ("bootrom", "boot1", "iram", ledger.MAIN)}
        self.assertEqual(sum(map(len, found.values())), len({b[:2] for b in blocks}))
        self.assertEqual({a for a in found["bootrom"] if a >= 0x1000}, {0x04000000, 0x40000000, 0x40000020})
        self.assertEqual(found["boot1"], {0x04000000, 0x40000000})
        self.assertEqual(found["iram"], {0x40000000})
        self.assertEqual({a for a in found[ledger.MAIN] if a >= emu.PSRAM_BASE}, {0x04000000})
        self.assertIn(0, found[ledger.MAIN])                    # flash is the main program's in every stage
        self.assertIn(emu.FIRST_STAGE_END, found[ledger.MAIN])
        self.assertIn(("boot1", 0x04000000, 1, 2, 1), blocks)
        self.assertEqual({(p, a) for p, a, *_, called in blocks if called},
                         {("bootrom", 0x04000000), ("bootrom", 0x40000000), ("boot1", 0x04000000), ("boot1", 0x40000000),
                          (ledger.MAIN, 0x04000000), ("iram", 0x40000000)})
        self.assertEqual(coverage.longest({("a", 8, 1, 2, 1), ("a", 8, 1, 6, 0), ("a", 8, 0, 4, 0), ("a", 4, 0, 4, 1), ("b", 8, 1, 4, 0)}),
                         {"a": [(4, 0, 4, 1), (8, 0, 4, 0), (8, 1, 6, 1)], "b": [(8, 1, 4, 0)]})

    def test_reads(self):
        """tools/coverage.py --reads: the main program's bytes that are read, in
        the flash, through its window and in PSRAM, by whom and how many."""
        rom = [*peek(emu.FLASH_BASE + 0x100, 0x04300000), *peek(0x04000010, 0x04300004), *LOOP_WFI]
        parts = [segments.Segment("ps", 0, segments.PF_R | segments.PF_X, bytes(0x200)),
                 segments.Segment("kern", 0x04000000, segments.PF_R | segments.PF_X, bytes(0x100))]
        blocks, found, *_ = coverage.record(self.args(rom, "--max-blocks", str(MS)), parts)
        self.assertEqual(found, {("bootrom", 0x14, 0x100, 4), ("bootrom", 0x30, 0x04000010, 4)})
        self.assertEqual(blocks, coverage.record(self.args(rom, "--max-blocks", str(MS)))[0])

    def test_reads_in_pages(self):
        """What a frame of PSRAM holds of user, from the page tables."""
        machine = coverage.Recorder.__new__(coverage.Recorder)
        machine.uc = FakeMemory(sctlr=1, ttbr=0x4000, dacr=1)
        machine.uc.write(0x4000 + 4 * 0x80, struct.pack("<I", 0x8000 | 3))         # a fine table at 0x08000000
        machine.uc.write(0x8000 + 4, struct.pack("<I", 0x04300400 | 3))            # its second 1 KB page
        machine.uc.write(0x8000 + 8, struct.pack("<I", 0x04302000 | 2))            # a 4 KB page, its third KB
        machine.paged = (0x08000000, 0x08001000)
        machine.frames = {0x04300400: None, 0x04302800: 1, 0x04303000: None}
        machine.map_frames()
        self.assertEqual(machine.frames, {0x04300400: 0x08000400, 0x04302800: 0x08000800, 0x04303000: None})

    def test_dsp_program(self):
        upload, program = dsp_extract.UPLOAD, 0x04300000
        boot = [*poke(program, 0x56781234), *poke(program + 4, 0x9abc), *poke(upload & ~3, 0xe7fee7fe),
                0xe59f0008, 0xe3a01003,                 # r0 = the program, r1 = its words
                0xe59f2004, 0xe12fff12,                 # jump to the upload
                program, upload | 1]
        args = self.args(boot)
        self.assertEqual(dsp_extract.extract("--dump", str(args.dump)), struct.pack("<3H", 0x1234, 0x5678, 0x9abc))
        self.args(LOOP_WFI)
        with self.assertRaisesRegex(SystemExit, "not reached"):
            dsp_extract.extract("--dump", str(args.dump))

    def test_ghidra_failing(self):
        """Ghidra ends well when a script failed, or when it couldn't save."""
        (self.dir / "Ghidra").mkdir()
        (self.dir / "Ghidra" / "application.properties").write_text(f"application.version={headless.GHIDRA_VERSION}\n")
        script, answer = self.dir / "support" / "analyzeHeadless", self.dir / "answer"
        script.parent.mkdir()

        def run(commands, **options):
            script.write_text(f"#!/bin/sh\n{commands}\n")
            script.chmod(0o755)
            answer.unlink(missing_ok=True)
            with mock.patch.dict("os.environ", {"GHIDRA_HOME": str(self.dir)}), \
                    mock.patch.object(headless, "lock_path", lambda root=None: self.dir / "ghidra.lock"):
                headless.run(self.dir / "nokia.gpr", answer=answer, **options)

        run(f"touch {answer}")
        run(f"touch {answer}; echo REPORT: Save succeeded for it", write=True)
        for commands, options in (("echo why", {}), (f"echo why; touch {answer}", dict(write=True)),
                                  (f"echo why; touch {answer}; exit 1", {})):
            with self.subTest(commands), self.assertRaisesRegex(SystemExit, "why\n"):
                run(commands, **options)

    def test_committed_numbers(self):
        """docs/tracks.json holds counts and addresses."""
        def values(node):
            return [v for child in node.values() for v in values(child)] if isinstance(node, dict) else \
                [v for child in node for v in values(child)] if isinstance(node, list) else [node]

        found = json.loads(progress.TRACKS.read_text())
        for value in values({k: v for k, v in found.items() if k != "source"}):
            self.assertTrue(isinstance(value, int) or ledger.ADDRESS.fullmatch(value), value)
        for part, whole in ("defined", "size"), ("executed", "functions"), ("blocks_outside", "blocks"):
            self.assertTrue(0 <= found[part] <= found[whole])
        self.assertEqual(found["programs"].keys(), segments.PROGRAMS.keys())
        for p in found["programs"].values():
            self.assertTrue(0 < p["executed"] <= p["functions"] and 0 <= p["blocks_outside"] < p["blocks"])

    def test_page(self):
        found = self.count()
        data, now = self.registers()
        page = progress.page(data, now, [], False, found)
        self.assertNotIn("Measured with another version", page)
        self.assertIn("Measured with another version", progress.page(data, now, [], False, dict(found, source="other")))
        self.assertIn("<td>Execution</td><td>50.0% (2 / 4)</td>", page)
        self.assertIn("<td>Registers</td><td>66.7% (2 / 3)</td>", page)
        self.assertIn("2 of the 4 blocks that ran", page)
        self.assertIn("<td>boot1</td><td>50.0% (24 / 48 bytes)</td><td>2</td><td>50.0% (1)</td><td>1 of 3</td>", page)


class Errors(TempDir):
    """The errors Ghidra notes (tools/ghidra/Stats.java) and docs/errors.csv,
    which says why each one is there, in tools/tracks.py."""
    # a function at 0x100 that ran, one at 0x200 that didn't and that loose code
    # at 0x310 calls, one at 0x400 that a function calls and one after it at
    # 0x440; loose code at 0x500 that ran (a block outside every function)
    STATS = """\
body\t00000100\t00000100\t0000011f
body\t00000200\t00000200\t0000021f
body\t00000400\t00000400\t0000043f
body\t00000440\t00000440\t0000045f
error\t00000120\t0000011c\t00000120\tdata\t0\t-\t0\tFailed to disassemble at 00000120 due to conflicting data at 00000120 (flow from 0000011c)
error\t00000220\t0000021e\t-\tdata\t0\t-\t0\tFailed to disassemble at 00000220 due to conflicting data at 00000220 (flow from 0000021e)
error\t00000306\t00000302\t-\tnone\t0\t-\t-\tUnable to resolve constructor at 00000306 (flow from 00000302)
error\t00000400\t00000418\t0000041c\tfunction\t0\t0\t0\tMultiple flows produced inconsistent instruction prototype at 00000400 - possibly due to inconsistent context (flow from 00000418)
error\t00000420\t0000041e\t-\tnone\t0\t-\t0\tUnable to resolve constructor at 00000420 (flow from 0000041e)
error\t00000440\t0000043c\t00000440\tfunction\t0\t0\t0\tMultiple flows produced inconsistent instruction prototype at 00000440 - possibly due to inconsistent context (flow from 0000043c)
error\t00000506\t00000502\t-\tnone\t0\t-\t-\tUnable to resolve constructor at 00000506 (flow from 00000502)
error\t00000600\t-\t-\tnone\t-\t-\t-\tSomething else
caller\t00000200\t00000310
caller\t00000400\t00000108
count\terrors\t8
"""
    BLOCKS = [(0x100, 0, 8, 1), (0x500, 0, 4, 1)]

    def row(self, address, kind, status, reason, program=ledger.MAIN):
        return tracks.Recorded(program, address, kind, status, reason, "")

    def test_parse(self):
        stats = tracks.parse_stats(self.STATS)
        self.assertEqual(stats.errors[0], tracks.Error(0x120, 0x11c, 0x120, "data", "data", 0, None, 0))
        self.assertEqual([e.kind for e in stats.errors],
                         ["data", "data", "undecodable", "mode", "undecodable", "mode", "undecodable", "other"])
        self.assertEqual(stats.errors[-1], tracks.Error(0x600, None, None, "none", "other", None, None, None))
        self.assertEqual(stats.callers, {0x200: [0x310], 0x400: [0x108]})

    def test_kinds(self):
        self.assertEqual(tracks.error_kind("Could not follow disassembly flow into non-existing memory at 09b46308"), "no_memory")
        self.assertEqual(tracks.error_kind("Failed to disassemble at 00007d2e due to conflicting instruction at 00007d2c"),
                         "instruction")
        self.assertEqual(tracks.error_kind("Maximum run of repeated byte instructions exceeded"), "repeated")

    def test_reasons(self):
        stats = tracks.parse_stats(self.STATS)
        error = {e.address: e for e in stats.errors}

        def holds(reason, address):
            return tracks.reason_holds(reason, error[address], stats, self.BLOCKS)
        self.assertTrue(holds("loose", 0x306))
        self.assertFalse(holds("loose", 0x506))         # it ran
        self.assertFalse(holds("loose", 0x220))         # in a function
        self.assertTrue(holds("loose_caller", 0x220))
        self.assertFalse(holds("loose_caller", 0x120))  # it ran, and nothing calls it
        self.assertFalse(holds("loose_caller", 0x420))  # a function calls it
        self.assertTrue(holds("after_call", 0x120))     # into data
        self.assertTrue(holds("after_call", 0x440))     # into the next function
        self.assertFalse(holds("after_call", 0x400))    # where the call goes, not what follows it
        self.assertFalse(holds("after_call", 0x220))    # no call
        self.assertFalse(tracks.reason_holds("after_call", tracks.Error(0x400, 0x41c, 0x400, "function", "mode"),
                                             stats, self.BLOCKS))      # back to its own start
        mixed = tracks.Error(0x430, 0x42c, None, "code", "mode", 0, 1, 0)       # ARM into Thumb, both in 0x400
        self.assertTrue(tracks.reason_holds("mixed", mixed, stats, self.BLOCKS))
        self.assertTrue(tracks.reason_holds("mixed", mixed._replace(address=0x100, at_thumb=0, source_thumb=1),
                                            stats, self.BLOCKS))               # Thumb in an ARM function
        self.assertFalse(tracks.reason_holds("mixed", mixed._replace(at_thumb=0), stats, self.BLOCKS))     # one mode
        self.assertFalse(tracks.reason_holds("mixed", mixed._replace(address=0x500), stats, self.BLOCKS))  # elsewhere
        self.assertFalse(tracks.reason_holds("mixed", mixed._replace(source=0x110), stats, self.BLOCKS))   # it ran
        self.assertTrue(tracks.reason_holds("mixed", mixed._replace(owner_thumb=None), stats, self.BLOCKS))
        self.assertFalse(tracks.reason_holds("mixed", mixed, stats, [(0x3fc, 0, 8, 0)]))   # a block into it ran
        self.assertFalse(holds("loose", 0x600))         # Ghidra names no flow
        self.assertFalse(holds("unknown", 0x306))
        copied = [(0x300, 0x400)]
        self.assertTrue(tracks.reason_holds("image", error[0x306], stats, self.BLOCKS, copied))
        self.assertFalse(tracks.reason_holds("image", error[0x220], stats, self.BLOCKS, copied))
        self.assertFalse(tracks.reason_holds("image", error[0x600], stats, self.BLOCKS, [(0, 0x1000)]))

    def test_shared_flash_ran(self):
        """What ran in flash that another program shares is recorded as the
        main program's, and counts as having run there."""
        program = segments.Program("boot1", [Tracks.PS], ["ps"], [])
        self.assertEqual(tracks.seen(program, {ledger.MAIN: [(0x10, 0, 4, 1), (0x04000000, 0, 4, 1)],
                                               "boot1": [(0x20, 1, 2, 0)]}),
                         [(0x20, 1, 2, 0), (0x10, 0, 4, 1)])

    def test_errors(self):
        stats = tracks.parse_stats(self.STATS)
        rows = [self.row("0x00000120", "data", "explained", "after_call"),
                self.row("0x00000220", "data", "explained", "loose"),            # not so
                self.row("0x00000306", "undecodable", "explained", "loose"),
                self.row("0x00000400", "data", "explained", "after_call"),       # another kind
                self.row("0x00000420", "undecodable", "cleared", "a rule"),      # back
                self.row("0x00000700", "data", "cleared", "a rule"),
                self.row("0x00000800", "data", "explained", "loose"),            # gone
                self.row("0x00000506", "undecodable", "explained", "loose", "boot1")]
        found = tracks.errors(ledger.MAIN, stats, self.BLOCKS, rows)
        self.assertEqual(found["kinds"], {"data": 2, "mode": 2, "other": 1, "undecodable": 3})
        self.assertEqual(found["explained"], {"after_call": 1, "loose": 1})
        self.assertEqual(found["cleared"], 1)
        self.assertEqual(found["open"], ["0x00000220", "0x00000400", "0x00000420", "0x00000440", "0x00000506", "0x00000600"])
        self.assertEqual(found["wrong"], ["ps.bin 0x00000220 data: not loose",
                                          "ps.bin 0x00000420 undecodable: cleared, but Ghidra notes it again",
                                          "ps.bin 0x00000400 data: explained, but Ghidra doesn't note it: it is cleared",
                                          "ps.bin 0x00000800 data: explained, but Ghidra doesn't note it: it is cleared"])
        counts = tracks.error_counts(found)
        self.assertEqual(counts["errors_open"], 6)      # addresses would be citations

    def test_printed(self):
        stats = tracks.parse_stats(self.STATS)
        rows = [self.row("0x00000306", "undecodable", "explained", "loose"), self.row("0x00000700", "data", "cleared", "a rule")]
        checked = tracks.errors(ledger.MAIN, stats, self.BLOCKS, rows)
        found = dict(errors=8, **tracks.error_counts(checked))
        self.assertEqual(tracks.error_line(found, checked["open"]),
                         "8 (2 data, 2 mode, 1 other, 3 undecodable); in docs/errors.csv 1 cleared, 1 explained (1 loose),"
                         " 7 open: 0x00000120, 0x00000220, 0x00000400, 0x00000420, 0x00000440, 0x00000506, 0x00000600")

    def test_counted(self):
        """The main program's in docs/tracks.json, the others' beside them."""
        stats = tracks.parse_stats(Tracks.STATS + self.STATS)
        rows = [self.row("0x00000306", "undecodable", "explained", "loose")]
        checked = tracks.errors(ledger.MAIN, stats, self.BLOCKS, rows)
        found = tracks.count(stats, self.BLOCKS, [], 0, 0x400000, checked=checked)
        self.assertEqual((found["errors"], found["errors_explained"], found["errors_open"]), (8, {"loose": 1}, 7))
        program = segments.Program("boot1", [Tracks.PS], [], [])
        boot = tracks.count_program(program, stats, self.BLOCKS, [], tracks.errors("boot1", stats, self.BLOCKS, rows))
        self.assertEqual((boot["errors_explained"], boot["errors_open"]), ({}, 8))

    def test_twice_at_one_address(self):
        """Each of two errors there is open or explained."""
        stats = tracks.parse_stats(self.STATS + "error\t00000306\t00000300\t-\tnone\t0\t-\t-\tUnable to resolve constructor\n")
        found = tracks.errors(ledger.MAIN, stats, self.BLOCKS, [self.row("0x00000306", "undecodable", "explained", "loose")])
        self.assertEqual((found["explained"], len(found["open"]), sum(found["kinds"].values())), ({"loose": 2}, 7, 9))

    def test_two_kinds_at_one_address(self):
        """A line is for the errors of its kind there: one of another kind is
        another line's."""
        stats = tracks.parse_stats(self.STATS + "error\t00000306\t00000302\t-\tdata\t0\t-\t-\tconflicting data\n")
        rows = [self.row("0x00000306", "data", "explained", "loose"), self.row("0x00000306", "undecodable", "explained", "loose")]
        found = tracks.errors(ledger.MAIN, stats, self.BLOCKS, rows)
        self.assertEqual((found["explained"], found["wrong"]), ({"loose": 2}, []))
        found = tracks.errors(ledger.MAIN, stats, self.BLOCKS, rows[1:])
        self.assertEqual((found["explained"], found["wrong"], found["open"].count("0x00000306")), ({"loose": 1}, [], 1))

    def test_the_file(self):
        """docs/errors.csv: one line an error, sorted, with what each status needs."""
        tracks.load_errors()
        head = "program,address,kind,status,reason,note\n"
        for lines, why in [("ps.bin,0x00000120,data,fixed,x,\n", "status"),
                           ("ps.bin,0x00000120,data,explained,guess,\n", "reason"),
                           ("ps.bin,0x00000120,data,cleared,,\n", "needs the rule"),
                           ("ps.bin,0x120,data,cleared,a,\n", "address"),
                           ("ps.bin,0x00000120,wrong,cleared,a,\n", "kind"),
                           ("ps,0x00000120,data,cleared,a,\n", "program"),
                           ("ps.bin,0x00000220,data,cleared,a,\nps.bin,0x00000120,data,cleared,a,\n", "sorted"),
                           ("ps.bin,0x00000120,data,cleared,a,\nps.bin,0x00000120,data,cleared,b,\n", "twice"),
                           ("ps.bin,0x00000120,mode,cleared,a,\nps.bin,0x00000120,data,cleared,b,\n", "sorted")]:
            (self.dir / "errors.csv").write_text(head + lines)
            with self.assertRaisesRegex(SystemExit, why):
                tracks.load_errors(self.dir / "errors.csv")
        (self.dir / "errors.csv").write_text("address\n")
        with self.assertRaisesRegex(SystemExit, "first line"):
            tracks.load_errors(self.dir / "errors.csv")


class Messages(unittest.TestCase):
    """tools/messages.py, on made-up code, and the tables it checks."""

    QUEUE = messages.QueueRow("q", "t", "", "4", messages.OBSERVED, "0x00000100", "0x00000200", "signals")
    MESSAGE = messages.Message("q", "0001", "go", "u", messages.OBSERVED, "0x00000300", "0x00000200")

    def problems(self, queues, rows):
        return list(messages.problems_in(queues, rows, {0x200}))

    def test_the_tables(self):
        queues, rows = messages.read(messages.QUEUES, messages.QueueRow), messages.read(messages.MESSAGES, messages.Message)
        known = {int(r.address, 16) for r in ledger.load() if ":" not in r.address}
        self.assertEqual(list(messages.problems_in(queues, rows, known)), [])
        self.assertIn(messages.table(queues, rows), (ROOT / "docs" / "MESSAGES.md").read_text(), "run tools/messages.py table")

    def test_what_is_wrong_in_the_files(self):
        q, m = self.QUEUE, self.MESSAGE
        self.assertEqual(self.problems([q], [m]), [])
        self.assertEqual(self.problems([q], [m, m._replace(signal="0000")]), ["messages.csv isn't sorted"])
        self.assertIn("messages.csv has ('q', '0001', 'u', 'observed') twice", self.problems([q], [m, m]))
        self.assertEqual(self.problems([q], [m._replace(seen="seen")]), ["messages.csv: ('q', '0001', 'u', 'seen') is 'seen'"])
        self.assertEqual(self.problems([q], [m._replace(queue="p")]), ["p 0001: queues.csv doesn't have the queue"])
        self.assertEqual(self.problems([q], [m._replace(signal="1")]), ["q 1 is no signal"])
        self.assertEqual(self.problems([q], [m._replace(name="")]), ["q 0001 has no name"])
        self.assertEqual(self.problems([q], [m, m._replace(name="stop", sender="v")]), ["q 0001 has several names: go, stop"])
        self.assertEqual(self.problems([q], [m._replace(sent_at="")]), ["q 0001: a sender and a call belong together"])
        self.assertEqual(self.problems([q], [m._replace(sender="-", sent_at="")]), [])
        self.assertEqual(self.problems([q], [m._replace(handler="0x00000400")]), ["q 0001: 0x00000400 has no row in the ledger"])
        self.assertEqual(self.problems([q, q._replace(queue="q_2", entry="0x00000200", takes="as q")], [m]), [])
        self.assertEqual(self.problems([q._replace(entry="0x00000200"), q._replace(queue="q_2", takes="as p")], [m]),
                         ["q_2 is no queue as p: their tasks run different functions"])

    def test_where_files_and_runs_differ(self):
        def problems(sent=(("q", 1, "u", 0x300),), received=(("q", 1, "t"),), there=(("q", 4),), rows=(self.MESSAGE,), **calls):
            return list(messages.problems_with_runs([self.QUEUE], rows, collections.Counter(sent),
                                                    collections.Counter(received), dict(there), **calls))
        self.assertEqual(problems(), [])
        self.assertEqual(problems(sent=[("q", 2, "u", 0x300), ("q", 1, "u", 0x300)]),
                         ["q 0002 u was seen, but has no row that says so"])
        self.assertEqual(problems(sent=[]), ["q 0001 u is marked observed, but wasn't seen"])
        self.assertEqual(problems(rows=[self.MESSAGE._replace(seen=messages.INFERRED)]),
                         ["q 0001 u was seen, but has no row that says so"])
        self.assertEqual(problems(sent=[("q", 1, "u", 0x304)]), ["q 0001 u was sent from 0x00000304"])
        # behind a jump the run sees the call of the function that jumps, but another call that sends is still wrong
        self.assertEqual(problems(sent=[("q", 1, "u", 0x304)], calls={0x300, 0x308}, jumps={0x300}), [])
        self.assertEqual(problems(sent=[("q", 1, "u", 0x308)], calls={0x300, 0x308}, jumps={0x300}),
                         ["q 0001 u was sent from 0x00000308"])
        self.assertEqual(problems(received=[("q", 1, "v")]), ["q 0001 was taken by v, not t"])
        self.assertEqual(problems(there=[("q", 5)]), ["queue q has room for 5, not 4"])
        self.assertEqual(problems(there=[("q", 4), ("p", 1)]), ["queue p of the runs isn't in queues.csv"])
        self.assertEqual(problems(there=[]), ["queue q is observed: it is not in the runs"])

    def test_an_interrupt_between_the_calls(self):
        """An interrupt that sends a signal of its own, while the thread it
        stopped is about to put one into a queue."""
        t = messages.Tracer.__new__(messages.Tracer)
        t.signal_calls, t.sent, state = {}, collections.Counter(), {threadx.CURRENT: 0x100, threadx.SYSTEM_STATE: 0}
        t.word, t.queue, t.thread = state.get, lambda q: "q", lambda: "interrupt" if state[threadx.SYSTEM_STATE] else "u"
        t.signal = lambda pointer: pointer
        registers = {}
        t.reg = registers.get

        def calls(seen, signal, back):
            registers.update({emu.arm.UC_ARM_REG_LR: back + 4 | 1, emu.arm.UC_ARM_REG_R1: signal})
            seen(0)
        calls(t.on_signal, 1, 0x300)
        state[threadx.SYSTEM_STATE] = 1
        calls(t.on_signal, 2, 0x400)
        calls(t.on_send, 2, 0)
        state[threadx.SYSTEM_STATE] = 0
        calls(t.on_send, 1, 0)
        self.assertEqual(t.sent, {("q", 2, "interrupt", 0x400): 1, ("q", 1, "u", 0x300): 1})

    def code(self, *words, at=0x04000000):
        return [segments.Segment("kern", at, segments.PF_R | segments.PF_X, struct.pack(f"<{len(words)}I", *words))]

    def test_the_calls_of_a_function(self):
        """From Thumb and ARM code, straight and through a veneer."""
        at = 0x04000000
        parts = self.code(0xf80ef000,           # 00: bl 0x20
                          0xe806f000,           # 04: blx 0x14
                          0xeb000001,           # 08: bl 0x14
                          0xea000000,           # 0c: b 0x14
                          0,
                          tracks.VENEER, at + 0x20 | 1,     # 14: goes on to 0x20
                          0, 0x4770)
        self.assertEqual(messages.calls_of(parts, [at + 0x20]), {at, at + 4, at + 8, at + 0xc})
        self.assertEqual(messages.calls_of(parts, [at + 0x40]), set())
        self.assertEqual(messages.jumps(parts, messages.calls_of(parts, [at + 0x20])), {at + 0xc})

    def test_the_tables_of_handlers(self):
        at, a, b = 0x04000000, 0x08000101, 0x08000201
        nothing = min(messages.NO_HANDLER - {0}) | 1
        pairs = messages.table_handlers(self.code(0x5101, a, 0x5102, nothing, 0, 0), messages.Table(at, 3))
        self.assertEqual(pairs, {0x5101: [a & ~1], 0x5102: []})
        by_state = messages.table_handlers(self.code(0x1301, 0x1302, a, nothing, b, b), messages.Table(at, 2, at + 8, 2))
        self.assertEqual(by_state, {0x1301: [a & ~1, b & ~1], 0x1302: [b & ~1]})
        halves = messages.table_handlers(self.code(0x0c6b0c6a, a, b), messages.Table(at, 2, at + 4, width=2))
        self.assertEqual(halves, {0xc6a: [a & ~1], 0xc6b: [b & ~1]})
        in_a_row = messages.table_handlers(self.code(a, b), messages.Table(0xc01, 2, at))
        self.assertEqual(in_a_row, {0xc01: [a & ~1], 0xc02: [b & ~1]})

    def test_a_table_and_its_rows(self):
        with mock.patch.object(messages, "TABLES", {"q": messages.Table(0x04000000, 2)}), \
                mock.patch.object(messages, "BY_STATE", {}), \
                mock.patch.object(messages, "calls_of", lambda parts, functions: set(functions) & {messages.SIGNAL_SEND}), \
                mock.patch.object(messages, "UNUSED", set()):
            parts = self.code(0x5101, 0x08000101, 0x5102, 0x08000201)
            row = self.MESSAGE._replace(signal="5101", sent_at=f"0x{messages.SIGNAL_SEND:08x}", handler="0x08000100")
            queue = self.QUEUE._replace(created_at="")
            self.assertEqual(list(messages.problems_with_firmware([queue], [row], parts)), ["q 5102 has a handler, but no row"])
            other = row._replace(signal="5102")
            self.assertEqual(list(messages.problems_with_firmware([queue], [row, other], parts)),
                             ["q 5102: its handlers are 0x08000200"])
            silent = [m._replace(sender="-", sent_at="", handler=h) for m, h in ((row, "0x08000100"), (other, "0x08000200"))]
            self.assertEqual(list(messages.problems_with_firmware([queue], silent, parts)),
                             [f"0x{messages.SIGNAL_SEND:08x} sends, but no row has it"])
            self.assertEqual(list(messages.problems_with_firmware([self.QUEUE], [row, other._replace(handler="0x08000200")], parts)),
                             ["0x00000100 is in a row, but nothing there creates a queue"])


class Runtime(unittest.TestCase):
    """tools/runtime.py: what the compiler's runtime and the C library's
    helpers must do, run in a CPU; code of our own stands in for the dump."""
    BX_LR = 0xe12fff1e
    CODE = {0x100: [0xe0812190, 0xe1a00002, BX_LR],     # umull r2, r1, r0, r1; mov r0, r2
            0x200: [0xe0c12190, 0xe1a00002, BX_LR],     # smull r2, r1, r0, r1; mov r0, r2
            0x300: [0xeafffffe],                        # b .
            0x400: [0xe5100004, BX_LR]}                 # ldr r0, [r0, #-4]: 0 reads where nothing is

    def parts(self):
        code = bytearray(0x1000)
        for at, words in self.CODE.items():
            code[at:at + 4 * len(words)] = struct.pack(f"<{len(words)}I", *words)
        return [segments.Segment("ps", 0, segments.PF_R | segments.PF_X, bytes(code))]

    def test_behaviour(self):
        """A helper passes its own checks and fails another's."""
        cpu = runtime.CPU(self.parts())
        self.assertIsNone(runtime.behaves(cpu, 0x100, 0, "mul_u32_wide"))
        self.assertIsNone(runtime.behaves(cpu, 0x200, 0, "mul_s32_wide"))
        self.assertIn("instead of", runtime.behaves(cpu, 0x100, 0, "mul_s32_wide"))
        self.assertIn("instead of", runtime.behaves(cpu, 0x200, 0, "mul_u32_wide"))
        self.assertIn("did not return", runtime.behaves(cpu, 0x300, 0, "strlen"))
        self.assertIn("stopped", runtime.behaves(cpu, 0x400, 0, "__aeabi_uidivmod"))
        self.assertIsNone(runtime.behaves(cpu, 0x100, 0, "mul_u32_wide"))      # the same again

    def test_the_standard(self):
        """r4 to r11 and sp kept, the caller's state on return, nothing
        written but what may be."""
        self.CODE = {**self.CODE, 0x500: [0xe0812190, 0xe3a04000, 0xe1a00002, self.BX_LR],   # and mov r4, #0
                     0x600: [0xe0812190, 0xe1a00002, 0xe1a0f00e],                          # mov pc, lr: no Thumb
                     0x700: [0xe5800000, self.BX_LR],                                       # str r0, [r0]
                     0x800: [0xe28dd004, self.BX_LR],                                       # add sp, sp, #4
                     0x900: [0xe3a04000, 0xe3a00000, 0xe1a00000, 0xe1a00000],               # mov r4, #0, then on
                     0xa00: [0xe3a01000, 0xe580102c, 0xe3a00000, self.BX_LR]}              # str r1, [r0, #0x2c]
        cpu = runtime.CPU(self.parts())
        self.assertIn("r4 to r11", runtime.behaves(cpu, 0x500, 0, "mul_u32_wide"))
        self.assertIn("Thumb as the caller", runtime.behaves(cpu, 0x600, 0, "mul_u32_wide"))
        with self.assertRaisesRegex(runtime.Wrong, "stored"):
            cpu.call(0x700, 0, runtime.A)
        cpu.call(0x700, 0, runtime.A, writes=[(runtime.A, runtime.A + 4)])
        cpu.write(runtime.A, struct.pack("<I", runtime.A))
        with self.assertRaisesRegex(runtime.Wrong, "stored"):       # the same bytes again
            cpu.call(0x700, 0, runtime.A)
        with self.assertRaisesRegex(runtime.Wrong, "stored"):       # where lr is
            cpu.call(0x700, 0, runtime.RETURN + 0x80)
        cpu.call(0x500, 0, 3, 5, keeps=False)                       # r4 may change, but
        with self.assertRaisesRegex(runtime.Wrong, "Thumb"):        # not the caller's state
            cpu.call(0x600, 0, 3, 5, keeps=False, lr=runtime.RETURN | 1)
        with self.assertRaisesRegex(runtime.Wrong, "sp"):           # nor sp
            cpu.call(0x800, 0, keeps=False)
        # where it stops short of lr, keeps still holds; a fresh CPU, as a
        # stop inside code it has already run as one block isn't seen
        cpu = runtime.CPU(self.parts())
        cpu.call(0x900, 0, until=0x908, keeps=False)
        with self.assertRaisesRegex(runtime.Wrong, "r4 to r11"):
            cpu.call(0x900, 0, until=0x908)
        cpu.call(0x800, 0, until=0x804, keeps=False)
        with self.assertRaisesRegex(runtime.Wrong, "sp"):
            cpu.call(0x800, 0, until=0x804)
        with self.assertRaisesRegex(runtime.Wrong, "stored 4 bytes at 0x%x" % (runtime.A + runtime.CONTEXT)):
            runtime.jumps(cpu, 0xa00, 0, random.Random(1), longjmp=(0x700, 0))   # setjmp: its context only

    def test_check(self):
        rows = [ledger.Row("0x00000100", "arm", "mul_u32_wide", "runtime", "L2", "x"),
                ledger.Row("0x00000200", "arm", "mul_u32_wide_2", "runtime", "L2", "x"),
                ledger.Row("0x00000300", "arm", "strlen_boot1", "libc", "L2", "x"),
                ledger.Row("0x00000400", "arm", "anything", "libc", "L2", "x"),
                ledger.Row("0x00000500", "label", "a_place", "libc", "L1", ""),
                ledger.Row("0x00000600", "arm", "elsewhere", "boot", "L1", "")]
        found = runtime.check(self.parts(), rows)
        self.assertEqual([line.split(":")[0] for line in found],
                         ["0x00000200 mul_u32_wide_2", "0x00000300 strlen_boot1", "0x00000400 anything"])
        self.assertIn("no behaviour", found[2])

    def test_names(self):
        self.assertEqual([runtime.spec_of(n) for n in ("strlen", "strlen_boot1", "dcmp_flags_ftz_2", "strlen_3", "x_boot1")],
                         ["strlen", "strlen", "dcmp_flags_ftz", None, None])

    def test_streams(self):
        """The streams the decompressor is given decode as tools/flashmap.py
        reads the linker's compression."""
        import flashmap
        for seed in range(100):
            rnd = random.Random(seed)
            size = rnd.randrange(1, 3000)
            out, stream = runtime.compressed(rnd, size)
            self.assertEqual(flashmap.unpack(stream, 0, size), (out, len(stream)))

    @unittest.skipUnless((options.default_dump() / "unpacked").is_dir(), "no dump")
    def test_the_ledger(self):
        """Every helper of symbols/runtime.csv and symbols/libc.csv, from the
        dump, does what its name says."""
        self.assertEqual(runtime.check(runtime.main_parts(options.default_dump()), ledger.load()), [])


class NoReturn(TempDir):
    """symbols/noreturn.csv: the functions that don't return, which the build
    marks (tools/ledger.py, tools/tracks.py)."""
    ROWS = [ledger.Row("0x00000200", "thumb", "stop", "power", "L1", ""),
            ledger.Row("0x00000240", "arm", "", "unsorted", "L0", ""),
            ledger.Row("0x00000280", "label", "", "power", "L0", ""),
            ledger.Row("boot1:0x40000000", "arm", "halt", "boot", "L1", "")]

    def marks(self, text):
        (self.dir / ledger.NORETURN).write_text("address,evidence\n" + text)
        return ledger.load_noreturn(self.ROWS, self.dir)

    def test_the_file(self):
        self.assertEqual(ledger.load_noreturn(self.ROWS, self.dir), [])         # none
        self.assertEqual(self.marks("0x00000200,a loop\nboot1:0x40000000,a loop\n"),
                         [ledger.Mark("0x00000200", "a loop"), ledger.Mark("boot1:0x40000000", "a loop")])
        for text, why in [("0x00000280,a loop\n", "no function"), ("0x00000300,a loop\n", "no function"),
                          ("0x00000200,\n", "evidence"), ("0x00000240,x\n0x00000200,x\n", "sorted"),
                          ("0x00000200,x\n0x00000200,x\n", "twice"), ("0x00000200\n", "fields"),
                          ('0x00000200,"a\nloop"\n', "one line")]:
            with self.assertRaisesRegex(SystemExit, why):
                self.marks(text)
        ledger.load_noreturn(ledger.load())     # the committed one

    def test_no_module(self):
        """It is no module: read and fmt leave it alone."""
        (self.dir / "power.csv").write_text(Ledger.HEADER + "0x00000200,thumb,stop,power,L1,\n")
        (self.dir / ledger.NORETURN).write_text("address,evidence\n0x00000200,a loop\n")
        self.assertEqual([row for _, row in ledger.read(self.dir)[0]], [self.ROWS[0]])
        ledger.fmt(self.dir)
        self.assertTrue((self.dir / ledger.NORETURN).exists())

    def test_plan(self):
        program = segments.Program(ledger.MAIN, [segments.Segment("ps", 0, segments.PF_R | segments.PF_X, bytes(0x400))], [], [])
        marks = [ledger.Mark("0x00000200", "x"), ledger.Mark("0x00000240", "x"), ledger.Mark("boot1:0x40000000", "x")]
        lines = [line.split("\t") for line in tracks.plan(program, {ledger.MAIN: []}, Path("in"), self.ROWS, (), marks).splitlines()]
        self.assertEqual([line for line in lines if line[0] == "noreturn"],
                         [["noreturn", "0x200", "1"], ["noreturn", "0x240", "0"]])

    def test_returned(self):
        """A return is a run reaching where a marked function was entered from,
        with the sp it was entered with; a jump there with another sp isn't."""
        import returns
        events = [("at", 0x104, 0x800),                     # before any call
                  ("enter", 0x200, 0x105, 0x800),           # from Thumb 0x100
                  ("at", 0x104, 0x7f0),                     # another stack
                  ("enter", 0x300, 0x40, 0x900)]
        self.assertEqual(returns.returned(events), [])
        self.assertEqual(returns.returned(events + [("at", 0x104, 0x800), ("at", 0x104, 0x800), ("at", 0x40, 0x900)]),
                         [(0x200, 0x104), (0x300, 0x40)])
        tail = [("enter", 0x200, 0x105, 0x800), ("enter", 0x300, 0x105, 0x800), ("at", 0x104, 0x800)]
        self.assertEqual(returns.returned(tail), [(0x200, 0x104), (0x300, 0x104)])     # one goes on into the other

    def test_a_run_that_stops_early(self):
        """A run that fails, or a scenario that stops before it should, is no
        run without a return."""
        import returns
        name = next(iter(returns.regress.SCENARIOS))

        def machine(failed, stop):
            class Machine:
                uc = mock.Mock()

                def __init__(self, args):
                    self.failed, self.stop_reason = failed, stop

                def run(self):
                    pass
            return Machine
        expected = returns.regress.SCENARIOS[name].get("stop", "block budget")
        with mock.patch.object(returns.options, "parse_args", lambda argv: None):
            for failed, stop, why in [(True, expected, "failed"), (False, "a fault", "early")]:
                with mock.patch.object(returns.coverage, "Recorder", machine(failed, stop)), \
                        self.assertRaisesRegex(SystemExit, why):
                    returns.run(name, [0x200])
            with mock.patch.object(returns.coverage, "Recorder", machine(False, expected + " at 1 s")):
                self.assertEqual(returns.run(name, [0x200]), [])

    def test_no_module_of_that_name(self):
        """save() would write a module noreturn over the marks."""
        row = ledger.Row("0x00000200", "thumb", "stop", "noreturn", "L1", "")
        self.assertIn("don't return", " ".join(ledger.problems([("x", row)])))


class Bounds(TempDir):
    """symbols/bounds.csv: the tables whose bound the code near their call
    doesn't show, with the bound or the reason (tools/ledger.py)."""
    HEAD = "address,entries,reason,evidence\n"

    def bounds(self, text):
        (self.dir / ledger.BOUNDS).write_text(self.HEAD + text)
        return ledger.load_bounds(self.dir)

    def test_the_file(self):
        self.assertEqual(ledger.load_bounds(self.dir), {})          # none
        self.assertEqual(self.bounds("0x08000004,1,,a check\n0x08000010,,global,a word in RAM\n"),
                         {0x08000004: (1, None), 0x08000010: (None, "global")})
        for text, why in [("0x08000004,,,x\n", "either"), ("0x08000004,2,global,x\n", "either"),
                          ("0x08000004,0,,x\n", "either"), ("0x08000004,1025,,x\n", "either"), ("0x08000004,\u00b2,,x\n", "either"),
                          ("0x08000004,,Global x,x\n", "no word"), ("boot1:0x40000000,1,,x\n", "main program"),
                          ("0x8000004,1,,x\n", "main program"), ("0x08000004,1,,\n", "one line"),
                          ("0x08000010,1,,x\n0x08000004,1,,x\n", "sorted"), ("0x08000004,1,,x\n0x08000004,1,,x\n", "twice"),
                          ("0x08000004,1,x\n", "fields")]:
            with self.assertRaisesRegex(SystemExit, why):
                self.bounds(text)
        ledger.load_bounds()        # the committed one

    def test_no_module(self):
        """It is no module: read and fmt leave it alone, and no module takes its name."""
        (self.dir / "power.csv").write_text(Ledger.HEADER + "0x00000200,thumb,stop,power,L1,\n")
        (self.dir / ledger.BOUNDS).write_text(self.HEAD + "0x08000004,1,,x\n")
        self.assertEqual(len(ledger.read(self.dir)[0]), 1)
        ledger.fmt(self.dir)
        self.assertTrue((self.dir / ledger.BOUNDS).exists())
        self.assertIn("bounds of tables", " ".join(ledger.problems([("x", ledger.Row("0x00000200", "thumb", "a", "bounds", "L1", ""))])))


class ComputedCalls(unittest.TestCase):
    """tools/indirect.py: what the target of a computed call is made of."""
    CODE, RAM = 0x04000000, 0x04300000
    BLX_R3, BLX_R0, PUSH, POP = 0x4798, 0x4780, 0xb510, 0xbd10

    @staticmethod
    def literal(at, to):
        """ldr r3, [pc, #...]: the word at to."""
        return 0x4b00 | (to - ((at + 4) & ~3)) // 4

    def program(self, halves, words=(), arm=False):
        """A Thumb function at CODE, or an ARM one of words, and (image,
        code, bodies)."""
        data = bytearray(0x100)
        data[:(4 if arm else 2) * len(halves)] = struct.pack(f"<{len(halves)}{'I' if arm else 'H'}", *halves)
        for at, word in words:
            data[at - self.CODE:at - self.CODE + 4] = struct.pack("<I", word)
        parts = [segments.Segment("kern", self.CODE, segments.PF_R | segments.PF_X, bytes(data)),
                 segments.Segment("kern_data2", self.RAM, segments.PF_R | segments.PF_W, bytes(0x40))]
        image, code, at = gaps.Image(parts), {}, self.CODE
        while at < self.CODE + (4 if arm else 2) * len(halves):
            code[at] = image.decode(at, int(not arm)).size, int(not arm)
            at += code[at][0]
        return image, code, {self.CODE: [(self.CODE, at - 1)]}

    def site(self, halves, words=(), jumps=None, blx=(BLX_R3, BLX_R0), arm=False, calls=()):
        """The call at the blx, its values, kind and reason."""
        image, code, bodies = self.program(halves, words, arm)
        site = next(at for at in code if halves[(at - self.CODE) // (4 if arm else 2)] in blx)
        found = indirect.values(image, code, bodies, site, self.CODE, jumps, calls)
        one = indirect.one_of(found)
        return indirect.kind(found), indirect.root(one, image), indirect.describe(one)

    def test_field_of_a_parameter(self):
        self.assertEqual(self.site([self.PUSH, 0x6883, self.BLX_R3, self.POP]),     # ldr r3, [r0, #8]
                         ("field", ("parameter", None), "the word at an offset from r0 as the callers pass it"))

    def test_parameter(self):
        self.assertEqual(self.site([self.PUSH, 0x1c0b, self.BLX_R3, self.POP])[:2], ("parameter", ("parameter", None)))   # adds r3, r1, #0

    def test_global(self):
        """A pointer in RAM at a fixed address."""
        a = self.CODE + 0x20
        self.assertEqual(self.site([self.PUSH, self.literal(self.CODE + 2, a), 0x681b, self.BLX_R3, self.POP],
                                   [(a, self.RAM + 0x10)]),
                         ("global", ("global", self.RAM + 0x10), "the word at memory at a fixed address"))

    def test_constant(self):
        a = self.CODE + 0x20
        self.assertEqual(self.site([self.PUSH, self.literal(self.CODE + 2, a), self.BLX_R3, self.POP], [(a, self.CODE | 1)])[:2],
                         ("constant", ("constant", None)))

    def test_returned(self):
        """bl, then blx r0."""
        self.assertEqual(self.site([self.PUSH, *Gaps.bl(self.CODE + 2, self.CODE), self.BLX_R0, self.POP])[:2],
                         ("returned", ("returned", None)))

    def test_table_in_a_loop(self):
        """ldr r4, =table; loop: ldr r3, [r4]; adds r4, #4; blx r3; cmp r4, r5; bne loop"""
        a = self.CODE + 0x20
        kind, root, words = self.site([self.PUSH, 0x4c00 | (a - ((self.CODE + 2 + 4) & ~3)) // 4, 0x6823, 0x3404,
                                       self.BLX_R3, 0x42ac, 0xd1fa, self.POP], [(a, self.CODE + 0x40)])
        self.assertEqual((kind, root), ("table", ("table", self.CODE + 0x40)))
        self.assertIn("a step a loop advances it by", words)

    def test_a_list(self):
        """loop: ldr r3, [r4, #4]; blx r3; ldr r4, [r4]; cmp r4, #0; bne loop, from r0"""
        kind, root, words = self.site([self.PUSH, 0x1c04, 0x6863, self.BLX_R3, 0x6824, 0x2c00, 0xd1fa, self.POP])
        self.assertEqual((kind, root), ("field", ("parameter", None)))
        self.assertEqual(words, "the word at an offset from what a loop reaches from r0 as the callers pass it")

    def test_no_firmware_words(self):
        """A number the firmware holds is in no description, nor an address
        outside memory in the record: ldr r3, =word; ldr r3, [r0, r3]; blx r3."""
        a, word = self.CODE + 0x20, 0x41424344
        self.assertEqual(self.site([self.PUSH, self.literal(self.CODE + 2, a), 0x58c3, self.BLX_R3, self.POP], [(a, word)])[2],
                         "the word at an offset from r0 as the callers pass it")
        image, code, bodies = self.program([self.PUSH, self.literal(self.CODE + 2, a), 0x681b, self.BLX_R3, self.POP], [(a, word)])
        calls = {self.CODE + 6: (1, self.CODE)}
        self.assertIsNone(indirect.measure(image, calls, {}, code, bodies)[0].at)
        self.assertEqual(indirect.measure(image, calls, {}, code, bodies, memory=[(word - 4, 8)])[0].at, word)

    def test_after_a_computed_call(self):
        """mov lr, pc; bx r3 goes on after itself, and leaves r0 returned: blx r0."""
        self.assertEqual(self.site([self.PUSH, 0x46fe, 0x4718, self.BLX_R0, self.POP], calls={self.CODE + 4})[:2],
                         ("returned", ("returned", None)))

    def test_conditional(self):
        """mov r3, r0; movne r3, r1; blx r3: either, in ARM code."""
        self.assertEqual(self.site([0xe1a03000, 0x11a03001, 0xe12fff33], blx=(0xe12fff33,), arm=True)[:3],
                         ("parameter", ("parameter", None), "one of: r0 as the callers pass it; r1 as the callers pass it"))

    def test_scaled_index(self):
        """ldr r3, [r0, r1, lsl #2] and ldr r3, [pc, r1, lsl #2]; blx r3."""
        kind, _, words = self.site([0xe7903101, 0xe12fff33], blx=(0xe12fff33,), arm=True)
        self.assertEqual((kind, words), ("table", "the word at r0 as the callers pass it, indexed by r1 as the callers pass it times 4"))
        self.assertEqual(self.site([0xe79f3101, 0xe12fff33], blx=(0xe12fff33,), arm=True)[:2], ("table", ("table", self.CODE + 8)))

    def test_one_of_two_globals(self):
        """r3 = r0 ? =a : =b; ldr r3, [r3]; blx r3: a global either way."""
        a, b = self.CODE + 0x20, self.CODE + 0x24
        found = self.site([self.PUSH, 0x2800, self.literal(self.CODE + 4, a), 0xd000, self.literal(self.CODE + 8, b), 0x681b,
                           self.BLX_R3, self.POP], [(a, self.RAM + 0x10), (b, self.RAM + 0x20)])
        self.assertEqual(found[:2], ("global", ("global", None)))

    def test_one_of_two_tables(self):
        """r3 = r0 ? =a : =b; ldr r3, [r3, r1, lsl #2]; blx r3: a table either way, in ARM code."""
        a, b = self.CODE + 0x40, self.CODE + 0x44
        found = self.site([0xe3500000, 0xe59f3034, 0x1a000000, 0xe59f3030, 0xe7933101, 0xe12fff33],
                          [(a, self.CODE + 0x80), (b, self.CODE + 0x90)], blx=(0xe12fff33,), arm=True)
        self.assertEqual(found[:2], ("table", ("table", None)))

    def test_one_of_two_indexes(self):
        """ldr r3, =a; mov r1, #0; movne r1, #4; ldr r3, [r3, r1]; blx r3: two globals, in ARM code."""
        a = self.CODE + 0x40
        found = self.site([0xe59f3038, 0xe3500000, 0xe3a01000, 0x13a01004, 0xe7933001, 0xe12fff33],
                          [(a, self.RAM + 0x10)], blx=(0xe12fff33,), arm=True)
        self.assertEqual(found[:2], ("global", ("global", None)))
        found = self.site([0xe59f3038, 0xe3500000, 0xe3a01000, 0x13a01001, 0xe7933101, 0xe12fff33],
                          [(a, self.RAM + 0x10)], blx=(0xe12fff33,), arm=True)      # 0 or 1, lsl #2
        self.assertEqual(found[:2], ("global", ("global", None)))

    def test_on_the_same_condition(self):
        """cmp r0, #0; movne r4, r1; blxne r4: only r1, unless the flags change between."""
        self.assertEqual(self.site([0xe3500000, 0x11a04001, 0x112fff34], blx=(0x112fff34,), arm=True)[:3],
                         ("parameter", ("parameter", None), "r1 as the callers pass it"))
        for between in (0xe3510000, 0xe128f002):      # cmp r1, #0; msr cpsr_f, r2
            self.assertEqual(self.site([0xe3500000, 0x11a04001, between, 0x112fff34], blx=(0x112fff34,), arm=True)[0],
                             "mixed")

    def test_a_loop_that_leaves_it(self):
        """adds r4, r0, #0; loop: adds r4, #0; blx r4; cmp r4, r5; bne loop."""
        self.assertEqual(self.site([self.PUSH, 0x1c04, 0x3400, 0x47a0, 0x42ac, 0xd1fb, self.POP], blx=(0x47a0,))[:2],
                         ("parameter", ("parameter", None)))

    def test_partly_constant(self):
        """adds r3, r0, #0; cmp r1, #0; beq; ldr r3, =function; blx r3: the constant way is open."""
        a = self.CODE + 0x20
        self.assertEqual(self.site([self.PUSH, 0x1c03, 0x2900, 0xd000, self.literal(self.CODE + 8, a), self.BLX_R3, self.POP],
                                   [(a, self.CODE | 1)])[:2], ("mixed", ("constant", None)))

    def test_targets_from_the_code(self):
        """A constant, or a word in code nothing writes, is where the call
        goes on that way: blx takes Thumb from its low bit."""
        a, b, f = self.CODE + 0x20, self.CODE + 0x24, self.CODE + 0x40
        constant = [self.PUSH, self.literal(self.CODE + 2, a), self.BLX_R3, self.POP]
        word = [self.PUSH, self.literal(self.CODE + 2, b), 0x681b, self.BLX_R3, self.POP]       # ldr r3, [r3]
        for halves, words, site, expected in [
                (constant, [(a, f | 1)], self.CODE + 4, [(self.CODE + 4, 1, f, 1)]),
                (word, [(b, a), (a, f | 1)], self.CODE + 6, [(self.CODE + 6, 1, f, 1)]),
                (word, [(b, self.RAM)], self.CODE + 6, []),                  # memory that is written
                (constant, [(a, f + 2)], self.CODE + 4, [])]:                 # ARM, but not at a word
            image, code, bodies = self.program([*halves, *[0] * 28, self.PUSH, self.POP], words)
            calls = {site: (1, self.CODE)}
            self.assertEqual(indirect.from_the_code(image, calls, {}, code, bodies), expected)
        image, code, bodies = self.program([*constant, *[0] * 28, self.PUSH, self.POP], [(a, f | 1)])
        calls = {self.CODE + 4: (1, self.CODE)}
        self.assertEqual(indirect.from_the_code(image, calls, {}, code, bodies, fits=lambda *_: False), [])
        self.assertEqual(indirect.from_the_code(image, calls, {self.CODE + 4: [(f, 1, 1)]}, code, bodies), [])
        self.assertEqual(indirect.from_the_code(image, {self.CODE + 4: (1, None)}, {}, code, bodies), [])

    def test_targets_of_a_table(self):
        """cmp r0, #2; bhs out; lsls r1, r0, #2; ldr r3, =table; ldr r3, [r3,
        r1]; blx r3: both entries, and none on a signed bound, on a way that
        passes no bound, or with an entry that is no code."""
        t, f, g, h = self.CODE + 0x30, self.CODE + 0x40, self.CODE + 0x44, self.CODE + 0x48
        functions = [(x, self.PUSH | self.POP << 16) for x in (f, g, h)]

        def targets(halves, table, blx, at=t):
            image, code, bodies = self.program([*halves, *[0] * 4], [(self.CODE + 0x20, at), *functions,
                                                                     *((at + 4 * i, w) for i, w in enumerate(table))])
            return indirect.from_the_code(image, {self.CODE + blx: (1, self.CODE)}, {}, code, bodies)
        guarded = [self.PUSH, 0x2802, 0xd203, 0x0081, self.literal(self.CODE + 8, self.CODE + 0x20), 0x585b,
                   self.BLX_R3, self.POP]
        both = [(self.CODE + 12, 1, f, 1), (self.CODE + 12, 1, g, 1)]
        self.assertEqual(targets(guarded, [f | 1, g | 1], 12), both)
        self.assertEqual(targets(guarded, [f | 1, 0], 12), both[:1])              # 0 is no target
        self.assertEqual(targets(guarded, [f | 1, self.RAM], 12), [])             # nor what may be written
        self.assertEqual(targets([*guarded[:2], 0xda03, *guarded[3:]], [f | 1, g | 1], 12), [])    # bge
        self.assertEqual(targets([self.PUSH, 0x2801, 0xd803, *guarded[3:]], [f | 1, g | 1], 12), both)   # cmp r0, #1; bhi
        minus_one = [self.PUSH, 0x1e42, 0x2a02, 0xd203, 0x0081, self.literal(self.CODE + 10, self.CODE + 0x20), 0x585b,
                     self.BLX_R3, self.POP]                     # subs r2, r0, #1; cmp r2, #2: entries 1 and 2
        self.assertEqual(targets(minus_one, [h | 1, f | 1, g | 1], 14), [(self.CODE + 14, 1, f, 1), (self.CODE + 14, 1, g, 1)])
        around = [self.PUSH, 0x2900, 0xd001, 0x2802, 0xd203, 0x0081, self.literal(self.CODE + 12, self.CODE + 0x20),
                  0x585b, self.BLX_R3, self.POP]               # cmp r1, #0; beq past the bound
        self.assertEqual(targets(around, [f | 1, g | 1], 16), [])
        into = [self.PUSH, 0x2900, 0xd000, 0x2802, 0xd203, *around[5:]]      # beq to the bhs: other flags
        self.assertEqual(targets(into, [f | 1, g | 1], 16), [])
        lit = self.literal(self.CODE + 12, self.CODE + 0x20)
        for again, expected in [(0x9801, []), (0x0000, [(self.CODE + 16, 1, f, 1), (self.CODE + 16, 1, g, 1)])]:
            stack = [self.PUSH, 0x9800, 0x2802, 0xd204, again, 0x0081, lit, 0x585b, self.BLX_R3, self.POP]
            self.assertEqual(targets(stack, [f | 1, g | 1], 16), expected)      # ldr r0, [sp]; then [sp, #4], or movs r0, r0
        both_minus_one = [self.PUSH, 0x1e42, 0x2a02, 0xd203, 0x0091, self.literal(self.CODE + 10, self.CODE + 0x20), 0x585b,
                          self.BLX_R3, self.POP]                # subs r2, r0, #1; cmp r2, #2; lsls r1, r2, #2
        self.assertEqual(targets(both_minus_one, [f | 1, g | 1, h | 1], 14), [(self.CODE + 14, 1, f, 1), (self.CODE + 14, 1, g, 1)])
        self.assertEqual(targets(guarded, [f | 1, g | 1], 12, at=t + 1), [])          # entries not at words
        loop = [self.PUSH, 0x9800, 0x2900, 0xd003, 0x0082, self.literal(self.CODE + 10, self.CODE + 0x20), 0x589b,
                0xe7f8, 0x2802, 0xd200, self.BLX_R3, self.POP]
        self.assertEqual(targets(loop, [f | 1, g | 1], 20), [])     # the table read, then ldr r0, [sp] again
        two = [self.PUSH, 0x2803, 0xd205, 0x2802, 0xd203, 0x0081, lit, 0x585b, self.BLX_R3, self.POP]
        self.assertEqual(targets(two, [f | 1, g | 1, self.RAM], 16), [(self.CODE + 16, 1, f, 1), (self.CODE + 16, 1, g, 1)])

    def test_a_bound_from_symbols(self):
        """lsls r1, r0, #2; ldr r3, =table; ldr r3, [r3, r1]; blx r3, with no
        bound in the code: symbols/bounds.csv gives the first entries, or a
        reason, of an open table call only; a line of no computed call, or a
        reason no open table call takes, stops the count."""
        t, f, g = self.CODE + 0x30, self.CODE + 0x40, self.CODE + 0x44
        image, code, bodies = self.program(
            [self.PUSH, 0x0081, self.literal(self.CODE + 4, self.CODE + 0x20), 0x585b, self.BLX_R3, self.POP, *[0] * 4],
            [(self.CODE + 0x20, t), (f, self.PUSH | self.POP << 16), (g, self.PUSH | self.POP << 16), (t, f | 1), (t + 4, g | 1)])
        site = self.CODE + 8
        calls = {site: (1, self.CODE)}
        self.assertEqual(indirect.from_the_code(image, calls, {}, code, bodies), [])
        self.assertEqual(indirect.from_the_code(image, calls, {}, code, bodies, bounded={site: 1}), [(site, 1, f, 1)])
        self.assertEqual(indirect.from_the_code(image, calls, {}, code, bodies, bounded={site: 2}),
                         [(site, 1, f, 1), (site, 1, g, 1)])
        self.assertEqual(indirect.measure(image, calls, {}, code, bodies)[0][4:6], ("open", "table"))
        self.assertEqual(indirect.measure(image, calls, {}, code, bodies, hand={site: (None, "parameter")})[0][4:6],
                         ("reason", "parameter"))
        self.assertEqual(indirect.measure(image, calls, {site: [(f, 1, 1)]}, code, bodies, hand={site: (1, None)})[0][4],
                         "targets")
        with self.assertRaisesRegex(SystemExit, "bounds.csv"):      # a target from elsewhere, not the bound's
            indirect.measure(image, calls, {site: [(g, 1, 1)]}, code, bodies, hand={site: (1, None)})
        for hand in ({site + 2: (None, "parameter")}, {site: (None, "table")}, {site: (None, "loose")}, {site + 2: (1, None)},
                     {site: (1, None)}):
            with self.assertRaisesRegex(SystemExit, "bounds.csv"):      # the last: a bound, and no target
                indirect.measure(image, calls, {}, code, bodies, hand=hand)
        image, code, bodies = self.program([self.PUSH, 0x6883, self.BLX_R3, self.POP])      # ldr r3, [r0, #8]: no table
        for hand in ({self.CODE + 4: (None, "parameter")}, {self.CODE + 4: (1, None)}):
            with self.assertRaisesRegex(SystemExit, "bounds.csv"):
                indirect.measure(image, {self.CODE + 4: (1, self.CODE)}, {self.CODE + 4: [(f, 1, 1)]}, code, bodies, hand=hand)
        image, code, bodies = self.program(      # cmp r0, #2; bhs: the bound of the code comes first
            [self.PUSH, 0x2802, 0xd203, 0x0081, self.literal(self.CODE + 8, self.CODE + 0x20), 0x585b, self.BLX_R3, self.POP,
             *[0] * 4], [(self.CODE + 0x20, t), (f, self.PUSH | self.POP << 16), (g, self.PUSH | self.POP << 16),
                         (t, f | 1), (t + 4, g | 1)])
        self.assertEqual(indirect.from_the_code(image, {self.CODE + 12: (1, self.CODE)}, {}, code, bodies,
                                                bounded={self.CODE + 12: 1}), [(self.CODE + 12, 1, f, 1), (self.CODE + 12, 1, g, 1)])
        with self.assertRaisesRegex(SystemExit, "bounds.csv"):      # so a line there is stale
            indirect.measure(image, {self.CODE + 12: (1, self.CODE)}, {self.CODE + 12: [(f, 1, 1), (g, 1, 1)]}, code, bodies,
                             hand={self.CODE + 12: (1, None)})

    def test_a_table_read_apart_from_its_bound(self):
        """A table read with an offset made before the bound, or by a load
        the bound does not guard, gives no target; a bound of 0x80000000 is
        a number without sign."""
        t, f, g = self.CODE + 0x60, self.CODE + 0x80, self.CODE + 0x84
        words = [(self.CODE + 0x50, t), (t, f | 1), (t + 4, g | 1), (t + 8, self.RAM),
                 (f, self.PUSH | self.POP << 16), (g, self.PUSH | self.POP << 16)]

        def targets(halves, site, arm=False):
            image, code, bodies = self.program(halves, words, arm)
            return indirect.from_the_code(image, {self.CODE + site: (int(not arm), self.CODE)}, {}, code, bodies)
        saved = [self.PUSH, 0x9800, 0x2802, 0xd302, 0x0081, 0xe7fa, self.POP, self.literal(self.CODE + 14, self.CODE + 0x50),
                 0x585b, self.BLX_R3, self.POP]         # ldr r0, [sp]; cmp r0, #2; blo read; lsls r1, r0, #2; b back
        self.assertEqual(targets(saved, 18), [])
        post = [0xe3510000, 0x0a000006, 0xe3500002, 0x2a000003, 0xe59f2038, 0xe0822100, 0xe5923000, 0xe12fff33,
                0xe12fff1e, 0xe59f2024, 0xe0822100, 0xe4923004, 0xeafffff9]     # beq to ldr r3, [r2], #4 past the bound
        self.assertEqual(targets(post, 0x1c, arm=True), [])
        wide = [0xe3500102, 0x2a000004, 0xe3500002, 0x2a000002, 0xe59f3038, 0xe7933100, 0xe12fff33, 0xe12fff1e]
        self.assertEqual(targets(wide, 0x18, arm=True), [(self.CODE + 0x18, 0, f, 1), (self.CODE + 0x18, 0, g, 1)])
        again = [0xe59f3048, 0xe1510001, 0xe59d0000, 0x20832100, 0xe3500002, 0x2a000003, 0xe5924000, 0xe12fff34,
                 0xe12fff1e, 0xe1a00000, 0xe3a05000, 0xe3550001, 0xeafffff4]   # addhs r2, r3, r0, lsl #2 before the bound
        self.assertEqual(targets(again, 0x1c, arm=True), [])
        before = [self.PUSH, 0x0081, self.literal(self.CODE + 4, self.CODE + 0x50), 0x585b, 0x2802, 0xd200, self.BLX_R3,
                  self.BLX_R3, self.POP]                # the table read before cmp r0, #2; bhs to the second blx r3
        self.assertEqual(targets(before, 14), [])

    def test_a_step_back(self):
        """ldr r1, [r0], #-4 leaves r0 4 lower."""
        image, code, bodies = self.program([0xe4101004, 0xe5903000, 0xe12fff33], arm=True)
        self.assertEqual(indirect.values(image, code, bodies, self.CODE + 8, self.CODE),
                         {indirect.Value("load", indirect.plus(indirect.Value("param", 0), indirect.const(-4)), 4)})

    def test_a_table_at_the_start_of_its_segment(self):
        """subs r1, r0, #1; cmp r1, #2; bhs; ldr r3, =table - 4; ldr r3, [r3,
        r0 lsl 2]: entries 1 and 2 of table - 4, though entry 0 lies outside."""
        user, f, g = 0x08000000, self.CODE + 0x40, self.CODE + 0x44
        halves = [self.PUSH, 0x1e41, 0x2902, 0xd203, 0x0082, self.literal(self.CODE + 10, self.CODE + 0x20), 0x589b,
                  self.BLX_R3, self.POP]
        data = bytearray(0x100)
        data[:2 * len(halves)] = struct.pack(f"<{len(halves)}H", *halves)
        for at, word in [(self.CODE + 0x20, user - 4), (f, self.PUSH | self.POP << 16), (g, self.PUSH | self.POP << 16)]:
            data[at - self.CODE:at - self.CODE + 4] = struct.pack("<I", word)
        image = gaps.Image([segments.Segment("kern", self.CODE, segments.PF_R | segments.PF_X, bytes(data)),
                            segments.Segment("user", user, segments.PF_R | segments.PF_X, struct.pack("<2I", f | 1, g | 1))])
        code = {self.CODE + 2 * i: (2, 1) for i in range(len(halves))}
        self.assertEqual(indirect.from_the_code(image, {self.CODE + 14: (1, self.CODE)}, {}, code,
                                                {self.CODE: [(self.CODE, self.CODE + 17)]}),
                         [(self.CODE + 14, 1, f, 1), (self.CODE + 14, 1, g, 1)])

    def test_a_step_by_a_register(self):
        """ldr r3, [r0], r1 moves r0 on by r1, which is not known."""
        self.assertIn("a step by a register", self.site([0xe6903001, 0xe5903000, 0xe12fff33], blx=(0xe12fff33,), arm=True)[2])

    def test_targets_on_the_call_s_condition(self):
        """ldr r3, =a; cmp r0, #0; ldreq r3, =b; blxne r3: only a, in ARM code;
        mov pc, r3 in Thumb goes to the even address."""
        a, b, f, g = self.CODE + 0x40, self.CODE + 0x44, self.CODE + 0x80, self.CODE + 0x90
        image, code, bodies = self.program([0xe59f3038, 0xe3500000, 0x059f3034, 0x112fff33], [(a, f | 1), (b, g | 1)], arm=True)
        self.assertEqual(indirect.from_the_code(image, {self.CODE + 12: (0, self.CODE)}, {}, code, bodies),
                         [(self.CODE + 12, 0, f, 1)])
        image, code, bodies = self.program([0xe59f3038, 0xe59f4038, 0xe1500000, 0x01b03004, 0x112fff33],
                                           [(a, f | 1), (b, g | 1)], arm=True)      # ldr r4, =g; cmp r0, r0; movseq r3, r4
        self.assertEqual(indirect.from_the_code(image, {self.CODE + 16: (0, self.CODE)}, {}, code, bodies),
                         [(self.CODE + 16, 0, f, 1), (self.CODE + 16, 0, g, 1)])
        c = self.CODE + 0x20
        image, code, bodies = self.program([self.PUSH, self.literal(self.CODE + 2, c), 0x46fe, 0x469f, self.POP,
                                            *[0] * 59, self.PUSH, self.POP], [(c, f | 1)])
        self.assertEqual(indirect.from_the_code(image, {self.CODE + 6: (1, self.CODE)}, {}, code, bodies),
                         [(self.CODE + 6, 1, f, 1)])

    def test_a_literal_that_may_be_written(self):
        """A literal in memory that is written is a load, and no target."""
        parts = [segments.Segment("kern", self.CODE, segments.PF_R | segments.PF_X,
                                  struct.pack("<4H", self.PUSH, 0x4b01, self.BLX_R3, self.POP)),     # the word at +8
                 segments.Segment("kern_data2", self.CODE + 8, segments.PF_R | segments.PF_W, struct.pack("<I", self.CODE | 0x41))]
        image = gaps.Image(parts)
        code = {self.CODE + at: (2, 1) for at in range(0, 8, 2)}
        bodies = {self.CODE: [(self.CODE, self.CODE + 7)]}
        found = indirect.values(image, code, bodies, self.CODE + 4, self.CODE)
        self.assertEqual(indirect.root(indirect.one_of(found), image), ("global", self.CODE + 8))
        self.assertEqual(indirect.from_the_code(image, {self.CODE + 4: (1, self.CODE)}, {}, code, bodies), [])

    def test_where_a_target_fits(self):
        """Not over data with any byte of its instruction, nor where two
        calls want code of both modes."""
        a, b, f, g = self.CODE + 0x20, self.CODE + 0x24, self.CODE + 0x40, self.CODE + 0x48
        halves = [self.PUSH, self.literal(self.CODE + 2, a), self.BLX_R3, self.literal(self.CODE + 6, b), self.BLX_R3,
                  self.POP, *[0] * 26, *Gaps.bl(f, f), self.POP, 0, self.PUSH, self.POP]
        answers = []

        def run(script, *args, answer):
            answer.write_text(answers[-1])

        def targets(words, sites, listing):
            image, code, _ = self.program(halves, words)
            answers.append(f"body\t{self.CODE:08x}\t{self.CODE:08x}\t{self.CODE + 11:08x}\n" +
                           "".join(f"call\t{site:08x}\t1\t{self.CODE:08x}\n" for site in sites) +
                           "".join(f"code\t{at:08x}\t{size}\t{thumb}\n" for at, (size, thumb) in code.items() if at < a))
            with tempfile.TemporaryDirectory() as tmp:
                return tracks.code_targets(Steps(run), segments.Program(ledger.MAIN, image.parts, [], []), Path(tmp) / "c", listing)
        empty = gaps.Listing({}, {}, set())
        self.assertEqual(targets([(a, f | 1), (b, g)], [self.CODE + 4], empty), [(self.CODE + 4, 1, f, 1)])
        self.assertEqual(targets([(a, f | 1), (b, g)], [self.CODE + 4], gaps.Listing({}, {f + 2: 4}, set())), [])   # data in the bl
        self.assertEqual(targets([(a, g | 1), (b, g)], [self.CODE + 4, self.CODE + 8], empty), [])          # Thumb and ARM there
        self.assertEqual(targets([(a, g | 1), (b, g | 1)], [self.CODE + 4, self.CODE + 8], empty),
                         [(self.CODE + 4, 1, g, 1), (self.CODE + 8, 1, g, 1)])
        self.assertEqual(targets([(a, g + 2 | 1), (b, g)], [self.CODE + 4, self.CODE + 8], empty), [])     # over each other

    def test_a_target_at_a_push_in_another_function(self):
        """Code the listing gives another function is where one may start
        when it pushes lr and nothing runs into it, as after pop {r4, pc}.
        movs r0, r0 or beq before it runs into it; movs r0, r0 there is no
        push."""
        a, f = self.CODE + 0x20, self.CODE + 0x40
        g = f + 4

        def targets(before, at_g):
            halves = [self.PUSH, self.literal(self.CODE + 2, a), self.BLX_R3, self.POP, *[0] * 28, self.PUSH, before,
                      at_g, self.POP]
            image, code, _ = self.program(halves, [(a, g | 1)])
            stats = (f"body\t{self.CODE:08x}\t{self.CODE:08x}\t{self.CODE + 7:08x}\n"
                     f"call\t{self.CODE + 4:08x}\t1\t{self.CODE:08x}\n" +
                     "".join(f"code\t{at:08x}\t{size}\t{thumb}\n" for at, (size, thumb) in code.items() if at < a))
            listing = gaps.Listing({at: v for at, v in code.items() if at >= f}, {}, {f})

            def run(script, *args, answer):
                answer.write_text(stats)
            with tempfile.TemporaryDirectory() as tmp:
                return tracks.code_targets(Steps(run), segments.Program(ledger.MAIN, image.parts, [], []), Path(tmp) / "c",
                                           listing)
        self.assertEqual(targets(self.POP, self.PUSH), [(self.CODE + 4, 1, g, 1)])
        self.assertEqual(targets(0, self.PUSH), [])
        self.assertEqual(targets(self.POP, 0), [])
        self.assertEqual(targets(0xd000, self.PUSH), [])        # beq: runs into it when not taken

    def test_grow_with_targets_from_the_code(self):
        """tools/tracks.py gives the main program the targets its code holds,
        once, and asks again until there are no more."""
        a, f = self.CODE + 0x20, self.CODE + 0x40
        image, code, _ = self.program([self.PUSH, self.literal(self.CODE + 2, a), self.BLX_R3, self.POP, *[0] * 28,
                                       self.PUSH, self.POP], [(a, f | 1)])
        program = segments.Program(ledger.MAIN, image.parts, [], [])
        listing = "".join(f"code\t{at:08x}\t{size}\t{thumb}\t1\n" for at, (size, thumb) in code.items() if at < a)
        listing += f"function\t{self.CODE:08x}\n"
        plans = []

        def run(script, *args, answer):
            if script == "Stats.java":
                answer.write_text(f"body\t{self.CODE:08x}\t{self.CODE:08x}\t{self.CODE + 7:08x}\n"
                                  f"call\t{self.CODE + 4:08x}\t1\t{self.CODE:08x}\n" +
                                  "".join(f"code\t{at:08x}\t{size}\t{thumb}\n" for at, (size, thumb) in code.items() if at < a))
                return
            plans.append(Path(args[0]).read_text())
            answer.write_text(listing)

        with tempfile.TemporaryDirectory() as tmp:
            tracks.grow(Steps(run), program, Path(tmp))
        self.assertEqual([plan for plan in plans if "target" in plan], [f"target\t{self.CODE + 4:#x}\t1\t{f:#x}\t1\n"])
        self.assertEqual(plans[-1], "")         # the data: none here

    def test_cases_of_a_switch(self):
        """Code that only a jump reaches is reached through it."""
        halves = [self.PUSH, 0xe001, 0x6883, self.BLX_R3, self.POP]     # b over the case: ldr r3, [r0, #8]; blx r3
        self.assertEqual(self.site(halves)[1], (None, None))
        self.assertEqual(self.site(halves, jumps={self.CODE + 2: [self.CODE + 4]})[:2], ("field", ("parameter", None)))

    def test_in_no_function(self):
        image, code, bodies = self.program([self.BLX_R3])
        self.assertEqual(indirect.kind(indirect.values(image, code, bodies, self.CODE, None)), "loose")

    def reason(self, halves, words=(), arm=False, blx=(BLX_R3,)):
        """(kind, status, reason) of the call at the blx."""
        image, code, bodies = self.program(halves, words, arm)
        site = next(at for at in code if halves[(at - self.CODE) // (4 if arm else 2)] in blx)
        call, = indirect.measure(image, {site: (int(not arm), self.CODE)}, {}, code, bodies)
        return call.kind, call.status, call.reason

    def test_a_register_its_callers_leave(self):
        self.assertEqual(self.reason([self.PUSH, 0x47a0, self.POP], blx=(0x47a0,))[1:], ("reason", "caller"))   # blx r4

    def test_what_a_call_leaves(self):
        self.assertEqual(self.reason([self.PUSH, *Gaps.bl(self.CODE + 2, self.CODE), 0x4788, self.POP], blx=(0x4788,))[1:],
                         ("reason", "returned"))     # bl; blx r1

    def test_a_value_of_several_parts(self):
        """One part from outside the function makes the value so."""
        self.assertEqual(self.reason([self.PUSH, 0x1a43, self.BLX_R3, self.POP])[1:], ("reason", "parameter"))   # subs r3, r0, r1
        self.assertEqual(self.reason([self.PUSH, 0x9a00, 0x5883, self.BLX_R3, self.POP])[1:],
                         ("reason", "combined"))     # ldr r2, [sp]; ldr r3, [r0, r2]

    def test_a_table_in_code(self):
        """A table in code is no reason, bounded or not: its entries can be
        read."""
        words = [(self.CODE + 0x20, self.CODE + 0x30)]
        read = [0x0081, self.literal(self.CODE + 8, self.CODE + 0x20), 0x585b, self.BLX_R3, self.POP]
        self.assertEqual(self.reason([self.PUSH, 0x0081, self.literal(self.CODE + 4, self.CODE + 0x20), 0x585b, self.BLX_R3,
                                      self.POP], words), ("table", "open", "table"))
        self.assertEqual(self.reason([self.PUSH, 0x2802, 0xd203, *read], words), ("table", "open", "table"))  # bhs

    def test_a_table_of_two_indexes(self):
        """lsls r2, r0, #3; lsls r1, r1, #2; adds r2, r2, r1; ldr r3, =table; ldr r3, [r3, r2]"""
        self.assertEqual(self.reason([self.PUSH, 0x00c2, 0x0089, 0x1852, self.literal(self.CODE + 8, self.CODE + 0x20), 0x589b,
                                      self.BLX_R3, self.POP], [(self.CODE + 0x20, self.CODE + 0x30)])[1:], ("open", "table"))

    def test_a_branch_says_which_way(self):
        """ldr r3, [r0]; cmp r1, #0; movne r3, #0x20; bxne lr; blx r3: only
        the field. mov r3, #0x40; tst r1, r2; ldrne r3, [r0, #4]; cmpne r3,
        #0; beq past; blx r3: the cmpne ran, so the ldrne did."""
        self.assertEqual(self.reason([0xe5903000, 0xe3510000, 0x13a03020, 0x112fff1e, 0xe12fff33], arm=True,
                                     blx=(0xe12fff33,))[0], "field")
        self.assertEqual(self.reason([0xe3a03040, 0xe1110002, 0x15903004, 0x13530000, 0x0a000000, 0xe12fff33, 0xe12fff1e],
                                     arm=True, blx=(0xe12fff33,))[0], "field")

    def test_an_address_the_code_makes(self):
        """The word at a word of code plus 8, outside the image: memory that
        is written at run time."""
        a = self.CODE + 0x20
        self.assertEqual(self.site([self.PUSH, self.literal(self.CODE + 2, a), 0x681b, 0x689b, self.BLX_R3, self.POP],
                                   [(a, a + 4), (a + 4, 0x30000000)])[1], ("global", 0x30000008))

    def test_a_table_on_one_way(self):
        """r3 as the callers pass it, or from a table: open, as the table may
        be read."""
        self.assertEqual(self.reason([self.PUSH, 0x2a00, 0xd004, 0x2802, 0xd203, 0x0081,
                                      self.literal(self.CODE + 12, self.CODE + 0x20), 0x585b, self.BLX_R3, self.POP],
                                     [(self.CODE + 0x20, self.CODE + 0x30)])[1:], ("open", "table"))

    def test_a_jump_to_what_follows(self):
        """bxne r2 that a switch takes to the next instruction says nothing
        of the flags there: movne r3, #0x20 may reach the call."""
        self.assertEqual(self.site([0xe5903000, 0xe3510000, 0x13a03020, 0x112fff12, 0xe12fff33], arm=True, blx=(0xe12fff33,),
                                   jumps={self.CODE + 0xc: [self.CODE + 0x10]})[0], "mixed")

    def test_numbers_of_the_code(self):
        """A word of code shifted is an address in code; a parameter times 0
        is no parameter; r12 after a call is nobody's."""
        a = self.CODE + 0x20
        self.assertEqual(self.site([self.PUSH, self.literal(self.CODE + 2, a), 0x681b, 0x009b, 0x681b, self.BLX_R3, self.POP],
                                   [(a, a + 4), (a + 4, (self.CODE + 0x28) >> 2)])[1], ("rom", self.CODE + 0x28))
        self.assertEqual(self.site([self.PUSH, 0x2300, 0x4343, self.BLX_R3, self.POP])[1][0], "constant")    # movs r3, #0; muls r3, r0
        self.assertEqual(self.reason([self.PUSH, *Gaps.bl(self.CODE + 2, self.CODE), 0x47e0, self.POP], blx=(0x47e0,))[1:],
                         ("open", "unknown"))        # blx ip

    def test_nested_tables(self):
        """A table whose entry gives the address of the word called, also at
        an offset: open. One whose entry is only the index into memory that
        is written: that memory is where the target begins."""
        words = [(self.CODE + 0x20, self.CODE + 0x30)]
        for ldr in (0x681b, 0x685b):        # ldr r3, [r3]; ldr r3, [r3, #4]
            self.assertEqual(self.reason([self.PUSH, 0x0081, self.literal(self.CODE + 4, self.CODE + 0x20), 0x585b,
                                          ldr, self.BLX_R3, self.POP], words)[1:], ("open", "table"))
        self.assertEqual(self.reason([self.PUSH, 0x0081, self.literal(self.CODE + 4, self.CODE + 0x24), 0x585a,
                                      0x0092, self.literal(self.CODE + 10, self.CODE + 0x28), 0x589b, self.BLX_R3, self.POP],
                                     [(self.CODE + 0x24, self.CODE + 0x30), (self.CODE + 0x28, self.RAM)])[1:],
                         ("reason", "global"))
        self.assertEqual(self.reason([self.PUSH, 0x0081, self.literal(self.CODE + 4, self.CODE + 0x24), 0x585a,
                                      self.literal(self.CODE + 8, self.CODE + 0x28), 0x589b, self.BLX_R3, self.POP],
                                     [(self.CODE + 0x24, self.CODE + 0x30), (self.CODE + 0x28, self.RAM)])[1:],
                         ("reason", "global"))       # the entry an offset in bytes
        self.assertEqual(self.reason([self.PUSH, 0x0081, self.literal(self.CODE + 4, self.CODE + 0x24), 0x585a,
                                      self.literal(self.CODE + 8, self.CODE + 0x28), 0x589b, self.BLX_R3, self.POP],
                                     [(self.CODE + 0x24, self.CODE + 0x30), (self.CODE + 0x28, 0x10000000)])[1:],
                         ("open", "table"))          # the flash, as the bus shows it again: nothing writes it

    def test_a_switch_keeps_r0_to_r2(self):
        """movs r3, #0; bl to the switch helper, whose case is next; blx r0:
        the helper writes only r3, r12 and lr, so r0 is the callers'. blx
        r3 there: what the helper left."""
        halves = [self.PUSH, 0x2300, *Gaps.bl(self.CODE + 4, self.CODE + 0x40), self.BLX_R0, self.POP]
        jumps = {self.CODE + 4: [self.CODE + 8]}
        self.assertEqual(self.site(halves, jumps=jumps)[:2], ("parameter", ("parameter", None)))
        self.assertEqual(self.site([*halves[:4], self.BLX_R3, self.POP], jumps=jumps)[2], "unknown (a switch)")

    def test_a_table_that_indexes_what_a_call_returned(self):
        """bl; lsls r1, r4, #2; ldr r3, =table; ldr r2, [r3, r1]; lsls r2,
        r2, #2; ldr r3, [r0, r2]; blx r3: the entry is an index into what
        the call returned, which is where the target begins."""
        self.assertEqual(self.reason([self.PUSH, *Gaps.bl(self.CODE + 2, self.CODE), 0x00a1,
                                      self.literal(self.CODE + 8, self.CODE + 0x20), 0x585a, 0x0092, 0x5883, self.BLX_R3,
                                      self.POP], [(self.CODE + 0x20, self.CODE + 0x30)])[1:], ("reason", "returned"))

    def test_memory_whose_start_is_a_word_of_code(self):
        """ldr r3, =a; ldr r3, [r3]; ldr r3, [r3, r0 lsl 2], with memory that
        is written at a: as from a literal start."""
        a = self.CODE + 0x24
        self.assertEqual(self.reason([self.PUSH, self.literal(self.CODE + 2, self.CODE + 0x20), 0x681b, 0x0081, 0x585b,
                                      self.BLX_R3, self.POP], [(self.CODE + 0x20, a), (a, self.RAM)])[1:], ("reason", "global"))
        for word in (self.RAM, 0x88):       # ldr r3, [r3, r0]: a start, or an offset from r0: open
            self.assertEqual(self.reason([self.PUSH, self.literal(self.CODE + 2, self.CODE + 0x20), 0x681b, 0x581b, self.BLX_R3,
                                          self.POP], [(self.CODE + 0x20, a), (a, word)])[1:], ("open", "unknown"))
        b = self.CODE + 0x2c        # ldr r3, [r3, r2] with r2 an entry of a table: an offset into that memory
        self.assertEqual(self.reason([self.PUSH, 0x0081, self.literal(self.CODE + 4, self.CODE + 0x20), 0x585a,
                                      self.literal(self.CODE + 8, self.CODE + 0x28), 0x681b, 0x589b, self.BLX_R3, self.POP],
                                     [(self.CODE + 0x20, self.CODE + 0x30), (self.CODE + 0x28, b), (b, self.RAM)])[1:],
                         ("reason", "global"))

    def test_a_table_whose_start_is_a_word_of_code(self):
        """ldr r3, =a; ldr r3, [r3]; ldr r3, [r3, r0 lsl 2]: a table, open."""
        a = self.CODE + 0x24
        self.assertEqual(self.reason([self.PUSH, self.literal(self.CODE + 2, self.CODE + 0x20), 0x681b, 0x0081, 0x585b,
                                      self.BLX_R3, self.POP], [(self.CODE + 0x20, a), (a, self.CODE + 0x30)]),
                         ("table", "open", "table"))

    def test_a_table_or_a_constant(self):
        """movs r3, #0x20, or a table on the other way: open as the table."""
        self.assertEqual(self.reason([self.PUSH, 0x2320, 0x2a00, 0xd004, 0x2802, 0xd203, 0x0081,
                                      self.literal(self.CODE + 14, self.CODE + 0x20), 0x585b, self.BLX_R3, self.POP],
                                     [(self.CODE + 0x20, self.CODE + 0x30)])[1:], ("open", "table"))

    def test_check(self):
        """A call is done with targets, or with a reason of ROOTS."""
        rows = [indirect.Call(1, "kern", "field", 2, "targets", "", "", None),
                indirect.Call(2, "kern", "field", 0, "reason", "parameter", "", None),
                indirect.Call(3, "kern", "table", 0, "open", "table", "", None)]
        self.assertEqual([r["address"] for r in indirect.check(indirect.render(rows))], ["0x00000003"])
        self.assertEqual(indirect.check(indirect.render(rows[:2])), [])

    def test_measure(self):
        """With targets in the project, open when it ran without them, else
        the reason; and the record of them."""
        image, code, bodies = self.program([self.PUSH, 0x6883, self.BLX_R3, self.POP, self.PUSH, 0x681b, self.BLX_R3, self.POP])
        calls = {self.CODE + 4: (1, self.CODE), self.CODE + 0xc: (1, None)}
        found = indirect.measure(image, calls, {}, code, bodies)
        self.assertEqual([(c.status, c.reason) for c in found], [("reason", "parameter"), ("reason", "loose")])
        found = indirect.measure(image, calls, {}, code, bodies, ran=[(self.CODE, 8)])
        self.assertEqual([(c.status, c.reason) for c in found], [("open", "ran"), ("reason", "loose")])
        found = indirect.measure(image, calls, {}, code, bodies, ran=[(self.CODE, 8)], away={self.CODE + 4})
        self.assertEqual([(c.status, c.reason) for c in found], [("reason", "elsewhere"), ("reason", "loose")])
        found = indirect.measure(image, calls, {self.CODE + 4: [(self.CODE + 0x40, 1, 1), (self.CODE + 0x50, 0, 1)]}, code, bodies)
        self.assertEqual([(c.status, c.targets) for c in found], [("targets", 1), ("reason", 0)])
        self.assertEqual(indirect.summary(found), dict(kinds={"field": {"kern": 1}, "loose": {"kern": 1}}, targets=1,
                                                       reasons={"loose": 1}, open={}))
        self.assertEqual(indirect.render(found).splitlines(), [
            "address,segment,kind,status,targets,reason,detail,at",
            "0x04000004,kern,field,targets,1,,,", "0x0400000c,kern,loose,reason,0,loose,,"])

    def test_counted_and_printed(self):
        """docs/tracks.json has them by kind, segment and reason; make tracks prints them."""
        calls = [indirect.Call(0x04000004, "kern", "field", 0, "reason", "parameter", "", None),
                 indirect.Call(0x08000004, "user", "field", 2, "targets", "", "", None),
                 indirect.Call(0x08000008, "user", "table", 0, "open", "ran", "", None)]
        t = Tracks()
        found = tracks.count(tracks.parse_stats(t.STATS), t.BLOCKS, t.ROWS, 100, 0x400000, calls)
        self.assertEqual(found["computed_calls"], dict(kinds={"field": {"kern": 1, "user": 1}, "table": {"user": 1}},
                                                       targets=1, reasons={"parameter": 1}, open={"ran": 1}))
        found["programs"] = {}
        found["computed_calls"]["runs"] = {"made": 2, "missing": 1}
        lines = [" ".join(line.split()) for line in tracks.report(found, *t.registers()).splitlines()]
        at = lines.index("Computed calls (the indirect calls), by kind and segment (tools/indirect.py)")
        self.assertEqual(lines[at + 1:at + 11], ["kern user all", "field 1 1 2", "table 0 1 1", "with targets in the project: 1",
                                                 "with a reason: 1", "1 from a parameter the callers pass", "open: 1", "1 ran",
                                                 "where they went in the runs: 2 made, 1 missing", ""])

    # where computed calls of the runs went: (program, site, Thumb, program, target, Thumb)
    RAN = [("boot1", 0x40000004, 0, "boot1", 0x40000010, 0), ("boot1", 0x40000008, 0, "boot1", 0x40000014, 1),
           ("boot1", 0x40000004, 0, ledger.MAIN, 0x04000000, 1), (ledger.MAIN, 0x10, 0, ledger.MAIN, 0x40000020, 1),
           ("boot1", 0x40000004, 0, "iram", 0x40000018, 0),     # where boot1 has something else
           ("boot1", 0x40000004, 0, "iram", 0x40000010, 0)]     # as a call within boot1 there, but not it

    def test_targets_of_the_runs_are_built(self):
        """Build.java gets each call of the runs that went from the program to it."""
        t = Tracks()
        lines = [line.split("\t") for line in tracks.plan(t.BOOT, {ledger.MAIN: [], "boot1": []}, Path("in"), (),
                                                           collections.Counter(self.RAN)).splitlines()]
        self.assertEqual([line[1:] for line in lines if line[0] == "target"],
                         [["0x40000004", "0", "0x40000010", "0"], ["0x40000008", "0", "0x40000014", "1"]])
        self.assertNotIn("target", tracks.plan(t.BOOT, {ledger.MAIN: [], "boot1": []}, Path("in")))

    def test_runs_without_calls(self):
        """--reads: the scenarios alone, without calls."""
        block = (ledger.MAIN, 0x10, 0, 4, 0)
        dump, parse = tempfile.TemporaryDirectory(), options.parse_args
        self.addCleanup(dump.cleanup)
        for name in ("flash.bin", "bootrom.bin"):
            (Path(dump.name) / name).touch()
        with (mock.patch.object(coverage, "record", return_value=({block}, {(ledger.MAIN, 0x10, 0x20, 4)}, "block budget", None)) as run,
              mock.patch.object(coverage.options, "parse_args", lambda argv: parse(["--dump", dump.name, *argv])),
              mock.patch.object(coverage.segments, "load"),
              mock.patch.object(coverage.regress, "SCENARIOS", {"a": dict(rtc="2026-10-29T09:00:05", keys="", ms=1)}),
              mock.patch.object(coverage.concurrent.futures, "ProcessPoolExecutor", concurrent.futures.ThreadPoolExecutor)):
            self.assertEqual(coverage.runs(extra=False), ({ledger.MAIN: [(0x10, 0, 4, 0)]}, [(ledger.MAIN, 0x10, 0x20, 4)],
                                                          collections.Counter()))
        self.assertEqual(run.call_count, 1)
        self.assertIsNone(run.call_args[0][0].calls)

    def test_extra_runs(self):
        """Each opens its app from the home screen, then presses keys from a
        fixed seed: the same keys every time."""
        keys = coverage.app_keys("snake").split(",")
        self.assertEqual(keys[:4], ["10000:select", "11000:down", "11500:right", "12000:select"])
        self.assertEqual(coverage.app_keys("snake"), ",".join(keys))
        self.assertNotEqual(coverage.app_keys("snake", seed=2), ",".join(keys))
        self.assertLess(int(keys[-1].split(":")[0]), coverage.EXTRA_MS)
        self.assertEqual(coverage.app_keys("messages").split(",")[:2], ["10000:select", "11000:select"])
        # Every EXTRA run parses cleanly and starts at or after the 10000 ms home-screen checkpoint
        for name, spec in coverage.EXTRA.items():
            parsed = options.parse_keys(spec)
            self.assertTrue(parsed, name)
            self.assertGreaterEqual(parsed[0][0], 10000, name)
            self.assertLess(parsed[-1][0], coverage.EXTRA_MS, name)
        self.assertEqual(coverage.dial_keys("112", press_call=True).split(",")[:4],
                         ["10000:1", "10350:1", "10700:2", "11050:call"])
        self.assertEqual(coverage.menu_keys("contacts", ["down"]).split(",")[:4],
                         ["10000:select", "11000:up", "11500:select", "13000:down"])
        self.assertNotEqual(coverage.language_keys(2), coverage.language_keys(12))
        self.assertEqual(coverage._first_key_ms(""), coverage.EXTRA_MS)
        self.assertEqual(coverage._first_key_ms("10000:1,10500:2"), 10000)

    def test_where_they_went(self):
        """A call of the runs is made when the project has a function start
        there, of that mode, with a reference from the site."""
        stats = {"boot1": tracks.parse_stats("target\t40000004\t40000010\t1\t0\ntarget\t40000008\t40000014\t1\t0\n")}
        self.assertEqual(tracks.logged([Tracks.BOOT], stats, self.RAN), {"elsewhere": 3, "made": 1, "missing": 1})
        self.assertEqual(tracks.logged([Tracks.BOOT], {}, self.RAN), {})

    def test_calls_that_went_away(self):
        """A site whose calls of the runs all went to another program."""
        ran = [*self.RAN, ("boot1", 0x4000000c, 0, "iram", 0x40000010, 0),
               ("boot1", 0x40000024, 0, "boot1", 0x40000040, 0)]      # within boot1, outside what it has
        self.assertEqual(tracks.away(Tracks.BOOT, ran), {0x4000000c})

    def test_a_logged_call_ran(self):
        """A call of the runs within its program ran, though no block of the
        scenarios has it: without a target it is open."""
        with mock.patch.object(tracks.indirect, "measure") as measure:
            tracks.computed_calls(tracks.parse_stats(""), Tracks.BOOT, [], self.RAN)
        self.assertEqual(sorted(measure.call_args[0][5]), [(0x40000004, 1), (0x40000008, 1)])

    def test_the_record_is_no_citation(self):
        """docs/computed-calls.csv is measured: its addresses need no rows."""
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            subprocess.run(["git", "init", "-q", str(root)], check=True)
            (root / "docs").mkdir()
            (root / tracks.COMPUTED.relative_to(progress.ROOT)).write_text("kern @4001234".replace("@", "0x"))
            (root / "docs" / "other.csv").write_text("kern @4005678".replace("@", "0x"))
            self.assertEqual([c.address for c in citations.in_repository(root)], ["0x04005678"])

    def test_statistics(self):
        """What tools/ghidra/Stats.java says of them."""
        stats = tracks.parse_stats("call\t04000004\t1\t04000000\ncall\t0400000c\t0\t-\n"
                                   "target\t04000004\t04000040\t1\t1\ncode\t04000000\t2\t1\njump\t04000002\t04000008\n")
        self.assertEqual((stats.calls, dict(stats.targets), stats.code, dict(stats.jumps)),
                         ({0x04000004: (1, 0x04000000), 0x0400000c: (0, None)}, {0x04000004: [(0x04000040, 1, 1)]},
                          {0x04000000: (2, 1)}, {0x04000002: [0x04000008]}))


class ComputedBranches(MachineCase):
    """calls.py: where computed branches go, noted only when asked for."""
    THUMB = {"blx r3": (0x4798, True), "bx r3": (0x4718, True), "bx lr": (0x4770, False),
             "mov pc, r3": (0x469f, True), "mov pc, lr": (0x46f7, False), "add pc, r3": (0x449f, True),
             "pop {r4, pc}": (0xbd10, False), "b": (0xe7fe, False), "mov r0, r3": (0x4618, False)}
    ARM = {"blx r3": (0xe12fff33, True), "bxne r12": (0x112fff1c, True), "bx lr": (0xe12fff1e, False),
           "mov pc, lr": (0xe1a0f00e, False), "mov pc, r3": (0xe1a0f003, True),
           "add pc, pc, r0, lsl #2": (0xe08ff100, True), "subs pc, lr, #4": (0xe25ef004, False),
           "ldr pc, [r3, #4]": (0xe593f004, True), "ldr pc, [sp], #4": (0xe49df004, False),
           "ldmia r3, {r0, pc}": (0xe8938001, True), "ldmfd sp!, {r4, pc}": (0xe8bd8010, False),
           "ldmfd sp!, {pc}^": (0xe8fd8000, False), "blx to an address": (0xfa000000, False),
           "bl": (0xeb000000, False), "mrs r0, cpsr": (0xe10f0000, False), "cmp r3, #1": (0xe3530001, False)}

    def test_computed(self):
        for thumb, table in (1, self.THUMB), (0, self.ARM):
            for what, (code, expected) in table.items():
                with self.subTest(what, thumb=thumb):
                    self.assertEqual(calls.computed(code, thumb), expected)

    def test_log(self):
        """The next block of the same mode is where the call went."""
        code = {0x100: 0x4798, 0x200: 0xe12fff33, 0x300: 0x4618, 0x400: 0x4718}   # blx r3 (Thumb, ARM), mov r0, r3, bx r3
        log = calls.CallLog(lambda address, size: code.get(address, 0).to_bytes(size, "little"))
        svc, irq_ = 0x13, 0x12
        for mode, program, addr, thumb, size, lr in [
                (svc, "p", 0xf0, 1, 0x12, 0), (svc, "p", 0x1000, 1, 4, 0x103),     # a call
                (svc, "p", 0x1004, 1, 4, 0x103),                                    # what follows it
                (svc, "p", 0xf0, 1, 0x12, 0), (irq_, "p", 0x18, 0, 4, 0),           # an interrupt in between
                (svc, "p", 0x1000, 1, 4, 0x103),
                (svc, "p", 0x1f0, 0, 0x14, 0), (svc, "q", 0x2000, 0, 8, 0x204),    # ARM, to another program
                (svc, "p", 0x2f0, 1, 0x12, 0), (svc, "p", 0x3000, 1, 4, 0x303),    # no branch
                (svc, "p", 0x3f0, 1, 0x12, 0), (svc, "p", 0x5000, 1, 4, 0x1235),   # a jump: lr is not behind it
                (svc, "p", 0xf0, 1, 0x12, 0), (svc, "p", 0xf8, 1, 4, 0x103)]:      # going on in the middle
            log.block(mode, program, addr, thumb, size, lr)
        log.block(svc, "p", 0xf0, 1, 0x12, 0)
        log.interrupted(svc)                                                        # before it ran
        log.block(svc, "p", 0x4000, 1, 4, 0x103)
        self.assertEqual(log.found, {("p", 0x100, 1, "p", 0x1000, 1): 2, ("p", 0x200, 0, "q", 0x2000, 0): 1})
        self.assertEqual(log.lines(lambda p: "" if p == "p" else f"{p}:"),
                         ["00000100 1 00001000 1 2\n", "00000200 0 q:00002000 0 1\n"])

    def test_off_by_default(self):
        """Without --calls the machine runs as before: the native block hook,
        and nothing written."""
        m = self.machine(LOOP_WFI)
        self.assertIsNone(m.calls)
        self.assertTrue(m.fast)
        self.run_machine(m)
        self.assertEqual(sorted(p.name for p in (self.dir / "out").iterdir() if "call" in p.name), [])

    def test_a_run(self):
        """emu.py --calls: each site and target, in the program that ran it."""
        rom = [*poke(0x04000000, 0x47704770),               # bx lr, twice (Thumb)
               0xe3a00404, 0xe3800001,                      # r0 = 0x04000001
               0xe1a0e00f, 0xe12fff10,                      # mov lr, pc; bx r0
               0xe12fff30,                                  # blx r0
               0xe12fff30,                                  # again
               *LOOP_WFI]
        out = self.dir / "calls.txt"
        m = self.run_machine(self.machine(rom, "--calls", str(out), "--max-blocks", str(MS)))
        self.assertTrue(m.fast)
        expected = ("bootrom:00000024 0 bootrom:04000000 1 1\nbootrom:00000028 0 bootrom:04000000 1 1\n"
                    "bootrom:0000002c 0 bootrom:04000000 1 1\n")
        self.assertEqual(out.read_text(), expected)
        slow_out = self.dir / "calls_slow.txt"
        ms = self.run_machine(self.machine(rom, "--slow", "--calls", str(slow_out), "--max-blocks", str(MS)))
        self.assertFalse(ms.fast)
        self.assertEqual(slow_out.read_text(), expected)

    def test_native_trace_matches_slow(self):
        """Native C recording (tracehook.c) reproduces --slow blocks, reads and computed calls."""
        rom = [*poke(0x04000000, 0x47704770),               # bx lr, twice (Thumb)
               *peek(emu.FLASH_BASE + 0x100, 0x04300000),
               0xe3a00404, 0xe3800001,                      # r0 = 0x04000001
               0xe1a0e00f, 0xe12fff10,                      # mov lr, pc; bx r0
               0xe12fff30,                                  # blx r0
               *LOOP_WFI]
        parts = [segments.Segment("ps", 0, segments.PF_R | segments.PF_X, bytes(0x200)),
                 segments.Segment("kern", 0x04000000, segments.PF_R | segments.PF_X, bytes(0x100))]
        fast = coverage.record(self.args(rom, "--calls", str(self.dir / "c_fast.txt"), "--max-blocks", str(MS)), parts)
        slow = coverage.record(self.args(rom, "--slow", "--calls", str(self.dir / "c_slow.txt"), "--max-blocks", str(MS)), parts)
        self.assertEqual(fast, slow)
        self.assertEqual(len(fast[3]), 2)
        self.assertIn(("bootrom", 0x2c, 0x100, 4), fast[1])

    def test_native_trace_clock_and_interrupt(self):
        """Native tracehook matches --slow on nblocks, executed, reads and calls
        across non-IRQ deadlines (skip_once) and an IRQ that switches control
        before a block runs (trace_interrupted)."""
        t0, intc0 = irq.TIMER_BASES[0], irq.INTC_BANKS[0]
        # 1) Non-IRQ STOP_DEADLINE test: a scheduled key event fires during a
        # fixed 400-iteration loop before power-off / WFI, with IRQs masked.
        # Removing skip_once double-counts nblocks on every deadline stop.
        loop_rom = [
            0xe3a00f64,                 # 0x00: mov r0, #400
            0xe2500001,                 # 0x04: subs r0, r0, #1
            0x1afffffd,                 # 0x08: bne 0x04
            *LOOP_WFI,                  # 0x0c..0x10
        ]

        def run_rec(rom_words, extra_args, parts=None, max_blocks=MS):
            args = self.args(rom_words, "--calls", str(self.dir / "c.txt"), "--max-blocks", str(max_blocks), *extra_args)
            with contextlib.redirect_stdout(io.StringIO()):
                m = coverage.Recorder(args, parts)
                m.run()
            return m

        # Schedule a non-IRQ event at block 200 (0.05 ms) via a timer with INT_EN=0
        t1 = irq.TIMER_BASES[1]
        deadline_rom = [
            *poke(t1 + irq.LOAD, 1),                # expires after ~122 blocks, no IRQ (INT_EN=0)
            *poke(t1 + irq.CTL, irq.CTL_RUN | irq.CTL_PERIODIC),
            *loop_rom,
        ]
        # Stop right after the loop finishes (at LOOP_WFI -> wake_from_wfi stops
        # on budget, so compare exact wfi_blocks which directly reflects nblocks
        # when WFI was first reached!).
        df = run_rec(deadline_rom, [])
        ds = run_rec(deadline_rom, ["--slow"])
        self.assertEqual(df.nblocks, ds.nblocks)
        self.assertEqual(df.wfi_blocks, ds.wfi_blocks)
        self.assertEqual(df.executed, ds.executed)

        # 2) trace_interrupted test: timer0 fires an IRQ while SVC is about to
        # execute block B (0x04000000: `blx r4`). The IRQ handler switches
        # execution to block C (0x04000100) while leaving SVC's lr = B_end
        # (0x04000004). Without trace_interrupted resetting rec_last and
        # call_last, block C sees prev=B and lr=B_end, falsely marking C as
        # called=1 and recording a bogus computed call B -> C.
        rom = [0xea000006, 0, 0, 0, 0, 0, 0xea000078, 0]       # 0x00 -> 0x20, 0x18 -> 0x200
        assert len(rom) * 4 == 0x20
        rom += [
            *poke(0x04000000, 0xe12fff34),                      # B: blx r4 (would jump to r4 if it ran)
            *poke(0x04000004, 0xeafffffe),                      # spin (not reached)
            *poke(0x04000100, 0xe320f000),                      # C: nop (resumed here by IRQ handler)
            *poke(0x04000104, 0xee070f90),                      # WFI
            *poke(0x04000108, 0xeafffffd),                      # b 0x04000104
            *poke(intc0 + irq.IRQ_EN, 1 << 4),                  # unmask timer0 (line 4)
            *poke(t0 + irq.LOAD, 1),                            # fires after ~122 blocks
            *poke(t0 + irq.INT, irq.INT_EN),
            *poke(t0 + irq.CTL, irq.CTL_RUN),                   # one-shot
            0xe3a04404,                                         # r4 = 0x04000000
            0xe3a05000,                                         # r5 = 0 (delay counter until timer0 pending)
            0xe2855001,                                         # loop: add r5, r5, #1
            0xe35500c8,                                         # cmp r5, #200 (>122 blocks so IRQ is pending)
            0xbafffffc,                                         # blt loop
            # Set lr = B_end (0x04000004), unmask IRQ, and jump straight to B.
            # On entry to B, IRQ is pending and I=0 -> IRQ interrupts before B runs!
            0xe59f0008,                                         # ldr r0, [pc, #8] -> 0x04000004
            0xe1a0e000,                                         # mov lr, r0 (lr_svc = B_end)
            0xe321f013,                                         # msr cpsr_c, #0x13 (SVC, I=0)
            0xe12fff14,                                         # bx r4 -> enters B (0x04000000)
            0x04000004,                                         # literal B_end
        ]
        assert len(rom) * 4 <= 0x200
        rom += [0] * ((0x200 - len(rom) * 4) // 4)
        rom += [
            # IRQ handler at 0x200: clear timer0 IRQ, redirect return to C (0x04000100)
            *poke(t0 + irq.INT, irq.INT_CLR),
            0xe59fe000,                                         # ldr lr, [pc, #0] -> 0x04000104
            0xe25ef004,                                         # subs pc, lr, #4 -> SVC at 0x04000100!
            0x04000104,
        ]
        parts = [segments.Segment("ps", 0, segments.PF_R | segments.PF_X, bytes(0x240)),
                 segments.Segment("kern", 0x04000000, segments.PF_R | segments.PF_X, bytes(0x200))]
        mf = run_rec(rom, [], parts)
        ms = run_rec(rom, ["--slow"], parts)
        self.assertEqual(sum(mf.intc.delivered.values()), 1)
        self.assertEqual(mf.nblocks, ms.nblocks)
        self.assertEqual(mf.wfi_blocks, ms.wfi_blocks)
        self.assertEqual(mf.executed, ms.executed)
        self.assertEqual(mf.reads, ms.reads)
        self.assertEqual(mf.calls.found, ms.calls.found)
        # C (0x04000100) must NOT be marked called and B -> C must NOT be logged as a call
        c_called = {called for _, addr, _, _, called in mf.executed if addr == 0x04000100}
        self.assertEqual(c_called, {0})
        self.assertEqual(mf.calls.found, {})

    def test_native_trace_veneer_and_register_check(self):
        """A lone veneer jumping within BRANCH_RANGE via a register marks the
        target called; a two-instruction block does not (now.lone and r0..r12)."""
        # Layout in bootrom (all ARM, all within 0x100 bytes < BRANCH_RANGE 0x800):
        # 0x00: setup r0=0x40 (target1), r1=0x60 (target2), bl 0x30 (lone veneer),
        #       bl 0x50 (2-insn block), LOOP_WFI
        # 0x30: bx r0  (lone 4-byte veneer -> 0x40, must mark 0x40 called=1 via r0 check)
        # 0x40: bx lr
        # 0x50: mov r2, r2; bx r1 (8-byte block, NOT lone -> 0x60 must stay called=0)
        # 0x60: bx lr
        def bl(src, dst):
            return 0xeb000000 | (((dst - (src + 8)) >> 2) & 0xffffff)

        rom = [
            0xe3a00040,                 # 0x00: mov r0, #0x40
            0xe3a01060,                 # 0x04: mov r1, #0x60
            bl(0x08, 0x30),             # 0x08: bl 0x30 (lone veneer)
            bl(0x0c, 0x50),             # 0x0c: bl 0x50 (non-lone block)
            *LOOP_WFI,                  # 0x10..0x14
        ]
        rom += [0] * ((0x30 - len(rom) * 4) // 4)
        rom += [0xe12fff10, 0, 0, 0]    # 0x30: bx r0 (lone veneer)
        rom += [0xe12fff1e, 0, 0, 0]    # 0x40: bx lr (target1)
        rom += [0xe1a02002, 0xe12fff11, 0, 0]  # 0x50: nop; bx r1 (2 instructions, not lone)
        rom += [0xe12fff1e]             # 0x60: bx lr (target2)

        fast = coverage.record(self.args(rom, "--max-blocks", str(MS)))
        slow = coverage.record(self.args(rom, "--slow", "--max-blocks", str(MS)))
        self.assertEqual(fast, slow)
        by_addr = {addr: called for _, addr, _, _, called in fast[0]}
        self.assertEqual(by_addr[0x30], 1)
        self.assertEqual(by_addr[0x40], 1)   # lone veneer + r0 == 0x40
        self.assertEqual(by_addr[0x50], 1)
        self.assertEqual(by_addr[0x60], 0)   # not lone -> not marked called

    def test_native_trace_paged_reads(self):
        """Native trace_read_hook maps windowed-LZMA PSRAM frames through the
        page tables via map_frames() and matches --slow."""
        payload = bytes(range(64))
        stream = lzma.compress(payload, format=lzma.FORMAT_ALONE)
        # Pad stream to a multiple of 4 bytes and store it at PSRAM 0x04010000
        padded = stream + bytes(-len(stream) & 3)
        ttbr, l2 = 0x04004000, 0x04008000
        frame, buf, src = 0x04300400, 0x04020000, 0x04010000
        rom = []
        for i in range(0, len(padded), 4):
            rom += poke(src + i, struct.unpack_from("<I", padded, i)[0])
        # ARMv5 fine L2 table at l2 mapping VA 0x08000400 -> PA frame (tiny 1 KB page)
        rom += poke(ttbr + 4 * 0x80, l2 | 3)
        rom += poke(l2 + 4, frame | 3)
        # Set CP15 TTBR = ttbr (mcr p15, 0, r0, c2, c0, 0)
        rom += [0xe59f0000, 0xea000000, ttbr, 0xee020f10]
        # Trigger windowed LZMA decode into frame (0x04300400, len 0x400)
        lz = lzma_engine.LZMA_BASE
        rom += [
            *poke(lz + lzma_engine.SRC, src),
            *poke(lz + lzma_engine.SRC_LEN, len(stream)),
            *poke(lz + lzma_engine.DST, frame),
            *poke(lz + lzma_engine.DST_LEN, 0x400),
            *poke(lz + lzma_engine.BUF, buf),
            *poke(lz + lzma_engine.BUF_LEN, len(payload)),
            *poke(lz + lzma_engine.WINDOW, 0),
            *poke(lz + lzma_engine.START, lzma_engine.CTRL_START | lzma_engine.CTRL_WINDOWED),
            # Read 4 bytes from frame + 8 -> must be recorded at VA 0x08000408
            *peek(frame + 8, 0x04000000),
            *LOOP_WFI,
        ]
        parts = [segments.Segment("ps", 0, segments.PF_R | segments.PF_X, bytes(0x200)),
                 segments.Segment("user", 0x08000000, segments.PF_R | segments.PF_X, bytes(0x2000))]
        fast = coverage.record(self.args(rom, "--max-blocks", str(MS)), parts)
        slow = coverage.record(self.args(rom, "--slow", "--max-blocks", str(MS)), parts)
        self.assertEqual(fast, slow)
        self.assertTrue(any(addr == 0x08000408 and size == 4 for _, _, addr, size in fast[1]))


    ROM = [*poke(0x04000000, 0x47704770), 0xe3a00404, 0xe3800001, 0xe1a0e00f, 0xe12fff10, 0xe12fff30, 0xe12fff30,
           *LOOP_WFI]      # as in test_a_run

    def test_calls_of_a_plain_machine(self):
        """tools/coverage.py's extra runs: the calls a Recorder sees, without one."""
        argv = ["--calls", str(self.dir / "calls.txt"), "--max-blocks", str(MS)]
        *_, recorded = coverage.record(self.args(self.ROM, *argv))
        with mock.patch.object(coverage, "Recorder", side_effect=AssertionError("no Recorder")):
            self.assertEqual(coverage.calls_of(self.args(self.ROM, *argv)), recorded)
        self.assertEqual(len(recorded), 3)
        with mock.patch.object(coverage, "calls_of", lambda args: ("calls of", args.calls is not None)), \
                mock.patch.dict("os.environ", {"NOKIA_DUMP": str(self.dir / "dump")}):
            self.assertEqual(coverage.calls_of_extra("app calls"), ("calls of", True))
        with mock.patch.object(emu.Machine, "run", lambda m: setattr(m, "failed", True) or setattr(m, "stop_reason", "why")), \
                self.assertRaisesRegex(SystemExit, "the emulator failed: why"):
            coverage.calls_of(self.args(self.ROM, *argv))

    def test_registers_through_the_c_api(self):
        """What the per-block hooks read, read as the binding reads it."""
        m = self.run_machine(self.machine(self.ROM, "--calls", str(self.dir / "calls.txt"), "--max-blocks", str(MS)))
        for reg in (emu.arm.UC_ARM_REG_CPSR, emu.arm.UC_ARM_REG_LR, emu.arm.UC_ARM_REG_PC, emu.arm.UC_ARM_REG_R0,
                    emu.arm.UC_ARM_REG_SP):
            with self.subTest(reg):
                self.assertEqual(m.reg(reg), m.uc.reg_read(reg))
        self.assertEqual(m.reg(emu.arm.UC_ARM_REG_R0), 0x04000001)
        m.uc.reg_write(emu.arm.UC_ARM_REG_R0, 0xfedcba98)
        self.assertEqual(m.reg(emu.arm.UC_ARM_REG_R0), 0xfedcba98)
        with mock.patch.object(emu.uclib, "uc_reg_read", lambda *_: 3), self.assertRaises(emu.UcError):
            m.reg(emu.arm.UC_ARM_REG_R0)

    def test_the_hooks_read_through_the_c_api(self):
        """The binding's reg_read is not called for each block."""
        reads = []
        with mock.patch.object(emu.Uc, "reg_read", lambda uc, reg, aux=None: reads.append(reg) or 0):
            coverage.record(self.args(self.ROM, "--calls", str(self.dir / "calls.txt"), "--max-blocks", str(MS)))
        # through the binding there were 27 and 17, three and two for each block
        self.assertLess(reads.count(emu.arm.UC_ARM_REG_CPSR) + reads.count(emu.arm.UC_ARM_REG_LR), 8)


class Elf(TempDir):
    """mkelf.py, with made-up segments."""
    PS = mkelf.Segment("ps", 0, mkelf.PF_R | mkelf.PF_X, bytes(range(256)))
    CODE = mkelf.Segment("code", 0x1000, mkelf.PF_R | mkelf.PF_X, b"code" * 16)
    DATA = mkelf.Segment("data", 0x1100, mkelf.PF_R | mkelf.PF_W, b"data" * 16)
    IRAM = mkelf.Segment("iram", 0x40000000, mkelf.PF_R | mkelf.PF_X, b"iram" * 16)
    SEGMENTS = [PS, CODE, DATA, IRAM]
    ROWS = [ledger.Row("0x00000010", "arm", "vector", "boot", "L1", ""),
            ledger.Row("0x00001000", "arm", "start", "boot", "L1", ""),
            ledger.Row("0x00001012", "thumb", "send", "uart", "L1", ""),
            ledger.Row("0x00001020", "thumb", "", "uart", "L0", ""),
            ledger.Row("0x00001030", "label", "", "uart", "L0", ""),
            ledger.Row("0x00001104", "label", "buffer", "uart", "L1", ""),
            ledger.Row("0x20a00000", "label", "sfc_cmd", "sfc", "L1", "")]

    def build(self, segments=SEGMENTS, rows=ROWS):
        self.path = self.dir / "out.elf"
        mkelf.write(self.path, mkelf.build(segments, rows))
        return self.parse()

    def at(self, offset, size):
        with self.path.open("rb") as f:
            f.seek(offset)
            return f.read(size)

    def table(self, layout, offset, count):
        size = struct.calcsize(layout)
        return list(struct.iter_unpack(layout, self.at(offset, size * count)))

    def parse(self):
        """(program headers, {section name: header}, symbols as (name, value,
        info, section name))"""
        header = struct.unpack(mkelf.EHDR, self.at(0, struct.calcsize(mkelf.EHDR)))
        self.assertEqual(header[0][:7], b"\x7fELF\1\1\1")
        programs = self.table(mkelf.PHDR, header[5], header[10])
        sections = self.table(mkelf.SHDR, header[6], header[12])

        def string(section, offset):
            return self.at(section[4], section[5])[offset:].split(b"\0")[0].decode()

        names = [string(sections[header[13]], s[0]) for s in sections]
        symtab = sections[names.index(".symtab")]
        symbols = [(string(sections[symtab[6]], s[0]), s[1], s[3], names[s[5]] if s[5] < len(names) else s[5])
                   for s in self.table(mkelf.SYM, symtab[4], symtab[5] // symtab[9])]
        return programs, dict(zip(names, sections)), symbols

    def test_offsets_are_addresses(self):
        programs, _, _ = self.build()
        loaded = {address + i: byte for _, offset, address, _, size, *_ in programs
                  for i, byte in enumerate(self.at(offset, size))}
        self.assertEqual(loaded, {s.address + i: byte for s in self.SEGMENTS for i, byte in enumerate(s.data)})
        moved = [(address, size) for _, offset, address, _, size, *_ in programs if offset != address]
        self.assertEqual(moved, [(0, 0x40), (self.IRAM.address, len(self.IRAM.data))])
        # and what is there instead is no address of the phone's
        self.assertTrue(all(offset >= mkelf.SPARE for _, offset, address, *_ in programs if offset != address))
        self.assertEqual(self.path.stat().st_size, max(offset + len(data) for offset, data in
                                                       mkelf.build(self.SEGMENTS, self.ROWS)))

    def test_flags(self):
        programs, sections, _ = self.build()
        self.assertEqual([p[6] for p in programs], [5, 5, 5, 6, 5])
        self.assertEqual({n: sections[n][2] for n in ("ps_vectors", "ps", "code", "data", "iram")},
                         {"ps_vectors": 6, "ps": 6, "code": 6, "data": 3, "iram": 6})
        self.assertEqual({name: flags for name, _, flags, _ in mkelf.SEGMENTS},
                         {"ps": 5, "kern": 5, "kern_data": 5, "kern_data2": 6, "user": 5, "rsrc": 4, "iram0": 5, "iram2": 5})

    def test_veneers_have_no_symbol(self):
        """So that a tool shows the name of the function they go to."""
        veneer = ledger.Row("0x00001008", "arm", "veneer_00001008_to_00001000", ledger.VENEER, "L2", "inferred: here")
        self.assertEqual(self.build(rows=[*self.ROWS, veneer])[2], self.build()[2])

    def test_symbols(self):
        _, sections, symbols = self.build()
        local, function = mkelf.STT_NOTYPE, mkelf.STB_GLOBAL << 4 | mkelf.STT_FUNC
        self.assertEqual(symbols, [
            ("", 0, 0, ""),
            ("$a", 0x10, local, "ps_vectors"), ("$a", 0x1000, local, "code"), ("$t", 0x1012, local, "code"),
            ("$t", 0x1020, local, "code"), ("buffer", 0x1104, local, "data"),
            ("sfc_cmd", 0x20a00000, local, mkelf.SHN_ABS),
            ("vector", 0x10, function, "ps_vectors"), ("start", 0x1000, function, "code"),
            ("send", 0x1013, function, "code"), ("fn_00001020", 0x1021, function, "code")])
        self.assertEqual(sections[".symtab"][7], 7)     # the first global symbol

    def test_overlap(self):
        with self.assertRaisesRegex(SystemExit, "0x103c"):
            mkelf.build([self.CODE, self.DATA._replace(address=0x103c)])

    def run_tool(self, *argv):
        out = io.StringIO()
        with mock.patch("sys.argv", ["mkelf.py", str(self.dir / "out.elf"), "--dump", str(self.dir),
                                     "--symbols", str(self.dir), *argv]), contextlib.redirect_stdout(out):
            mkelf.main()
        return out.getvalue()

    def test_command(self):
        unpacked = self.dir / "unpacked"
        unpacked.mkdir()
        rows = [ledger.Row("0x04000008", "thumb", "send", "uart", "L1", ""),
                ledger.Row("bootrom:0x00000000", "arm", "boot_reset", "bootrom", "L1", "")]
        ledger.save(rows, self.dir)
        for name, _, _, file in mkelf.SEGMENTS[1:]:
            (unpacked / file).write_bytes(name.encode().ljust(64, b"."))
        with self.assertRaisesRegex(SystemExit, "lacks ps.bin: docs/DUMPING.md"):
            self.run_tool()
        (unpacked / "ps.bin").write_bytes(bytes(128))
        self.assertIn("8 segments, 1 rows", self.run_tool())
        self.path = self.dir / "out.elf"
        programs, _, symbols = self.parse()
        self.assertEqual({p[2] for p in programs}, {0x40, *(address for _, address, *_ in mkelf.SEGMENTS)})
        self.assertEqual([(name, value) for name, value, *_ in symbols[1:]], [("$t", 0x04000008), ("send", 0x04000009)])
        self.assertEqual(self.at(0x040c0800, 9), b"kern_data")


class Ledger(unittest.TestCase):
    """The symbol ledger, with a stand-in for Ghidra."""
    HEADER = "address,kind,name,module,level,evidence\n"
    INIT = ledger.Row("0x04001000", "arm", "uart_init", "uart", "L1", "")
    SEND = ledger.Row("0x04001010", "thumb", "uart_send", "uart", "L2", "calls 0x04001000")
    BUFFER = ledger.Row("0x04300000", "label", "lcd_buffer", "lcd", "L1", "")
    BLANK = ledger.Row("0x04001020", "thumb", "", "uart", "L0", "")
    LOOSE = ledger.Row("0x04001030", "thumb", "maybe", "unsorted", "L0", "")
    BOOT = ledger.Row("bootrom:0x00000000", "arm", "boot_reset", "bootrom", "L1", "")
    ROWS = [INIT, SEND, BUFFER, BLANK, LOOSE]

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = Path(tmp.name)
        # what Ghidra holds: address -> kind, and "module<tab>name" now and as applied
        self.kinds = {r.address: r.kind for r in self.ROWS}
        self.now, self.base = {}, {}

    def files(self):
        return {p.name: p.read_text() for p in self.dir.iterdir()}

    def ghidra(self, args, lines, write=False):
        """tools/ghidra/Ledger.java"""
        asked = [line.split("\t") for line in lines.splitlines()]
        for address, *symbol in asked:
            if write:
                self.now.pop(address, None)
                self.base.pop(address, None)
                if symbol[1]:
                    self.base[address] = "\t".join(symbol)
                    self.now[address] = self.base[address].replace("unsorted\t", "\t")
        return ledger.from_ghidra("".join(
            "\t".join([a, self.kinds.get(a, "label"), self.now.get(a, "\t"), self.base.get(a, "\t")]) + "\n"
            for a in sorted({*self.now, *self.base, *(a for a, *_ in asked)})), args.program)

    def run_tool(self, command, *options):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.lock = Path(tmp.name) / "ghidra.lock"
        argv = ["ledger.py", command, "--symbols", str(self.dir), *options]
        out = io.StringIO()
        with mock.patch.object(ledger, "ghidra", self.ghidra), mock.patch("sys.argv", argv), \
                mock.patch.object(headless, "lock_path", lambda root=None: self.lock), contextlib.redirect_stdout(out):
            ledger.main()
        return out.getvalue()

    def applied(self):
        ledger.save(self.ROWS, self.dir)
        self.run_tool("apply")

    def test_committed_ledger(self):
        self.assertTrue(ledger.load())

    def test_files(self):
        ledger.save(reversed(self.ROWS), self.dir)
        self.assertEqual(self.files()["uart.csv"], self.HEADER
                         + "0x04001000,arm,uart_init,uart,L1,\n"
                         + "0x04001010,thumb,uart_send,uart,L2,calls 0x04001000\n"
                         + "0x04001020,thumb,,uart,L0,\n")
        self.assertEqual(set(ledger.load(self.dir)), set(self.ROWS))
        ledger.save([self.BUFFER], self.dir)
        self.assertEqual(list(self.files()), ["lcd.csv"])

    def test_load_checks(self):
        good = self.INIT
        for other, message in [
                (self.SEND._replace(address=good.address, kind="arm"), "address 0x04001000 is already in"),
                (self.BUFFER._replace(address=good.address), "address 0x04001000 is already in"),
                (self.SEND._replace(name=good.name), "name uart_init is already in"),
                (self.BUFFER._replace(name=good.name), "name uart_init is already in"),
                (self.SEND._replace(address="0x4001010"), "address"),
                (self.SEND._replace(address="0x04001011"), "can't start"),
                (self.SEND._replace(kind="code"), "kind"),
                (self.SEND._replace(name="a b"), "identifier"),
                (self.SEND._replace(name="FUN_04001010"), "Ghidra makes up"),
                (self.SEND._replace(name=""), "L2 needs a name"),
                (self.SEND._replace(level="L4"), "level"),
                (self.SEND._replace(evidence=""), "L2 needs evidence"),
                (self.LOOSE._replace(level="L1"), "L1 needs a module"),
                (self.BUFFER._replace(module="LCD"), "module")]:
            with self.subTest(other), self.assertRaisesRegex(SystemExit, message):
                texts = {good.module: self.HEADER + ",".join(good) + "\n"}
                texts[other.module] = texts.get(other.module, self.HEADER) + ",".join(other) + "\n"
                for path in self.dir.iterdir():
                    path.unlink()
                for module, text in texts.items():
                    (self.dir / f"{module}.csv").write_text(text)
                ledger.load(self.dir)

    def test_row_in_the_wrong_file(self):
        (self.dir / "lcd.csv").write_text(self.HEADER + ",".join(self.INIT) + "\n")
        with self.assertRaisesRegex(SystemExit, "belongs in uart.csv"):
            ledger.load(self.dir)

    def test_saving_checks_too(self):
        with self.assertRaisesRegex(SystemExit, "already in"):
            ledger.save([self.INIT, self.INIT._replace(name="other")], self.dir)
        self.assertEqual(self.files(), {})

    def test_same_address_in_another_program(self):
        ledger.save([self.BOOT, self.BOOT._replace(address="0x00000000", name="reset")], self.dir)
        self.assertEqual({r.program for r in ledger.load(self.dir)}, {"bootrom", ledger.MAIN})

    def test_branches_merge(self):
        """Both add a row in the same place, and the same new file."""
        def git(*args):
            subprocess.run(["git", "-C", str(self.dir), "-c", "user.name=x", "-c", "user.email=x@example.com",
                            "-c", "commit.gpgsign=false", *args], check=True, capture_output=True)

        symbols = self.dir / "symbols"
        symbols.mkdir()
        (self.dir / ".gitattributes").write_bytes((ROOT / ".gitattributes").read_bytes())
        git("init", "-b", "main")
        first, last = self.INIT, self.INIT._replace(address="0x04009000", name="last")
        for branch, rows in [("main", [first, last]), ("a", [first, self.SEND, self.BUFFER, last]),
                             ("b", [first, self.BLANK, self.BUFFER._replace(address="0x04200000", name="x"), last])]:
            if branch != "main":
                git("checkout", "-b", branch, "main")
            ledger.save(rows, symbols)
            git("add", ".")
            git("commit", "-m", branch)
        git("merge", "a")
        ledger.fmt(symbols)
        self.assertEqual(len(ledger.load(symbols)), 6)

    def test_branches_that_disagree(self):
        (self.dir / "uart.csv").write_text(self.HEADER + "0x04001000,arm,a,uart,L1,\n0x04001000,arm,b,uart,L1,\n")
        before = self.files()
        with self.assertRaisesRegex(SystemExit, "already in"):
            ledger.fmt(self.dir)
        self.assertEqual(self.files(), before)

    def test_fmt(self):
        row = "0x04001000,arm,uart_init,uart,L1,\n"
        (self.dir / "uart.csv").write_bytes((self.HEADER + "0x04001020,thumb,,uart,L0,\r\n" + row + self.HEADER
                                             + row).encode())
        with self.assertRaises(SystemExit):
            ledger.load(self.dir)
        ledger.fmt(self.dir)
        self.assertEqual(self.files(), {"uart.csv": self.HEADER + row + "0x04001020,thumb,,uart,L0,\n"})

    def test_a_line_break_in_a_field(self):
        """The file is read as CSV, so a quoted field is read whole: a line
        break in one is an error at the line its row starts on, and fmt
        leaves the file alone."""
        first = ",".join(self.INIT) + "\n"
        for broken in ['0x04001010,thumb,uart_send,uart,L2,"calls\n0x04001000"\n',
                       '0x04001010,thumb,uart_send,uart,L2,"calls\r\n0x04001000"\n',
                       '0x04001010,thumb,uart_send,uart,L2,"calls 0x04001000\n']:     # never closed
            text = self.HEADER + first + broken
            with self.subTest(broken):
                (self.dir / "uart.csv").write_bytes(text.encode())
                for command in ledger.load, ledger.fmt:
                    with self.assertRaisesRegex(SystemExit, "^uart.csv:3: a line break in a field"):
                        command(self.dir)
                self.assertEqual((self.dir / "uart.csv").read_bytes(), text.encode())

    def test_round_trip(self):
        ledger.save([*self.ROWS, self.BOOT], self.dir)
        before = self.files()
        self.assertIn("4 names", self.run_tool("apply"))
        self.assertEqual(self.now, {"0x04001000": "uart\tuart_init", "0x04001010": "uart\tuart_send",
                                    "0x04300000": "lcd\tlcd_buffer", "0x04001030": "\tmaybe"})
        self.assertIn("0 rows", self.run_tool("export"))
        self.assertIn("0 names", self.run_tool("apply"))
        self.assertEqual(self.files(), before)

    def test_export(self):
        ledger.save([*self.ROWS, self.BOOT], self.dir)
        self.run_tool("apply")
        self.now |= {"0x04001000": "uart\tuart_setup",     # renamed
                     "0x04001030": "lcd\tmaybe",           # moved to a module
                     "0x04001020": "\tuart_stop",           # L0 until now
                     "0x04001040": "lcd\tlcd_new", "0x04300040": "\tthing"}
        self.kinds["0x04001040"] = "thumb"
        self.run_tool("export")
        after = {self.INIT._replace(name="uart_setup"), self.SEND, self.BUFFER, self.BOOT,
                 self.BLANK._replace(name="uart_stop"), self.LOOSE._replace(module="lcd"),
                 ledger.Row("0x04001040", "thumb", "lcd_new", "lcd", "L1", ""),
                 ledger.Row("0x04300040", "label", "thing", "unsorted", "L0", "")}
        self.assertEqual(set(ledger.load(self.dir)), after)
        self.run_tool("apply")
        self.assertIn("0 rows", self.run_tool("export"))
        self.assertIn("0 names", self.run_tool("apply"))
        self.assertEqual(set(ledger.load(self.dir)), after)

    def test_veneers_keep_the_name_of_where_they_go_in_ghidra(self):
        """Neither command moves the names of tools/veneers.py."""
        rows = [self.INIT, ledger.Row("0x04001040", "arm", "veneer_04001040_to_08000000", ledger.VENEER, "L2", "inferred: here")]
        state = {r.address: ledger.State(r.kind, None, None) for r in rows}
        self.assertEqual(ledger.plan_apply(rows, state), ({self.INIT.address: ("uart", "uart_init")}, []))
        after, found = ledger.plan_export(rows, {rows[1].address: state[rows[1].address]})
        self.assertEqual((after, found), (rows, []))

    def test_export_keeps_names_the_project_has_not_seen(self):
        """A pull renamed one row and removed another."""
        self.applied()
        rows = [self.INIT._replace(name="uart_setup"), self.SEND]
        ledger.save(rows, self.dir)
        self.assertIn("0 rows", self.run_tool("export"))
        self.assertEqual(ledger.load(self.dir), rows)
        self.run_tool("apply")
        self.assertEqual(self.now, {"0x04001000": "uart\tuart_setup", "0x04001010": "uart\tuart_send"})

    def test_apply_keeps_names_that_were_not_exported(self):
        self.applied()
        self.now |= {"0x04001000": "uart\tmine", "0x04001040": "\tnew"}
        before = dict(self.now)
        with self.assertRaisesRegex(SystemExit, "uart::mine in Ghidra was never exported"):
            self.run_tool("apply")
        self.assertEqual(self.now, before)
        self.run_tool("apply", "--force")
        self.assertEqual(self.now, before | {"0x04001000": "uart\tuart_init"})

    def test_changed_on_both_sides(self):
        self.applied()
        self.now["0x04001000"] = "uart\tmine"
        ledger.save([self.INIT._replace(name="theirs"), *self.ROWS[1:]], self.dir)
        before = self.files()
        for command in "export", "apply":
            with self.assertRaisesRegex(SystemExit, "uart::mine .* uart::theirs"):
                self.run_tool(command)
        self.assertEqual(self.files(), before)

    def test_name_taken_away_in_ghidra(self):
        self.applied()
        del self.now["0x04001000"]
        with self.assertRaisesRegex(SystemExit, "delete its row"):
            self.run_tool("export")
        ledger.save(self.ROWS[1:], self.dir)
        self.run_tool("apply")
        self.assertNotIn("0x04001000", self.now | self.base)

    def test_another_program(self):
        self.kinds = {"0x00000000": "thumb"}
        ledger.save([self.INIT, self.BOOT], self.dir)
        self.assertIn("bootrom:0x00000000 boot_reset is arm in the ledger, thumb in Ghidra",
                      self.run_tool("apply", "--program", "bootrom"))
        self.now["0x00000000"] = "bootrom\tboot_start"
        self.run_tool("export", "--program", "bootrom")
        self.assertEqual(ledger.load(self.dir), [self.BOOT._replace(name="boot_start"), self.INIT])

    def test_other_ghidra_versions_are_refused(self):
        (self.dir / "Ghidra").mkdir()
        (self.dir / "Ghidra" / "application.properties").write_text("application.version=12.2\n")
        with mock.patch.dict("os.environ", {"GHIDRA_HOME": str(self.dir)}), \
                self.assertRaisesRegex(SystemExit, headless.GHIDRA_VERSION):
            headless.ghidra_home()


class Citations(TempDir):
    """Which numbers are cited firmware addresses, and that the ledger has them."""

    def cited(self, text, file="docs/X.md"):
        # @ for 0x: the check reads this file too
        return [(c.address, c.line, c.full) for c in citations.in_text(text.replace("@", "0x"), file)]

    def addresses(self, text, file="docs/X.md"):
        return [address for address, _, _ in self.cited(text, file)]

    def test_every_cited_address_is_in_the_ledger(self):
        self.assertEqual(citations.problems(citations.in_repository(), ledger.load()), [])

    def test_a_missing_row_is_found(self):
        cited, rows = list(citations.in_repository()), ledger.load()
        addresses = {c.address for c in cited}
        self.assertGreater(len(addresses), 100)
        needed = [r.address for r in rows if r.address in addresses]
        for missing in (needed[:1], needed[::2], needed[1::2]):
            gone = set(missing)
            found = citations.problems(cited, [r for r in rows if r.address not in gone])
            self.assertEqual(sorted(line.partition(" has no row in the ledger: ")[0] for line in found), sorted(missing))

    def test_new_files_are_read(self):
        subprocess.run(["git", "init", "-q", str(self.dir)], check=True)
        (self.dir / ".gitignore").write_text("ignored\n")
        (self.dir / "new.md").write_text("one\n" + "kern @4001234".replace("@", "0x"))
        (self.dir / "ignored").write_text("0x4005678")
        (self.dir / "image.png").write_bytes(b"\0 0x4005678")
        self.assertEqual(list(citations.in_repository(self.dir)),
                         [citations.Citation("0x04001234", "new.md", 2)])

    def test_addresses_in_every_memory(self):
        self.assertEqual(self.addresses("@0001b494, `@1b494` @4001234 @0x @430a060u (@80034b8..@82cb126) @40002000"),
                         ["0x0001b494", "0x0001b494", "0x04001234", "0x0430a060", "0x080034b8", "0x082cb126",
                          "0x40002000"])
        self.assertEqual(self.addresses("X = @04_001234"), ["0x04001234"])

    def test_the_flash_window_is_the_flash(self):
        self.assertEqual(self.addresses("@1001b494"), ["0x0001b494"])

    def test_registers_sizes_and_masks_are_not_addresses(self):
        self.assertEqual(self.addresses("@20d00054 @82001200 @8b000140 @8000000c @1ffff @93b04 @f000 @ffffffff "
                                        "@400000 @4400000 @400003f0 @abc1b494 a@1b494 @1b494z"), [])

    def test_a_memory_before_the_number_makes_it_an_address(self):
        self.assertEqual(self.addresses("flash @1000 kernel\n`@04012000` IRAM @40004000 flash @12000 flash @f1f0"),
                         ["0x00001000", "0x04012000", "0x40004000", "0x00012000", "0x0000f1f0"])
        self.assertEqual(self.cited("a\nkern\n# @4001234"), [("0x04001234", 3, True)])

    def test_small_numbers_need_eight_digits(self):
        self.assertEqual(self.addresses("@00001234 @1234 @001234"), ["0x00001234"])

    def test_another_program(self):
        self.assertEqual(self.addresses("bootrom:@00000000 x:@20"), ["bootrom:0x00000000"])

    def test_an_address_with_digits_left_out(self):
        cited = list(citations.in_text("kern @4059xxx, @4059xxx".replace("@", "0x"), "a.py"))
        self.assertEqual(citations.problems(cited, []), ["0x4059xxx is not written in full: a.py:1"])

    def test_made_up_addresses(self):
        self.assertEqual(self.addresses("@4001234 kern @4001238", citations.MADE_UP), ["0x04001238"])

    def test_checked_files_are_not_read(self):
        """tools/veneers.py check compares the addresses in its rows with the
        firmware, so they need no rows of their own."""
        self.assertNotIn("symbols/veneer.csv", {c.file for c in citations.in_repository()})
        self.assertTrue((citations.ROOT / "symbols" / "veneer.csv").is_file())

    def test_every_exception_is_needed(self):
        numbers = {int(m["digits"].replace("_", ""), 16) for name in subprocess.run(
            ["git", "-C", str(citations.ROOT), "ls-files"], check=True, capture_output=True, text=True).stdout.split()
            if not name.startswith("tools/citations") and (citations.ROOT / name).is_file()
            for m in citations.CITATION.finditer((citations.ROOT / name).read_bytes().decode(errors="replace"))}
        self.assertEqual(set(citations.NUMBERS) - numbers, set())


class Veneers(unittest.TestCase):
    """tools/veneers.py, with a made-up firmware."""
    RX = segments.PF_R | segments.PF_X
    KERN, USER, IRAM = 0x04000000, 0x08000000, 0x40000000
    IMAGE = 0x5000                  # what the first stage copies to run elsewhere

    def setUp(self):
        ps, kern = bytearray(0x6000), bytearray(0x44)
        struct.pack_into("<4I", ps, tracks.BOOT_TABLE, self.IMAGE, self.IRAM, 0x100, tracks.COPY)
        for at, target in {0x100: self.IRAM + 0x10, 0x5010: 0x101, 0x5800: self.IRAM + 0x21}.items():
            struct.pack_into("<2I", ps, at, tracks.VENEER, target)
        for at, target in {0x10: self.USER | 1, 0x18: 0x200}.items():
            struct.pack_into("<2I", kern, at, tracks.VENEER, target)
        struct.pack_into("<I", kern, 0x22, tracks.VENEER)           # not aligned
        struct.pack_into("<I", kern, 0x40, tracks.VENEER)           # nothing behind it
        user = struct.pack("<4I", tracks.VENEER, 0x201, tracks.VENEER, veneers.AGAIN.address + 0x101).ljust(0x40, b"\0")
        flash = segments.Segment("ps", 0, self.RX, bytes(ps))
        self.parts = [flash, segments.Segment("kern", self.KERN, self.RX, bytes(kern)),
                      segments.Segment("user", self.USER, self.RX, user)]
        iram = segments.Segment("iram0", self.IRAM, self.RX, bytes(0x40))
        self.programs = [segments.Program("boot1", [flash._replace(name="flash", data=flash.data[:0x4e6c]), iram], ["flash"], []),
                         segments.Program("iram", [flash, iram], ["ps"], [])]

    def made(self):
        return [veneers.row(at, veneers.goes_to(at, word, self.parts, self.programs), word & 1)
                for at, word in veneers.find(self.parts).items()]

    def test_find(self):
        """Aligned, with a target that isn't the flash again, and not in an image."""
        self.assertEqual(veneers.find(self.parts), {0x100: self.IRAM + 0x10, 0x5800: self.IRAM + 0x21,
                                                    self.KERN + 0x10: self.USER | 1, self.KERN + 0x18: 0x200, self.USER: 0x201})

    def test_rows(self):
        """The target's program and mode are those the jump finds."""
        rows = self.made()
        self.assertEqual([(r.name, r.evidence.split(" and ")[0]) for r in rows],
                         [("veneer_00000100_to_40000010", "jumps to boot1:0x40000010 (ARM)"),
                          ("veneer_00005800_to_40000020", "jumps to iram:0x40000020 (Thumb)"),
                          ("veneer_04000010_to_08000000", "jumps to 0x08000000 (Thumb)"),
                          ("veneer_04000018_to_00000200", "jumps to 0x00000200 (ARM)"),
                          ("veneer_08000000_to_00000200", "jumps to 0x00000200 (Thumb)")])
        self.assertEqual({(r.kind, r.module, r.level) for r in rows}, {("arm", ledger.VENEER, "L2")})
        self.assertEqual(ledger.problems([("", r) for r in rows]), [])

    def test_a_target_without_code(self):
        for word in 0x20000000, self.USER + 2:          # no memory; ARM code that isn't aligned
            with self.assertRaisesRegex(SystemExit, "0x04000010 goes to"):
                veneers.goes_to(self.KERN + 0x10, word, self.parts, self.programs)

    def test_plan(self):
        """A row below L2 or a label is replaced, one at L2 elsewhere stays, a
        row of a veneer that isn't there goes, and naming a target changes
        nothing."""
        made = self.made()
        other = ledger.Row("0x08000020", "thumb", "", "unsorted", "L0", "")
        settled = ledger.Row(made[0].address, "arm", "to_kernel", "boot", "L3", "observed: here")
        rows = [settled, ledger.Row(made[1].address, "label", "place", "boot", "L2", "inferred: here"),
                ledger.Row(made[2].address, "arm", "", "unsorted", "L0", "a veneer"), other,
                veneers.row(self.KERN + 0x20, "0x08000000", 1)]
        wanted = veneers.plan(rows, made)
        self.assertEqual(wanted, [settled, *made[1:], other])
        self.assertEqual(veneers.plan(wanted, made), wanted)
        self.assertEqual(veneers.differences(wanted, wanted), [])
        named = [r._replace(name="app_start", module="app", level="L1") if r == other else r for r in wanted]
        self.assertEqual([r for r in veneers.plan(named, made) if r.module == ledger.VENEER], made[1:])

    def test_differences(self):
        made = self.made()
        wrong = made[1]._replace(name="veneer_00005800_to_40000024")
        gone = veneers.row(self.KERN + 0x20, "0x08000000", 1)
        rows = [made[0], wrong, gone, *made[3:]]
        found = veneers.differences(rows, veneers.plan(rows, made))
        self.assertEqual([line.partition(" ")[0].rstrip(":") for line in found], [wrong.address, made[2].address, gone.address])
        for line, says in zip(found, ("the row doesn't say what the firmware has", "without a row at L2", "is no veneer")):
            self.assertIn(says, line)

    def test_committed_rows(self):
        """Without the firmware: each row is one the tool makes."""
        rows = [r for r in ledger.load() if r.module == ledger.VENEER]
        self.assertGreater(len(rows), 1000)
        for r in rows:
            target, mode = r.evidence.removeprefix("jumps to ").split(" ")[:2]
            self.assertEqual(r, veneers.row(r.key[1], target, mode == "(Thumb)"))


class Modules(TempDir):
    """tools/modules.py, with made-up code: three functions of a file, then two
    of another, and a stub."""
    USER, RAM = 0x08000000, 0x04100000

    def setUp(self):
        super().setUp()
        def bl(at, to):
            far = to - at - 4
            return struct.pack("<2H", 0xf000 | far >> 12 & 0x7ff, 0xf800 | far >> 1 & 0x7ff)
        push, pop = b"\x10\xb5", b"\x10\xbd"
        code = bytearray(0x68)
        code[0x00:] = push + bl(0x02, 0x20) + pop + code[8:]                                # calls the third
        code[0x10:] = struct.pack("<2HI", 0x4800, 0x4770, self.RAM) + code[0x18:]           # a word of RAM
        code[0x20:] = struct.pack("<2HI", 0x4800, 0x4770, self.RAM) + code[0x28:]           # the same one
        code[0x30:] = push + bl(0x32, 0x40) + pop + code[0x38:]                             # calls the stub of the next
        code[0x40:] = struct.pack("<2I", tracks.VENEER, self.USER + 0x50 | 1) + code[0x48:]
        code[0x50:] = struct.pack("<3I", 0xe59f0000, 0xe12fff1e, self.USER + 0x30 | 1) + code[0x5c:]   # ARM: a literal
        self.parts = [segments.Segment("user", self.USER, segments.PF_R | segments.PF_X, bytes(code[:0x68]))]
        self.rows = [ledger.Row(f"0x{self.USER + at:08x}", "arm" if at in (0x40, 0x50) else "thumb", f"f_{at:x}",
                                ledger.VENEER if at == 0x40 else "menu", "L2" if at == 0x40 else "L1", "inferred: here")
                     for at in (0, 0x10, 0x20, 0x30, 0x40, 0x50)]
        self.known = modules.functions(self.rows, self.parts[0])

    def stretch(self, first, last, module="menu", crossing=0):
        return modules.Stretch(module, self.USER + first, self.USER + last, crossing, "a, b")

    def test_functions(self):
        self.assertEqual([a - self.USER for a in self.known], [0, 0x10, 0x20, 0x30, 0x50])

    def test_references(self):
        """Calls and literals, in Thumb and in ARM."""
        def of(at, end, thumb=True):
            return modules.references(self.USER + at, self.USER + end, thumb, self.parts[0])
        self.assertEqual(of(0, 0x10), ([self.USER + 0x20], []))
        self.assertEqual(of(0x10, 0x20), ([], [self.RAM]))
        self.assertEqual(of(0x50, 0x68, False), ([], [self.USER + 0x30 | 1]))

    def test_crossings(self):
        """Nothing crosses the border between the files; a call through the stub
        and the literal back cross the one before the last function."""
        found = modules.crossings(self.known, self.parts)
        self.assertEqual({a - self.USER: n for a, n in found.items()}, {0: 0, 0x10: 1, 0x20: 2, 0x30: 0, 0x50: 2})

    def test_problems(self):
        good = [self.stretch(0, 0x20), self.stretch(0x30, 0x50, "list")]
        self.assertEqual(modules.problems(good, self.known), [])
        for wrong, says in {(self.stretch(0, 0x10), good[1]): "0x08000020: the function is in no stretch",
                            (self.stretch(0, 0x22), good[1]): "ends at no function",
                            (self.stretch(0, 0x30), good[1]): "isn't after the one before it"}.items():
            self.assertIn(says, "\n".join(modules.problems(wrong, self.known)))

    def test_table(self):
        """Written and read back, with the core's stretches between them."""
        found = [self.stretch(0, 0x20, crossing=3), self.stretch(0x30, 0x30, "list")]
        table, core = self.dir / "modules.csv", self.dir / "core.csv"
        table.write_text(modules.text(found))
        core.write_text("part,first,last,what\nend,0x08000050,0x08000050,the last\n")
        read = modules.stretches(table, core)
        self.assertEqual(read, [*found, modules.Stretch("core", self.USER + 0x50, self.USER + 0x50, None, "end: the last")])
        self.assertEqual(modules.text(read), table.read_text())
        self.assertEqual([line.split()[:3] for line in modules.show(read, self.known, [])[1:]],
                         [["core", "1", "1"], ["list", "1", "1"], ["menu", "1", "3"], ["all", "3", "5"]])
        self.assertEqual(modules.show(read, self.known, ["0x08000010"]), ["0x08000000-0x08000020     3  menu: a, b"])
        with self.assertRaises(SystemExit):
            modules.show(read, self.known, ["nothing"])

    def test_committed_table(self):
        """Without the firmware: every function of user has a row and lies in one
        stretch, and none is without a module."""
        found, rows = modules.stretches(), ledger.load()
        user = [r for r in rows if r.program == ledger.MAIN and r.kind != "label" and self.USER <= r.key[1] < self.USER + 0x1000000]
        self.assertGreater(len(user), 17000)
        self.assertEqual([r for r in user if r.level == "L0"], [])
        known = {r.key[1]: r for r in user if r.module != ledger.VENEER and "flash at its second address" not in r.evidence}
        self.assertEqual(modules.problems(found, known), [])
        self.assertEqual({s.module for s in found} - {"core"} - {r.module for r in rows}, set())


class BelowL2(TempDir):
    """tools/below_l2.py, on the build and the ledger of Tracks."""
    PARTS = [Tracks.PS, Tracks.KERN, Tracks.KERN_DATA, Tracks.USER]
    KERN = 0x04000000

    def functions(self, *ranges, rows=Tracks.ROWS):
        return below_l2.functions(tracks.parse_stats(Tracks.STATS), Tracks.BLOCKS, rows, self.PARTS,
                                  [below_l2.asked(r, self.PARTS) for r in ranges])

    def test_ranges(self):
        for text, want in {"kern": (self.KERN, self.KERN + 0x100), "0x04000010-0x0400001F": (self.KERN + 0x10, self.KERN + 0x20),
                           "0x04000010-": (self.KERN + 0x10, self.KERN + 0x100), "0x10-0x10": (0x10, 0x11)}.items():
            self.assertEqual(below_l2.asked(text, self.PARTS), want, text)
        for text in "kernel", "04000010-04000020", "0x04000020-0x04000010", "0x05000000-":
            with self.assertRaises(SystemExit, msg=text):
                below_l2.asked(text, self.PARTS)

    def test_named(self):
        """A segment's name, the core, a module of user, or a range as it is."""
        self.assertEqual(below_l2.named("kern", self.PARTS), ["kern"])
        self.assertEqual(below_l2.named("core", self.PARTS), below_l2.core())
        own = below_l2.named("alarm", self.PARTS)
        self.assertEqual([below_l2.RANGE.fullmatch(r)[1] for r in own],
                         [f"0x{s.first:08x}" for s in modules.stretches() if s.module == "alarm"])
        self.assertEqual(below_l2.named("0x10-", self.PARTS), ["0x10-"])

    def test_core(self):
        """The core's ranges are those of its table, whose parts are functions
        of the ledger, in order and apart."""
        path = self.dir / "core.csv"
        path.write_text("part,first,last,what\nlist,0x04000010,0x04000020,a list\n")
        self.assertEqual(below_l2.core(path), ["0x04000010-0x04000020"])
        with open(below_l2.CORE, newline="") as f:
            ends = [int(row[end], 16) for row in csv.DictReader(f) for end in ("first", "last")]
        known = {row.key[1] for row in ledger.load() if row.program == ledger.MAIN and row.kind != "label"}
        self.assertEqual([hex(a) for a in ends if a not in known], [])
        self.assertEqual(ends, sorted(ends))
        self.assertTrue(all(last < first for last, first in zip(ends[1::2], ends[2::2])))

    def test_functions(self):
        """Every function that starts in a range, once, with the size of all
        parts of its body; at L2 or better, and not as a label, it isn't below."""
        found = self.functions("ps", "kern", "0x04000000-0x04000000")
        self.assertEqual([(f.address, f.size, f.segment, f.ran, f.below) for f in found],
                         [(0x10, 16, "ps", True, False), (self.KERN, 32, "kern", True, True),
                          (self.KERN + 0x20, 16, "kern", False, True)])
        self.assertEqual([f.address for f in self.functions("0x04000001-0x04000020")], [self.KERN + 0x20])
        self.assertEqual([line.split() for line in below_l2.lines(found)],
                         [["0x04000000", "32", "ran", "L0", "unsorted"], ["0x04000020", "16", "-", "label", "uart", "place"]])
        for kind, level, below in ("arm", "L1", True), ("arm", "L2", False), ("label", "L2", True):
            rows = [ledger.Row("0x04000020", kind, "place", "uart", level, "inferred: here")]
            self.assertEqual(self.functions("0x04000020-", rows=rows)[0].below, below, (kind, level))
        self.assertIn("no row", next(below_l2.lines(self.functions("0x04000020-", rows=[]))))

    def test_counts(self):
        lines = [line.split() for line in below_l2.counts(self.functions("ps", "kern")).splitlines()]
        self.assertEqual(lines[1:], [["ps", "1", "0", "0", "0"], ["kern", "2", "2", "48", "1"], ["all", "3", "2", "48", "1"]])
        self.assertEqual(below_l2.counts([]).splitlines()[1].split(), ["all", "0", "0", "0", "0"])

    def test_strays(self):
        stats = tracks.parse_stats(Tracks.STATS)
        self.assertEqual([r.name for r in below_l2.strays(stats, Tracks.ROWS, [(self.KERN, self.KERN + 0x100)])], ["stray"])
        self.assertEqual(below_l2.strays(stats, Tracks.ROWS, [(0, 0x40)]), [])

    def test_the_build(self):
        """That of these inputs; without one the newest, and it says so."""
        text = "count\terrors\t{}\n".format
        key, ghidra = mock.Mock(return_value="now"), mock.Mock(return_value=self.dir)
        with mock.patch.object(buildcache, "folder", lambda: self.dir), mock.patch.object(buildcache, "program_key", key), \
                mock.patch.object(headless, "ghidra_home", ghidra):
            def errors():
                stats, same = below_l2.build(Tracks.BOOT, ([], [], []), self.dir)
                return stats.counts["errors"], same
            with self.assertRaisesRegex(SystemExit, "make tracks"):
                errors()
            for n, name in enumerate(("now", "old", "new")):
                buildcache.save_program(ledger.MAIN, name, text(n), 2)
                os.utime(self.dir / f"prog-{ledger.MAIN}-{name}.json", (n, n))
            buildcache.save_program("boot1", "newest", text(9), 2)
            self.assertEqual(errors(), (0, True))
            os.utime(self.dir / f"prog-{ledger.MAIN}-now.json", (0, 0))     # reading it made it the newest
            key.return_value = "other"
            self.assertEqual(errors(), (2, False))
            ghidra.side_effect = SystemExit("set GHIDRA_HOME")
            self.assertEqual(errors(), (2, False))
            (self.dir / f"prog-{ledger.MAIN}-new.json").write_text("{")     # can't be read: the one before it
            self.assertEqual(errors(), (1, False))


class Gaps(unittest.TestCase):
    """tools/gaps.py: the functions in what Ghidra left undefined."""
    CODE, DATA = 0x04000000, 0x04300000
    KNOWN = 0x04000000         # a function Ghidra has: push {r4, lr}; pop {r4, pc}
    PUSH, POP, BX_LR, MOVS = 0xb510, 0xbd10, 0x4770, 0x2001

    @staticmethod
    def bl(at, target):
        offset = target - at - 4
        return [0xf000 | offset >> 12 & 0x7ff, 0xf800 | offset >> 1 & 0x7ff]

    def image(self, code, words=()):
        """Segments with Thumb code (address -> halfwords) and data words."""
        data = bytearray(0x200)
        for at, halves in code.items():
            data[at - self.CODE:at - self.CODE + 2 * len(halves)] = struct.pack(f"<{len(halves)}H", *halves)
        table = bytearray(0x40)
        for at, word in words:
            table[at - self.DATA:at - self.DATA + 4] = struct.pack("<I", word)
        return [segments.Segment("kern", self.CODE, segments.PF_R | segments.PF_X, bytes(data)),
                segments.Segment("kern_data2", self.DATA, segments.PF_R | segments.PF_W, bytes(table))]

    def listing(self, data=()):
        return gaps.Listing({self.KNOWN: (2, 1), self.KNOWN + 2: (2, 1)}, dict(data), {self.KNOWN})

    def found(self, code, words=(), data=(), avoid=()):
        parts = self.image({self.KNOWN: [self.PUSH, self.POP], **code}, words)
        return gaps.Finder(parts, self.listing(data), avoid=avoid).functions()

    def test_parse(self):
        listing = gaps.parse("code\t04000000\t2\t1\t1\ncode\t04000002\t2\t1\t0\ndata\t04000010\t4\nfunction\t04000000\n"
                             "ref\t04000020\t04000000\t1\nref\t04000020\t04000002\t0\nflow\t04000030\n")
        self.assertEqual(listing, gaps.Listing({self.KNOWN: (2, 1), self.KNOWN + 2: (2, 1)}, {0x04000010: 4}, {self.KNOWN},
                                               {self.KNOWN + 2}, {0x04000020: [(self.KNOWN, True), (self.KNOWN + 2, False)]},
                                               {0x04000030}))

    def test_gaps(self):
        parts = self.image({})
        listing = gaps.Listing({self.CODE + 4: (4, 0)}, {self.CODE + 8: 8}, set())
        self.assertEqual(gaps.gaps(parts, listing),
                         [(self.CODE, self.CODE + 4), (self.CODE + 0x10, self.CODE + 0x200)])    # not in kern_data2

    def test_prologue(self):
        """It pushes lr and calls known functions only."""
        a, b, c = self.CODE + 0x20, self.CODE + 0x40, self.CODE + 0x60
        found = self.found({a: [self.PUSH, *self.bl(a + 2, self.KNOWN), self.POP],
                            b: [self.PUSH, *self.bl(b + 2, self.CODE + 0x100), self.POP],    # an unknown one
                            c: [self.PUSH, self.MOVS, self.POP]})                             # none
        self.assertEqual(found, {a: (1, "prologue")})

    def test_code_in_no_function(self):
        """Code that is in no function is no end of a flow: it is checked as
        the function's own. What a load relative to pc reads is data: not an
        instruction of the function, nor of another."""
        a, loose = self.CODE + 0x20, self.CODE + 0x28
        ldr = 0x4800            # ldr r0, [pc, #0]: the word at the next multiple of 4 after pc + 4
        body = {a: [self.PUSH, *self.bl(a + 2, self.KNOWN), 0xe000 | (loose - a - 10) >> 1 & 0x7ff], loose: [ldr, self.POP, 0, 0]}
        parts = self.image({self.KNOWN: [self.PUSH, self.POP], **body})
        known = {**self.listing().code, loose: (2, 1), loose + 2: (2, 1)}
        self.assertEqual(gaps.Finder(parts, gaps.Listing(known, {}, {self.KNOWN})).functions(), {a: (1, "prologue")})
        self.assertEqual(gaps.Finder(parts, gaps.Listing(known, {}, {self.KNOWN}, {loose, loose + 2})).functions(),
                         {a: (1, "prologue")})
        parts = self.image({self.KNOWN: [self.PUSH, self.POP], **body, loose + 4: [self.POP, self.POP]})
        known = {**known, loose + 4: (2, 1), loose + 6: (2, 1)}
        self.assertEqual(gaps.Finder(parts, gaps.Listing(known, {}, {self.KNOWN}, {loose, loose + 2, loose + 4, loose + 6})).functions(),
                         {})                                # it loads an instruction
        self.assertEqual(gaps.Finder(parts, gaps.Listing(known, {}, {self.KNOWN})).functions(), {a: (1, "prologue")})

    def test_what_runs_into_a_prologue(self):
        """An instruction right before the push that goes on into it: where
        the function starts is open. A return before it is fine, and so is
        a pointer to it."""
        a = self.CODE + 0x20
        body = [self.PUSH, *self.bl(a + 2, self.KNOWN), self.POP]
        self.assertEqual(self.found({a - 2: [self.MOVS, *body]}), {})
        self.assertEqual(self.found({a - 4: [*self.bl(a - 4, self.KNOWN), *body]}), {})
        self.assertEqual(self.found({a - 2: [self.BX_LR, *body]}), {a: (1, "prologue")})
        self.assertEqual(self.found({a - 2: [self.MOVS, *body]}, [(self.DATA + 0x30, a | 1)]), {a: (1, "pointer")})

    def test_a_call_of_one_found(self):
        a, b = self.CODE + 0x20, self.CODE + 0x40
        found = self.found({a: [self.PUSH, *self.bl(a + 2, b), self.POP], b: [self.PUSH, *self.bl(b + 2, self.KNOWN), self.POP]})
        self.assertEqual(found, {a: (1, "prologue"), b: (1, "prologue")})

    def test_what_one_found_calls(self):
        """A function in a gap that a function found calls is one, also when it
        pushes nothing; a call has to stay in the mode of the function."""
        a, leaf, b = self.CODE + 0x20, self.CODE + 0x40, self.CODE + 0x60
        found = self.found({a: [self.PUSH, *self.bl(a + 2, self.KNOWN), *self.bl(a + 6, leaf), self.POP],
                            leaf: [self.MOVS, self.BX_LR]})
        self.assertEqual(found, {a: (1, "prologue"), leaf: (1, "call")})
        parts = self.image({self.KNOWN: [self.PUSH, self.POP], b: [self.PUSH, *self.bl(b + 2, self.KNOWN), self.POP]})
        arm = gaps.Listing({self.KNOWN: (4, 0)}, {}, {self.KNOWN})
        self.assertEqual(gaps.Finder(parts, arm).functions(), {})

    def test_table(self):
        """A pointer next to one to a known function, at the same stride."""
        leaf, lone = self.CODE + 0x20, self.CODE + 0x30
        words = [(self.DATA, self.KNOWN | 1), (self.DATA + 8, leaf | 1), (self.DATA + 0x30, lone | 1)]
        found = self.found({leaf: [self.MOVS, self.BX_LR], lone: [self.MOVS, self.BX_LR]}, words)
        self.assertEqual(found, {leaf: (1, "table")})
        text = list(struct.unpack("<3H", b"abcd\0\0"))      # it decodes, but it is a string
        self.assertEqual(self.found({leaf: text}, words), {})
        self.assertEqual(self.found({leaf: [0x4700, *struct.unpack("<3H", b"bcd\0\0\0")]}, words), {})  # at the odd address
        words[0] = self.DATA, self.KNOWN        # an ARM pointer to a Thumb function
        self.assertEqual(self.found({leaf: [self.MOVS, self.BX_LR]}, words), {})

    def test_pointer(self):
        """A lone pointer is enough for a function that pushes lr."""
        a = self.CODE + 0x20
        self.assertEqual(self.found({a: [self.PUSH, self.MOVS, self.POP]}, [(self.DATA + 0x30, a | 1)]), {a: (1, "pointer")})
        self.assertEqual(self.found({a: [self.PUSH, self.MOVS, self.POP]}, [(self.DATA + 0x30, a)]), {})   # not Thumb

    def test_veneer(self):
        at, target = self.CODE + 0x20, self.CODE + 0x40
        veneer = list(struct.unpack("<4H", struct.pack("<2I", gaps.VENEER, target | 1)))
        self.assertEqual(self.found({at: veneer, target: [self.MOVS, self.BX_LR]}),
                         {at: (0, "veneer"), target: (1, "call")})
        parts = self.image({self.KNOWN: [self.PUSH, self.POP], at: veneer, target: [self.MOVS, self.BX_LR]})
        self.assertEqual(gaps.Finder(parts, self.listing(), read={at + 4}).functions(), {})     # no veneer: no call

    def test_veneer_in_bounds(self):
        """A veneer is held to what any instruction is: it lies in the gap, and
        the word behind it is data that nothing found runs."""
        v = self.CODE + 0x20
        veneer = list(struct.unpack("<4H", struct.pack("<2I", gaps.VENEER, self.KNOWN | 1)))
        words = [(self.DATA, self.KNOWN | 1), (self.DATA + 8, v)]
        self.assertEqual(self.found({v: veneer}, words), {v: (0, "veneer")})
        self.assertEqual(self.found({v: veneer}, data={v + 4: 4}), {v: (0, "veneer")})     # its word is data already
        self.assertEqual(self.found({v: veneer}, words, data={v: 4}), {})              # reached by a table
        self.assertEqual(self.found({v: veneer}, words, avoid=[(v + 4, v + 8)]), {})
        words = [(self.DATA, self.KNOWN | 1), (self.DATA + 8, (v + 4) | 1)]           # the word, run as Thumb
        self.assertEqual(self.found({v: [*veneer, self.BX_LR]}, words), {})

    def test_overlap(self):
        """An instruction that begins in a gap ends in it too, and outside
        what is copied elsewhere."""
        a = self.CODE + 0x20
        code = {a: [self.PUSH, *self.bl(a + 2, self.KNOWN), self.POP]}
        self.assertEqual(self.found(code), {a: (1, "prologue")})
        self.assertEqual(self.found(code, data={a + 4: 2}), {})        # the second half of the call
        self.assertEqual(self.found(code, avoid=[(a + 6, a + 8)]), {})

    def test_literal_of_another(self):
        """Two found in one round: what one loads as data the other runs."""
        a, b = self.CODE + 0x20, self.CODE + 0x40
        code = {b: [self.PUSH, *self.bl(b + 2, self.KNOWN), self.POP]}
        self.assertEqual(self.found({**code, a: [self.PUSH, 0x4808, *self.bl(a + 4, self.KNOWN), self.POP]}), {})
        self.assertEqual(self.found({**code, a: [self.PUSH, 0x4806, *self.bl(a + 4, self.KNOWN), self.POP]}),
                         {a: (1, "prologue"), b: (1, "prologue")})      # the word before it

    def test_calls_of_those_dropped(self):
        """A call holds only if what it calls is still there at the end."""
        a, c = self.CODE + 0x20, self.CODE + 0x40
        words = [(self.DATA, self.KNOWN | 1), (self.DATA + 4, (a + 6) | 1)]
        found = self.found({a: [self.PUSH, *self.bl(a + 2, self.KNOWN), self.MOVS, self.POP],
                            c: [self.PUSH, *self.bl(c + 2, a + 6), self.POP]}, words)
        self.assertEqual(found, {a: (1, "prologue")})

    def test_flow_has_to_be_sound(self):
        a, b, c = self.CODE + 0x20, self.CODE + 0x40, self.CODE + 0x60
        found = self.found({a: [self.PUSH, *self.bl(a + 2, self.KNOWN), 0xe7fe + 0, self.POP],
                            b: [self.PUSH, *self.bl(b + 2, self.KNOWN), 0xe000 | 6, self.POP],     # b into data
                            c: [self.PUSH, *self.bl(c + 2, self.KNOWN), 0xde00]},                  # undefined
                           data={b + 0x14: 4})
        self.assertEqual(found, {a: (1, "prologue")})

    def test_running_into_a_function(self):
        """Code that runs into the start of a known function: which of the two
        starts is right is left open."""
        a = self.CODE + 0x20
        parts = self.image({self.KNOWN: [self.PUSH, self.POP], a: [self.MOVS, self.PUSH, self.POP]},
                           [(self.DATA, self.KNOWN | 1), (self.DATA + 4, a | 1)])
        listing = gaps.Listing({**self.listing().code, a + 2: (2, 1), a + 4: (2, 1)}, {}, {self.KNOWN, a + 2})
        self.assertEqual(gaps.Finder(parts, listing).functions(), {})
        listing.functions.remove(a + 2)
        self.assertEqual(gaps.Finder(parts, listing).functions(), {a: (1, "table")})

    def test_one_inside_another(self):
        """A table points into the middle of a function: that is no start."""
        a = self.CODE + 0x20
        words = [(self.DATA, self.KNOWN | 1), (self.DATA + 4, (a + 6) | 1)]
        found = self.found({a: [self.PUSH, *self.bl(a + 2, self.KNOWN), self.MOVS, self.POP]}, words)
        self.assertEqual(found, {a: (1, "prologue")})

    def test_reason_again(self):
        """What is left keeps its reason if it still holds, or gets the one it
        still has."""
        a, b = self.CODE + 0x20, self.CODE + 0x60
        words = [(self.DATA, self.KNOWN | 1), (self.DATA + 0x20, (a + 6) | 1), (self.DATA + 0x24, b | 1)]
        found = self.found({a: [self.PUSH, *self.bl(a + 2, self.KNOWN), self.MOVS, self.POP],
                            b: [self.PUSH, self.MOVS, self.POP]}, words)
        self.assertEqual(found, {a: (1, "prologue"), b: (1, "pointer")})      # not next to a function any more

    def test_avoid(self):
        a = self.CODE + 0x20
        self.assertEqual(self.found({a: [self.PUSH, *self.bl(a + 2, self.KNOWN), self.POP]}, avoid=[(a, a + 8)]), {})

    def test_read_as_data(self):
        """Bytes a run reads are no code, unless what reads them reads code
        that ran as well: a copy or a checksum."""
        a = self.CODE + 0x20
        blocks = [(self.KNOWN, 1, 4, 1)]
        reads = [("ps.bin", 0x100, a + 2, 2),                                       # reads data only
                 ("ps.bin", 0x200, self.KNOWN, 4), ("ps.bin", 0x200, a + 4, 4),     # a copy
                 ("boot1", 0x300, a + 0x10, 1)]
        self.assertEqual(gaps.read_as_data(reads, blocks), {a + 2, a + 3, a + 0x10})
        self.assertEqual(gaps.merged([(4, 8), (0, 2), (2, 3), (6, 10)]), [(0, 3), (4, 10)])
        code = {a: [self.PUSH, *self.bl(a + 2, self.KNOWN), self.POP]}
        parts = self.image({self.KNOWN: [self.PUSH, self.POP], **code})
        self.assertEqual(gaps.Finder(parts, self.listing(), read={a + 3}).functions(), {})
        self.assertEqual(gaps.Finder(parts, self.listing(), read={a + 8}).functions(), {a: (1, "prologue")})
        veneer = list(struct.unpack("<4H", struct.pack("<2I", gaps.VENEER, self.KNOWN | 1)))
        parts = self.image({self.KNOWN: [self.PUSH, self.POP], a: veneer})
        self.assertEqual(gaps.Finder(parts, self.listing()).functions(), {a: (0, "veneer")})
        self.assertEqual(gaps.Finder(parts, self.listing(), read={a + 4}).functions(), {})

    def test_running_into_code_that_ran(self):
        """What ran is the flow of a function that ran: one found doesn't run
        into it, though it may jump to it, as to an epilogue shared."""
        a, b = self.CODE + 0x20, self.CODE + 0x40
        tail = a + 6                # pop {r4, pc} of a function known, which ran
        jump = 0xe000 | (tail - (b + 10)) >> 1 & 0x7ff
        parts = self.image({self.KNOWN: [self.PUSH, self.POP], a: [self.PUSH, *self.bl(a + 2, self.KNOWN), self.POP],
                            b: [self.PUSH, *self.bl(b + 2, self.KNOWN), jump]})
        listing = gaps.Listing({**self.listing().code, tail: (2, 1)}, {}, {self.KNOWN})
        both = {a: (1, "prologue"), b: (1, "prologue")}
        self.assertEqual(gaps.Finder(parts, listing).functions(), both)
        self.assertEqual(gaps.Finder(parts, listing, ran=[(self.KNOWN, 4)]).functions(), both)
        self.assertEqual(gaps.Finder(parts, listing, ran=[(tail - 4, 8), (tail, 2)]).functions(), {b: (1, "prologue")})
        # undefined, yet it ran: one runs into it, the other jumps to it
        self.assertEqual(gaps.Finder(parts, self.listing(), ran=[(tail, 2)]).functions(), {b: (1, "prologue")})

    def test_images(self):
        """What the first boot stage's table copies, by the handler that copies."""
        flash = bytearray(tracks.BOOT_TABLE + 16 * tracks.ENTRIES)
        rows = [(0x5000, 0x04230000, 0x100, tracks.COPY), (0x6000, 0x40000000, 0x20, tracks.COPY + 4),
                (0x5100, 0x40000100, 8, tracks.COPY)]
        for i, row in enumerate(rows):
            struct.pack_into("<4I", flash, tracks.BOOT_TABLE + 16 * i, *row)
        self.assertEqual(tracks.images([segments.Segment("ps", 0, segments.PF_R | segments.PF_X, bytes(flash))]),
                         [(0x5000, 0x5100), (0x5100, 0x5108)])
        self.assertEqual(tracks.images(self.image({})), [])

    def test_switch(self):
        """A call of the switch helper goes on at its cases, when its table is
        known."""
        a, helper = self.CODE + 0x20, self.CODE + 0x100
        parts = self.image({self.KNOWN: [self.PUSH, self.POP], a: [self.PUSH, *self.bl(a + 2, helper), 0x0201, self.POP]})
        listing = gaps.Listing({**self.listing().code, helper: (4, 0)}, {}, {self.KNOWN, helper})
        self.assertEqual(gaps.Finder(parts, listing, {helper}).functions(), {})
        code = [self.PUSH, *self.bl(a + 2, self.KNOWN), *self.bl(a + 6, helper), 0x0201, self.POP]
        parts = self.image({self.KNOWN: [self.PUSH, self.POP], a: code})
        self.assertEqual(gaps.Finder(parts, listing, {helper}).functions(), {})              # a table nobody found
        cases = {a + 6: (a + 10, 2, [a + 12])}
        self.assertEqual(gaps.Finder(parts, listing, {helper}, switches=cases).functions(), {a: (1, "prologue")})
        cases = {a + 6: (a + 10, 2, [a + 10])}                                              # a case in the table
        self.assertEqual(gaps.Finder(parts, listing, {helper}, switches=cases).functions(), {})
        self.assertEqual(gaps.plan({a: (1, "prologue"), self.CODE: (0, "veneer")}),
                         f"entry\t{self.CODE:#x}\t0\nentry\t{a:#x}\t1\n")

    def test_data(self):
        """Data in the gaps: what the runs read, what is referred to and is
        text or pointers, padding up to a word and fill."""
        C, D = self.CODE, self.DATA
        kern = bytearray(0x200)
        kern[0:4] = struct.pack("<2H", self.PUSH, self.POP)
        text = {0x20: b"ab\0", 0x30: "ab".encode("utf-16-le") + b"\0\0", 0x50: b"\x01\x02\0", 0xd0: b"cd\0", 0xe0: b"ef\0",
                0x70: b"k\0", 0x74: b"m\0", 0x78: b"no\0"}
        for at, value in text.items():
            kern[at:at + len(value)] = value
        struct.pack_into("<3I", kern, 0x40, C + 0x100, D + 5, 5)        # two pointers, then a number
        struct.pack_into("<I", kern, 0x60, C + 0x100)                    # one, that only a word points to
        kern[0x90:0x90 + 20] = b"\xff" * 20
        kern[0xb0:0xb0 + 8] = b"\xff" * 8                                 # too little to be fill
        ps = bytearray(0x200)
        ps[0x100:0x103] = ps[0x120:0x123] = b"gh\0"
        parts = [segments.Segment("ps", 0, segments.PF_R | segments.PF_X, bytes(ps)),
                 segments.Segment("kern", C, segments.PF_R | segments.PF_X, bytes(kern)),
                 segments.Segment("kern_data2", D, segments.PF_R | segments.PF_W, bytes(0x40))]
        refs = {C + at: [(C, False)] for at in (0x20, 0x30, 0x40, 0x50, 0xe0)}
        refs |= {C + 0xd0: [(D + 8, False)],            # from what isn't counted
                 0x100: [(C, False)],                   # a number as likely
                 0x120: [(C + 2, False), (C, True)],
                 C + 0x70: [(0x40, False)],             # one letter, and no code takes it
                 C + 0x74: [(C, False)],
                 C + 0x78: [(C, True)],                 # read: a value, not text
                 C + 0x60: [(0x40, False)]}
        listing = gaps.Listing({self.KNOWN: (2, 1), self.KNOWN + 2: (2, 1), C + 0x80: (2, 1), C + 0x84: (2, 1),
                                C + 0x1fc: (2, 1)}, {}, {self.KNOWN, C + 0x80}, set(), refs)
        reads = [(C + 0xc0, 4), (C + 0xc2, 4), (self.KNOWN, 2), (C + 0x7e, 4)]     # the last one ends in code
        found = gaps.data(parts, listing, reads, [(C + 0xe0, C + 0xe8)], ["ps", "kern"])
        self.assertEqual(found, [(0x120, 3, "string"), (C + 0x20, 3, "string"), (C + 0x30, 6, "unicode"),
                                 (C + 0x40, 8, "pointers"), (C + 0x74, 2, "string"), (C + 0x7e, 2, "read"),
                                 (C + 0x82, 2, "padding"), (C + 0x90, 20, "fill"), (C + 0xc0, 6, "read")])
        # zeros at the end of the segment are no padding: nothing is defined after them
        flowing = gaps.data(parts, listing._replace(flows={0x130}), reads, [(C + 0xe0, C + 0xe8)], ["ps", "kern"])
        self.assertEqual(flowing, [x for x in found if x[0] != 0x120])      # a function's flow goes into that gap
        ran = gaps.data(parts, listing._replace(flows={C + 0xe2}), reads, [(C + 0xe0, C + 0xe8)], ["ps", "kern"])
        self.assertEqual(ran, [x for x in found if x[0] not in (C + 0x90, C + 0xc0)])  # into code that ran, in the gap
        # a read across two segments that touch is data in each
        touching = [segments.Segment("ps", 0, segments.PF_R | segments.PF_X, bytes(0x10)),
                    segments.Segment("kern", 0x10, segments.PF_R | segments.PF_X, bytes(0x10))]
        self.assertEqual(gaps.data(touching, gaps.Listing({}, {}, set(), set(), {}), [(0xe, 4)]),
                         [(0xe, 2, "read"), (0x10, 2, "read")])
        self.assertEqual(gaps.plan({}, found[:1]), "data\t0x120\t3\tstring\n")
        everything = gaps.data(parts, listing)          # every reference counts, nothing is left out
        self.assertIn((C + 0xd0, 3, "string"), everything)
        self.assertIn((C + 0xe0, 3, "string"), everything)

    def test_grow(self):
        """tools/tracks.py gives the main program what it finds, round by round,
        until there is no more."""
        a = self.CODE + 0x20
        program = segments.Program(ledger.MAIN, self.image({self.KNOWN: [self.PUSH, self.POP],
                                                            a: [self.PUSH, *self.bl(a + 2, self.KNOWN), self.POP]}), [], [])
        listings = [self.listing(), gaps.Listing({**self.listing().code, a: (2, 1), a + 2: (4, 1), a + 6: (2, 1)}, {},
                                                 {self.KNOWN, a})]
        plans = []

        def run(script, *args, answer):
            if script == "Stats.java":          # the computed calls: none here
                answer.write_text("")
                return
            plans.append(Path(args[0]).read_text())
            listing = listings[min(len(plans), len(listings)) - 1]
            answer.write_text("".join(f"code\t{at:08x}\t{size}\t{thumb}\n" for at, (size, thumb) in listing.code.items()) +
                              "".join(f"function\t{at:08x}\n" for at in listing.functions))

        with tempfile.TemporaryDirectory() as tmp:
            tracks.grow(Steps(run), program, Path(tmp))
            self.assertEqual(plans, ["", f"entry\t{a:#x}\t1\n", ""])     # then the data: none here
            more = iter(range(a, a + 0x100, 2))
            with (mock.patch.object(gaps.Finder, "functions", lambda _: {next(more): (1, "table")}),
                  mock.patch.object(tracks, "ROUNDS", 2), self.assertRaisesRegex(SystemExit, "after 2 rounds")):
                tracks.grow(Steps(run), program, Path(tmp))
            plans.clear()
            tracks.grow(Steps(run), program, Path(tmp), [(a + 4, 1)])      # read as data
            self.assertEqual(plans, ["", f"data\t{a + 4:#x}\t1\tread\n"])
            plans.clear()
            tracks.grow(Steps(run), program, Path(tmp), [(a + 4, 1)], [(a + 4, 2)])      # and it ran
            self.assertEqual(plans, ["", ""])
            listings.pop()          # it never takes the function: it is asked once
            plans.clear()
            tracks.grow(Steps(run), program, Path(tmp))
            self.assertEqual(plans, ["", f"entry\t{a:#x}\t1\n", ""])

    def test_grow_shared(self):
        """Two builds that reach the same listings work out what they hold once,
        and each gives Ghidra the same."""
        a = self.CODE + 0x20
        program = segments.Program(ledger.MAIN, self.image({self.KNOWN: [self.PUSH, self.POP],
                                                            a: [self.PUSH, *self.bl(a + 2, self.KNOWN), self.POP]}), [], [])
        listings = [self.listing(), gaps.Listing({**self.listing().code, a: (2, 1), a + 2: (4, 1), a + 6: (2, 1)}, {},
                                                 {self.KNOWN, a})]

        def ghidra(plans):
            def run(script, *args, answer):
                if script == "Stats.java":
                    answer.write_text("")
                    return
                plans.append(Path(args[0]).read_text())
                listing = listings[min(len(plans), len(listings)) - 1]
                answer.write_text("".join(f"code\t{at:08x}\t{size}\t{thumb}\n" for at, (size, thumb) in listing.code.items()) +
                                  "".join(f"function\t{at:08x}\n" for at in listing.functions))
            return Steps(run)
        functions, data = mock.Mock(wraps=gaps.Finder.functions, autospec=True), mock.Mock(wraps=gaps.data)
        with (tempfile.TemporaryDirectory() as tmp, mock.patch.object(gaps.Finder, "functions", lambda self: functions(self)),
              mock.patch.object(gaps, "data", data)):
            shared, first, second = tracks.Shared(), [], []
            (Path(tmp) / "1").mkdir(), (Path(tmp) / "2").mkdir()
            tracks.grow(ghidra(first), program, Path(tmp) / "1", shared=shared)
            tracks.grow(ghidra(second), program, Path(tmp) / "2", shared=shared)
            self.assertEqual(first, ["", f"entry\t{a:#x}\t1\n", ""])
            self.assertEqual(second, first)
            self.assertEqual((functions.call_count, data.call_count), (2, 1))      # one for each listing
            tracks.grow(ghidra([]), program, Path(tmp) / "1")      # not shared: worked out again
            self.assertEqual((functions.call_count, data.call_count), (4, 2))
            other, plans = list(listings), []
            listings[0] = listings[1]           # another build reaches another listing at first
            tracks.grow(ghidra(plans), program, Path(tmp) / "2", shared=shared)
            self.assertEqual(plans, ["", ""])     # what it holds, not what the first build found
            self.assertEqual((functions.call_count, data.call_count), (5, 3))
            listings[:] = other

    def test_parse_bin(self):
        """GRW1 binary listings parse identically to text listings."""
        text = ("code\t04000000\t2\t1\t1\n"
                "code\t04000004\t4\t0\t0\n"
                "data\t04000100\t8\n"
                "function\t04000000\n"
                "flow\t04000008\n"
                "ref\t04000100\t04000000\t1\n"
                "ref\t04000100\t04000004\t0\n")
        raw = (b"GRW1" + struct.pack("<5I", 2, 1, 1, 1, 2)
               + struct.pack("<IBBBx", 0x04000000, 2, 1, 1)
               + struct.pack("<IBBBx", 0x04000004, 4, 0, 0)
               + struct.pack("<II", 0x04000100, 8)
               + struct.pack("<I", 0x04000000)
               + struct.pack("<I", 0x04000008)
               + struct.pack("<IIB3x", 0x04000100, 0x04000000, 1)
               + struct.pack("<IIB3x", 0x04000100, 0x04000004, 0))
        self.assertEqual(gaps.parse(raw), gaps.parse(text))
        self.assertEqual(gaps.parse(text.encode()), gaps.parse(text))

    def test_units_overlaps_and_lazy_regs(self):
        """Units.overlaps matches per-byte at() checks, and lazy regs_access works."""
        u = gaps.Units({0x100: (4, 0), 0x108: (2, 1), 0x110: 8})
        for start in range(0xfc, 0x11c):
            for size in (2, 4):
                want = any(u.at(b) is not None for b in range(start, start + size))
                self.assertEqual(u.overlaps(start, start + size), want)
                want_skip = any(u.at(b) not in (None, 0x100) for b in range(start, start + size))
                self.assertEqual(u.overlaps(start, start + size, skip=0x100), want_skip)
        # ARM `add r0, r1, r2` (0xe0810002): decode with need_regs=False then call regs_access()
        seg = segments.Segment("kern", 0x04000000, segments.PF_R | segments.PF_X, struct.pack("<I", 0xe0810002))
        img_lazy, img_eager = gaps.Image([seg]), gaps.Image([seg])
        ins_lazy = img_lazy.decode(0x04000000, 0, need_regs=False)
        ins_eager = img_eager.decode(0x04000000, 0, need_regs=True)
        self.assertEqual(ins_lazy.regs_access(), ins_eager.regs_access())

    def test_parse_grw2_unreferenced_data(self):
        """GRW2 binary and text listings record unreferenced defined data."""
        text = ("code\t04000000\t2\t1\t1\n"
                "data\t04000100\t4\t1\n"
                "data\t04000104\t4\t0\n"
                "function\t04000000\n")
        raw = (b"GRW2" + struct.pack("<5I", 1, 2, 1, 0, 0)
               + struct.pack("<IBBBx", 0x04000000, 2, 1, 1)
               + struct.pack("<IIB3x", 0x04000100, 4, 1)
               + struct.pack("<IIB3x", 0x04000104, 4, 0)
               + struct.pack("<I", 0x04000000))
        parsed = gaps.parse(raw)
        self.assertEqual(parsed, gaps.parse(text))
        self.assertEqual(parsed.unreferenced_data, frozenset({0x04000104}))

    def test_clear_unreferenced_data(self):
        """Unreferenced analysis data under a sound flow is cleared; referenced,
        read or protected data is not."""
        a = self.CODE + 0x20
        parts = self.image({self.KNOWN: [self.PUSH, self.POP],
                            a: [self.PUSH, *self.bl(a + 2, self.KNOWN), self.MOVS, self.MOVS, self.POP]})
        # Referenced data at a + 6 blocks the flow
        referenced = gaps.Listing({self.KNOWN: (2, 1), self.KNOWN + 2: (2, 1)}, {a + 6: 4}, {self.KNOWN})
        self.assertEqual(gaps.Finder(parts, referenced).functions(), {})
        # Unreferenced data at a + 6 is cleared
        unref = referenced._replace(unreferenced_data=frozenset({a + 6}))
        finder = gaps.Finder(parts, unref)
        self.assertEqual(finder.functions(), {a: (1, "prologue")})
        self.assertEqual(finder.cleared, [(a + 6, 4)])
        # Read as data or protected: not cleared
        self.assertEqual(gaps.Finder(parts, unref, read={a + 6}).functions(), {})
        self.assertEqual(gaps.Finder(parts, unref, protected=[(a + 6, a + 10)]).functions(), {})

    def test_blocked_flows(self):
        """An existing function whose flow hits unreferenced data gets cleared and resumed."""
        a = self.CODE + 0x20
        parts = self.image({self.KNOWN: [self.PUSH, self.POP],
                            a: [self.PUSH, self.MOVS, self.MOVS, *self.bl(a + 6, self.KNOWN), self.POP]})
        code = {self.KNOWN: (2, 1), self.KNOWN + 2: (2, 1), a: (2, 1)}
        listing = gaps.Listing(code, {a + 2: 4}, {self.KNOWN, a}, unreferenced_data=frozenset({a + 2}))
        clearable = gaps.Units({a + 2: 4})
        clear, resume = gaps.blocked_flows(gaps.Image(parts), listing, clearable)
        self.assertEqual(clear, [(a + 2, 4)])
        self.assertEqual(resume, [(a + 2, 1, a)])
        self.assertIn(f"resume\t{a + 2:#x}\t1\t{a:#x}\n", gaps.plan({}, clear=clear, resume=resume))

    def test_noreturn_in_flow(self):
        """An unconditional call to a non-returning function does not fall through
        into the next function."""
        a, nr, nxt = self.CODE + 0x20, self.CODE + 0x40, self.CODE + 0x26
        parts = self.image({self.KNOWN: [self.PUSH, self.POP],
                            a: [self.PUSH, *self.bl(a + 2, nr)],
                            nxt: [self.PUSH, self.POP],
                            nr: [0xe7fe]})
        code = {self.KNOWN: (2, 1), self.KNOWN + 2: (2, 1),
                nr: (2, 1), nxt: (2, 1), nxt + 2: (2, 1)}
        listing = gaps.Listing(code, {}, {self.KNOWN, nr, nxt})
        self.assertEqual(gaps.Finder(parts, listing).functions(), {})
        self.assertEqual(gaps.Finder(parts, listing, noreturn={nr}).functions(), {a: (1, "prologue")})

    def test_shared_epilogue_that_ran(self):
        """Falling into a shared epilogue that ran stands when nothing before it
        in the listing or runs fell into it; falling into non-epilogue ran code fails."""
        a = self.CODE + 0x20
        tail = a + 6
        parts = self.image({self.KNOWN: [self.PUSH, self.POP],
                            a: [self.PUSH, *self.bl(a + 2, self.KNOWN), 0xb001, self.POP]})
        listing = gaps.Listing({**self.listing().code, tail: (2, 1), tail + 2: (2, 1)}, {}, {self.KNOWN})
        self.assertEqual(gaps.Finder(parts, listing, ran=[(tail, 4)]).functions(), {a: (1, "prologue")})
        # If tail is a non-epilogue instruction (movs r0, #1; pop), falling into ran code still fails
        parts_body = self.image({self.KNOWN: [self.PUSH, self.POP],
                                 a: [self.PUSH, *self.bl(a + 2, self.KNOWN), self.MOVS, self.POP]})
        self.assertEqual(gaps.Finder(parts_body, listing, ran=[(tail, 4)]).functions(), {})
        # If tail is a function start, falling into it still fails
        fn_listing = listing._replace(functions={self.KNOWN, tail})
        self.assertEqual(gaps.Finder(parts, fn_listing, ran=[(tail, 4)]).functions(), {})

    def test_loose_and_pushed_entry(self):
        """Loose functions with evidence are promoted, wrong-mode loose code under
        a sound flow is cleared, and calls to a tail-called pushed entry succeed."""
        a, b, pushed = self.CODE + 0x20, self.CODE + 0x40, self.CODE + 0x60
        parts = self.image({self.KNOWN: [self.PUSH, self.POP],
                            a: [self.PUSH, *self.bl(a + 2, self.KNOWN), self.POP],
                            b: [self.PUSH, *self.bl(b + 2, self.KNOWN), *self.bl(b + 6, pushed), self.POP],
                            pushed - 2: [self.POP, self.PUSH, self.POP]})
        # a is loose code pointed to by a word -> promoted
        loose_code = {**self.listing().code, a: (2, 1), a + 2: (4, 1), a + 6: (2, 1),
                      pushed - 2: (2, 1), pushed: (2, 1), pushed + 2: (2, 1)}
        listing = gaps.Listing(loose_code, {}, {self.KNOWN}, loose={a, a + 2, a + 6})
        self.assertEqual(gaps.Finder(parts, listing).functions(),
                         {a: (1, "prologue"), b: (1, "prologue"), pushed: (1, "call")})
        # Wrong-mode loose ARM instruction over a + 2 is cleared under a's Thumb flow
        wm_parts = self.image({self.KNOWN: [self.PUSH, self.POP],
                               a: [self.PUSH, *self.bl(a + 2, self.KNOWN), self.POP]})
        wrong_mode = {**self.listing().code, a + 2: (4, 0)}
        wm_listing = gaps.Listing(wrong_mode, {}, {self.KNOWN}, loose={a + 2})
        finder = gaps.Finder(wm_parts, wm_listing)
        self.assertEqual(finder.functions(), {a: (1, "prologue")})
        self.assertEqual(finder.cleared, [(a + 2, 4)])

    def test_inline_and_arm_switches(self):
        """Inline Thumb halfword switches and ARM pc-relative jump tables are
        recovered, and far-jump labels stay inside the function."""
        a = self.CODE + 0x20
        # cmp r3, #2; blo +2 (skip 4-byte bl); bl far_end; lsls r3,r3,#1; add r3,pc; ldrh r3,[r3,#4]; lsls r3,r3,#1; add pc,r3
        add_pc = a + 2 + 4 + 2 + 2 + 4 + 8          # a + 0x16
        table = add_pc + 2                           # a + 0x18 (4 bytes -> ends at a + 0x1c)
        case0, case1, far_end = table + 4, table + 6, table + 8
        body = [self.PUSH, *self.bl(a + 2, self.KNOWN),
                0x2b02, 0xd301, *self.bl(a + 10, far_end),
                0x005b, 0x447b, 0x889b, 0x005b, 0x449f,
                (case0 - (add_pc + 4)) >> 1, (case1 - (add_pc + 4)) >> 1,
                self.POP, self.POP, self.POP]
        parts = self.image({self.KNOWN: [self.PUSH, self.POP], a: body})
        sw = list(tracks.inline_switches(parts))
        self.assertEqual(sw, [(add_pc, table, 4, [case0, case1])])
        cases = {site: (tbl, sz, tgts) for site, tbl, sz, tgts in sw}
        self.assertEqual(gaps.Finder(parts, self.listing(), switches=cases, far_jumps={far_end}).functions(),
                         {a: (1, "prologue")})
        # ARM relative jump table
        buf = bytearray(0x40)
        struct.pack_into("<2i", buf, 0x20, 0x08, -4)
        arm_parts = [segments.Segment("kern", self.CODE, segments.PF_R | segments.PF_X, bytes(buf))]
        with mock.patch.object(tracks, "ARM_SWITCHES", ((self.CODE + 0x08, self.CODE + 0x20, 8),)):
            self.assertEqual(list(tracks.arm_switches(arm_parts)),
                             [(self.CODE + 0x08, self.CODE + 0x20, 8, [self.CODE + 0x0c, self.CODE + 0x18])])


class GapsReport(unittest.TestCase):
    """tools/gaps_report.py: what is still undefined, by segment and kind."""
    PS, KERN = 0x00000000, 0x04000000

    def parts(self, ps=b"", kern=b""):
        return [segments.Segment("ps", self.PS, segments.PF_R | segments.PF_X, ps.ljust(0x100, b"\x11")),
                segments.Segment("kern", self.KERN, segments.PF_R | segments.PF_X, kern.ljust(0x100, b"\x11")),
                segments.Segment("rsrc", 0x08500000, segments.PF_R, struct.pack("<I", self.KERN + 0xf0))]

    def test_kinds(self):
        """Each undefined range gets the first kind that holds: an image,
        bytes only copies read, then its gap's kind."""
        K = self.KERN
        kern = bytearray(b"\x11" * 0x100)
        kern[0x10:0x18] = bytes(8)                                  # zeros
        kern[0x40:0x42] = struct.pack("<H", 0xb510)                 # a push of lr, in Thumb
        struct.pack_into("<I", kern, 0x58, K + 0x88)                 # a word outside code that points into a gap
        struct.pack_into("<I", kern, 0x9c, K + 0xc0)                 # one whose upper half is code
        code = {K: (4, 0), K + 0x18: (4, 0), K + 0x20: (4, 0), K + 0x30: (4, 0), K + 0x38: (4, 0), K + 0x48: (4, 0),
                K + 0x50: (4, 0), K + 0x60: (4, 0), K + 0x80: (4, 0), K + 0x90: (4, 0), K + 0x9e: (2, 1)}
        listing = gaps.Listing(code, {K + 0x28: 4, self.PS + 0x80: 0x80}, {K}, set(), {K + 0x24: [(K, True)]}, {K + 0x34})
        ps = bytearray(0x100)
        ps[0x10:0x14] = b"\x22" * 4
        reads = [("ps.bin", 0x500, self.PS + 0x10, 4),                                     # a copy: it reads code that ran
                 ("ps.bin", 0x500, K, 4), ("ps.bin", 0x600, self.PS + 0x14, 2)]            # data only
        blocks = [(K, 0, 4, 1)]
        ranges = gaps_report.classify(self.parts(bytes(ps), bytes(kern)), listing, reads, blocks, [(self.PS + 0x40, self.PS + 0x48)])
        self.assertEqual(ranges, [
            (self.PS, self.PS + 0x10, "ps", "zeros"),
            (self.PS + 0x10, self.PS + 0x14, "ps", "copied"),
            (self.PS + 0x14, self.PS + 0x40, "ps", "zeros"),          # the gap is not all zeros, but the rest is
            (self.PS + 0x40, self.PS + 0x48, "ps", "image"),
            (self.PS + 0x48, self.PS + 0x80, "ps", "zeros"),
            (K + 4, K + 0x18, "kern", "none"),                        # not all zeros
            (K + 0x1c, K + 0x20, "kern", "none"),
            (K + 0x24, K + 0x28, "kern", "referred"),
            (K + 0x2c, K + 0x30, "kern", "none"),
            (K + 0x34, K + 0x38, "kern", "flow"),
            (K + 0x3c, K + 0x48, "kern", "push"),
            (K + 0x4c, K + 0x50, "kern", "none"),
            (K + 0x54, K + 0x60, "kern", "none"),
            (K + 0x64, K + 0x80, "kern", "none"),
            (K + 0x84, K + 0x90, "kern", "pointed"),
            (K + 0x94, K + 0x9e, "kern", "none"),
            (K + 0xa0, K + 0x100, "kern", "none")])                   # what rsrc points to doesn't count
        with mock.patch.object(gaps_report, "BLOB", 0x40):
            ranges = gaps_report.classify(self.parts(bytes(ps), bytes(kern)), listing, reads, blocks)
            self.assertEqual(ranges[-1], (K + 0xa0, K + 0x100, "kern", "blob"))
        self.assertNotIn("kern_data2", {segment for *_, segment, _ in ranges})

    def test_copied(self):
        """What only copies and checks read; a reader that reads no code that
        ran reads data."""
        reads = [("ps.bin", 1, 0x10, 4), ("ps.bin", 1, 0x100, 4), ("ps.bin", 2, 0x20, 2), ("boot1", 3, 0x30, 1),
                 ("ps.bin", 4, 0x12, 2)]          # data alone, in the middle of a copy's read
        self.assertEqual(gaps_report.copied(reads, [(0x100, 0, 4, 1)]), {0x10, 0x11, 0x100, 0x101, 0x102, 0x103})

    def test_render(self):
        ranges = [(0, 4, "ps", "zeros"), (8, 10, "ps", "none"), (0x04000000, 0x04000010, "kern", "none"),
                  (0x040c0800, 0x040c0801, "kern_data", "none"), (0x08000000, 0x08000400, "user", "blob")]
        lines = gaps_report.render(ranges).splitlines()
        self.assertEqual(lines[0].split(), ["undefined", *gaps_report.KINDS, "all"])
        self.assertEqual(lines[1].split(), ["ps", "0", "0", "4", "0", "0", "0", "0", "0", "2", "6"])
        self.assertEqual(lines[3].split()[0::10], ["kern_data", "1"])
        self.assertEqual(lines[-1].split()[-1], "1,046")             # without kern_data

    def test_listing_of(self):
        """The project is opened read-only, its main program alone, with no plan."""
        asked = []

        def run(project, *args, answer, write=False):
            asked.append((args, write, Path(args[5]).read_text()))
            answer.write_text("code\t04000000\t4\t0\t1\nfunction\t04000000\n")
        with mock.patch.object(headless, "run", run):
            listing = gaps_report.listing_of(Path("p.gpr"))
        self.assertEqual(listing.functions, {0x04000000})
        (args, write, plan), = asked
        self.assertEqual(args[:5], ("-process", ledger.MAIN, "-noanalysis", "-postScript", "Grow.java"))
        self.assertEqual((write, plan), (False, ""))


class GapsEvidence(unittest.TestCase):
    """What the runs and the first boot stage's table show of the gaps."""

    class Engine:
        """A machine for lzma_engine.LzmaEngine: registers, memory to read and write."""
        def __init__(self, memory):
            self.regs, self.memory, self.nblocks, self.written = {}, memory, 0, {}
            self.uc = mock.Mock(mem_write=lambda at, data: self.written.update({at: bytes(data)}))
            self.intc = mock.Mock()

        def read_span(self, address, length=None):
            start, data = next((a, d) for a, d in self.memory.items() if a <= address < a + len(d))
            return data[address - start:][:length]

    def test_engine_inputs(self):
        """The engine notes where each stream it decodes starts and how much
        of it it took."""
        out = bytes(range(64)) * 4
        stream = lzma.compress(out, format=lzma.FORMAT_ALONE)
        machine = self.Engine({0x04000100: stream + b"\xff" * 32})
        engine = lzma_engine.LzmaEngine(machine)
        for register, value in ((lzma_engine.SRC, 0x04000100), (lzma_engine.DST, 0x04100000), (lzma_engine.DST_LEN, len(out))):
            machine.regs[lzma_engine.LZMA_BASE + register] = value
        with contextlib.redirect_stdout(io.StringIO()):
            engine.on_start(lzma_engine.CTRL_START)
        self.assertEqual(machine.written[0x04100000], out)
        self.assertEqual(engine.inputs, {(0x04000100, len(stream))})

    def test_engine_reads(self):
        """What the engine takes of the main program's segments is read, by
        the engine; what it takes of the flash outside them is not."""
        machine = mock.Mock(failed=False, executed=set(), reads=set(), stop_reason="block budget", calls=None,
                            direct=[(0, 0x100), (0x04000000, 0x04001000)])
        machine.lzma.inputs = {(0x04000010, 0x20), (0x00300000, 0x40), (0x04000ff0, 0x20), (0x04000020, 0),
                               (0x10000010, 8), (0x00000020, 8)}
        machine.sources = {0x04000010: 0x04000010, 0x00300000: 0x00300000, 0x04000ff0: 0x04000ff0, 0x04000020: 0x04000020,
                           0x10000010: 0x10, 0x00000020: None}       # through the flash's window; the boot ROM's
        with mock.patch.object(coverage, "Recorder", return_value=machine):
            _, reads, *_ = coverage.record(mock.Mock(), [])
        self.assertEqual(reads, {(*coverage.ENGINE, 0x04000010, 0x20), (*coverage.ENGINE, 0x10, 8)})
        self.assertEqual([coverage.engine_source(a, rom, 0x400000) for a, rom in ((0x10000010, False), (0x20, True), (0x20, False),
                                                                                  (0x04000010, True), (0x40000010, False))],
                         [0x10, None, 0x20, 0x04000010, 0x40000010])
        machine.reads = None            # reads not watched
        with mock.patch.object(coverage, "Recorder", return_value=machine):
            self.assertIsNone(coverage.record(mock.Mock(), [])[1])

    def test_extra_runs_read(self):
        """The extra runs give their reads, and their blocks of the main
        program apart from those of the scenarios."""
        dump, parse = tempfile.TemporaryDirectory(), options.parse_args
        self.addCleanup(dump.cleanup)
        for name in ("flash.bin", "bootrom.bin"):
            (Path(dump.name) / name).touch()

        def record(args, parts):
            if args.keys:               # the extra run presses keys
                return ({(ledger.MAIN, 0x20, 1, 2, 0), ("boot1", 0x30, 0, 4, 0)}, {(ledger.MAIN, 0x22, 0x40, 2)}, "x",
                        collections.Counter({("a",): 1}))
            return {(ledger.MAIN, 0x10, 0, 4, 0)}, {(ledger.MAIN, 0x10, 0x20, 4)}, "block budget", collections.Counter({("b",): 2})
        with (mock.patch.object(coverage, "record", record),
              mock.patch.object(coverage.options, "parse_args", lambda argv: parse(["--dump", dump.name, *argv])),
              mock.patch.object(coverage.segments, "load"),
              mock.patch.object(coverage.regress, "SCENARIOS", {"a": dict(rtc="2026-10-29T09:00:05", keys="", ms=1)}),
              mock.patch.object(coverage, "EXTRA", {"app a": "1:up"}),
              mock.patch.object(coverage.concurrent.futures, "ProcessPoolExecutor", concurrent.futures.ThreadPoolExecutor)):
            blocks, reads, calls = coverage.runs()
        self.assertEqual(blocks, {ledger.MAIN: [(0x10, 0, 4, 0)], coverage.RAN_EXTRA: [(0x20, 1, 2, 0)]})
        self.assertEqual(reads, [(ledger.MAIN, 0x10, 0x20, 4), (ledger.MAIN, 0x22, 0x40, 2)])
        self.assertEqual(calls, collections.Counter({("a",): 1, ("b",): 2}))
        self.assertEqual(tracks.ran_blocks(blocks), [(0x10, 0, 4, 0), (0x20, 1, 2, 0)])
        self.assertEqual(tracks.ran_blocks({ledger.MAIN: [(0x10, 0, 4, 0)]}), [(0x10, 0, 4, 0)])
        # a reader of code that ran in an extra run copies
        reads = [(ledger.MAIN, 0x50, 0x20, 4), (ledger.MAIN, 0x50, 0x60, 4), (ledger.MAIN, 0x70, 0x90, 4)]
        self.assertEqual(gaps.read_as_data(reads, tracks.ran_blocks(blocks)), set(range(0x90, 0x94)))

    def test_boot_images(self):
        """What the first boot stage's table copies and decodes, to where the
        stream ends, is data of the main program, and of no other."""
        packed = bytes([0x60 | 8 | 3, ord("a"), ord("b"), 2])       # two letters, then 6 + 2 more from 2 back
        out, end = flashmap.unpack(packed, 0, 10)
        self.assertEqual((out, end), (b"ab" * 5, 4))
        flash = bytearray(0x5000 + 0x100)
        rows = [(0x4e00, 0x04230000, 0x40, tracks.COPY), (0x4f00, 0x40009000, len(out), tracks.UNPACK),
                (0x4e00, 0x40000100, 8, 0x8b0)]
        for i, row in enumerate(rows):
            struct.pack_into("<4I", flash, tracks.BOOT_TABLE + 16 * i, *row)
        flash[0x4f00:0x4f04] = packed
        parts = [segments.Segment("ps", 0, segments.PF_R | segments.PF_X, bytes(flash))]
        self.assertEqual(tracks.boot_images(parts), [(0x4e00, 0x4e40), (0x4f00, 0x4f04)])
        self.assertEqual(tracks.images(parts), [(0x4e00, 0x4e40)])
        main = segments.Program(ledger.MAIN, parts, [], [])
        lines = [line.split("\t") for line in tracks.plan(main, {ledger.MAIN: []}, Path("in")).splitlines()]
        self.assertIn(["data", "0x4e00", "64"], lines)
        self.assertIn(["data", "0x4f00", "4"], lines)
        other = segments.Program("iram", parts, ["ps"], [])
        self.assertNotIn("0x4f00", tracks.plan(other, {ledger.MAIN: [], "iram": []}, Path("in")))

    def test_extra_calls_start_functions(self):
        """A block the extra runs called starts a function of the main
        program; what they execute is no seed, and starts nothing in another."""
        parts = [segments.Segment("ps", 0, segments.PF_R | segments.PF_X, bytes(0x100))]
        blocks = {ledger.MAIN: [(0x10, 0, 4, 0)], coverage.RAN_EXTRA: [(0x80, 1, 2, 1), (0x90, 0, 4, 0), (0x10, 0, 4, 0)]}
        lines = tracks.plan(segments.Program(ledger.MAIN, parts, [], []), blocks, Path("in")).splitlines()
        self.assertEqual([line for line in lines if line.startswith(("run", "entry"))], ["run\t0x10\t0\t4", "entry\t0x80\t1"])
        other = tracks.plan(segments.Program("iram", parts, ["ps"], []), {**blocks, "iram": []}, Path("in"))
        self.assertNotIn("\t0x80\t", other)

    def test_no_data_where_extra_runs_ran(self):
        """What the extra runs execute gets no data, though the gaps are
        looked at for functions as before."""
        kern = bytearray(0x40)
        kern[0x10:0x20] = b"\xff" * 16
        parts = [segments.Segment("kern", 0x04000000, segments.PF_R | segments.PF_X, bytes(kern))]
        plans = []

        def run(script, *args, answer):
            if script == "Grow.java":
                plans.append(Path(args[0]).read_text())
            answer.write_text("")
        with tempfile.TemporaryDirectory() as tmp:
            tracks.grow(Steps(run), segments.Program(ledger.MAIN, parts, [], []), Path(tmp))
            tracks.grow(Steps(run), segments.Program(ledger.MAIN, parts, [], []), Path(tmp), also=[(0x04000012, 2)])
        self.assertEqual(plans, ["", "data\t0x4000010\t16\tfill\n", "", ""])

    def test_inside(self):
        """Where a function goes on past its checks is in it: the first plan
        that tools/ghidra/Grow.java gets says so, for the places in the program."""
        self.assertEqual(gaps.plan({}, inside=[(0x24, 0x20)]), "inside\t0x24\t0x20\n")
        parts = [segments.Segment("kern", 0x04000000, segments.PF_R | segments.PF_X, bytes(0x100))]
        plans = []

        def run(script, *args, answer):
            if script == "Grow.java":
                plans.append(Path(args[0]).read_text())
            answer.write_text("")
        with (tempfile.TemporaryDirectory() as tmp,
              mock.patch.object(tracks, "INSIDE", {0x04000024: 0x04000020, 0x08000000: 0x08000004})):
            tracks.grow(Steps(run), segments.Program(ledger.MAIN, parts, [], []), Path(tmp))
            tracks.grow(Steps(run), segments.Program("bootrom", parts, [], []), Path(tmp))      # other code there
        self.assertEqual(plans, ["inside\t0x4000024\t0x4000020\n", "", "", ""])

    def test_contradicted(self):
        """Data over bytes that ran, and code in no function over bytes read
        as data, go first; code in a function stays, and so does data that
        nothing ran."""
        listing = gaps.Listing({0x10: (2, 1), 0x12: (2, 1), 0x20: (4, 0)}, {0x30: 4, 0x40: 4}, {0x20}, {0x10, 0x12})
        self.assertEqual(gaps.contradicted(listing, {0x32, 0x22}, {0x13, 0x23}), [(0x12, 2), (0x30, 4)])
        self.assertEqual(gaps.plan({}, clear=[(0x30, 4)]), "clear\t0x30\t4\n")
        kern = bytearray(0x40)
        parts = [segments.Segment("kern", 0x04000000, segments.PF_R | segments.PF_X, bytes(kern))]
        plans = []

        def run(script, *args, answer):
            if script == "Grow.java":
                plans.append(Path(args[0]).read_text())
            answer.write_text("data\t04000010\t4\n" if len(plans) == 1 else "")
        with tempfile.TemporaryDirectory() as tmp:
            tracks.grow(Steps(run), segments.Program(ledger.MAIN, parts, [], []), Path(tmp), also=[(0x04000012, 2)])
        self.assertEqual(plans[:2], ["", "clear\t0x4000010\t4\n"])


class GapsShown(unittest.TestCase):
    """Code and data that the code itself shows in the gaps: whole functions
    after another's end, what copies read, padding to the next unit."""
    K = 0x04000000

    def arm(self, words, at=0, size=0x100):
        data = bytearray(size)
        data[at:at + 4 * len(words)] = struct.pack(f"<{len(words)}I", *words)
        return [segments.Segment("kern", self.K, segments.PF_R | segments.PF_X, bytes(data))]

    def test_copy_load(self):
        """A load is a copy's when the next instruction stores what it
        loaded elsewhere, on the same condition."""
        parts = self.arm([0xe8b15018, 0xe8a05018,     # ldmia r1!, {r3, r4, ip, lr}; stmia r0!, {the same}
                          0x28b15018, 0x28a05018,     # the same, on hs
                          0xe8b15018, 0xe8a04018,     # another list
                          0xe4913004, 0xe4803004,     # ldr r3, [r1], #4; str r3, [r0], #4
                          0xe4913004, 0xe4813004,     # stored where it came from
                          0xe5913000, 0xe5803000,     # ldr r3, [r1]; str r3, [r0]: no step
                          0x28b15018, 0xe8a05018])    # on other conditions
        image = gaps.Image(parts)
        self.assertEqual([gaps.copy_load(image, self.K + 8 * i, 0) for i in range(7)],
                         [True, True, False, True, False, False, False])
        reads = [(ledger.MAIN, self.K, 0x08000000, 16), (ledger.MAIN, self.K + 0x10, 0x08000020, 16),
                 (ledger.MAIN, self.K + 0x18, 0x08000040, 4)]
        blocks = [(self.K, 0, 8, 1), (self.K + 0x10, 0, 8, 0), (self.K + 0x18, 0, 8, 0)]
        self.assertEqual(gaps.copy_reads(image, reads, blocks), [(0x08000000, 16), (0x08000040, 4)])
        self.assertEqual(gaps.copy_reads(image, reads, blocks[:2]), [(0x08000000, 16)])     # one that never ran
        # a read notes where pc was last known: every load after it in its block has to be a copy's
        self.assertEqual(gaps.copy_reads(image, reads, [(self.K, 0, 8, 1), (self.K + 0x18, 0, 0x10, 0)]), [(0x08000000, 16)])
        self.assertEqual(gaps.copy_reads(image, [(ledger.MAIN, self.K + 4, 0x08000000, 4)], [(self.K, 0, 8, 1)]), [])  # no load

    def test_not_a_copy(self):
        """A load into pc, a step of 0, or another read in the block is no copy;
        a step back as far is one."""
        image = gaps.Image(self.arm([0xe8b18008, 0xe8a08008,    # ldmia r1!, {r3, pc}; stmia r0!, {r3, pc}
                                     0xe4913000, 0xe4803000,    # steps of 0
                                     0xe4113004, 0xe4003004,    # ldr r3, [r1], #-4; str r3, [r0], #-4
                                     0xe8b15018, 0xe8a05018,    # a copy's pair
                                     0xe9115018]))              # then ldmdb r1, {r3, r4, ip, lr}
        self.assertEqual([gaps.copy_load(image, self.K + 8 * i, 0) for i in range(4)], [False, False, True, True])
        reads = [(ledger.MAIN, self.K + 0x18, 0x08000000, 16)]
        self.assertEqual(gaps.copy_reads(image, reads, [(self.K + 0x18, 0, 8, 0)]), [(0x08000000, 16)])
        self.assertEqual(gaps.copy_reads(image, reads, [(self.K + 0x18, 0, 12, 0)]), [])     # with the ldmdb
        image = gaps.Image(self.arm([0xe59f3000, 0xe8b15018, 0xe8a05018]))      # ldr r3, [pc]: a literal, then a copy
        self.assertEqual(gaps.copy_reads(image, [(ledger.MAIN, self.K, 0x08000000, 4)], [(self.K, 0, 12, 0)]), [])

    def test_copied_data(self):
        """What copies read in a gap is data, after what is read as data, and
        not where something ran."""
        parts = self.arm([], size=0x40)
        listing = gaps.Listing({self.K: (4, 0), self.K + 0x3c: (4, 0)}, {}, {self.K, self.K + 0x3c})
        found = gaps.data(parts, listing, [(self.K + 0x10, 4)], [(self.K + 0x28, self.K + 0x2c)],
                          copies=[(self.K + 0x8, 0x10), (self.K + 0x20, 0x10), (self.K + 0x3c, 4)])
        self.assertEqual(found, [(self.K + 8, 8, "copied"), (self.K + 0x10, 4, "read"), (self.K + 0x14, 4, "copied"),
                                 (self.K + 0x20, 8, "copied"), (self.K + 0x2c, 4, "copied")])

    def test_padding(self):
        """Fewer than 4 zeros alone between units are padding when they reach
        the next unit at an alignment they are shorter than: a 2-byte
        instruction after a byte, too."""
        parts = self.arm([], size=0x80)
        code = {self.K: (4, 0), self.K + 8: (4, 0), self.K + 0x10: (4, 0), self.K + 0x16: (2, 1), self.K + 0x20: (4, 0),
                self.K + 0x40: (4, 0), self.K + 0x7c: (4, 0)}
        listing = gaps.Listing(code, {self.K + 0xd: 1, self.K + 0x14: 1, self.K + 0x4a: 1, self.K + 0x48: 1}, set(code))
        found = [x for x in gaps.data(parts, listing) if x[2] == "padding"]
        self.assertEqual(found, [(self.K + 0xe, 2, "padding"), (self.K + 0x15, 1, "padding")])
        # not: 4 to one at 8, 1 byte to an odd address, 8 to one at 32, 28; 1 byte to a byte of data at a halfword

    def test_whole(self):
        """A function right after the end of another's code is one when all
        it spans is its own, and it calls known functions only."""
        g = Gaps()
        a = g.CODE + 0x20
        body = [g.MOVS, g.PUSH, *g.bl(a + 4, g.KNOWN), g.POP]
        parts = g.image({g.KNOWN: [g.PUSH, g.POP], a - 2: [g.POP], a: body})
        listing = gaps.Listing({**g.listing().code, a - 2: (2, 1)}, {}, {g.KNOWN})
        self.assertEqual(gaps.Finder(parts, listing).functions(), {a: (1, "whole")})
        listing = gaps.Listing({**g.listing().code, a - 2: (2, 1)}, {}, {g.KNOWN}, {a - 2})
        self.assertEqual(gaps.Finder(parts, listing).functions(), {})                       # after a guess of the analysis
        listing = gaps.Listing({**g.listing().code, a - 2: (2, 1)}, {}, {g.KNOWN}, flows={a})
        self.assertEqual(gaps.Finder(parts, listing).functions(), {})                       # a function goes on into it
        parts = g.image({g.KNOWN: [g.PUSH, g.POP], a - 2: [g.MOVS], a: body})
        self.assertEqual(gaps.Finder(parts, gaps.Listing({**g.listing().code, a - 2: (2, 1)}, {}, {g.KNOWN})).functions(),
                         {})                                                                 # no end before it
        parts = g.image({g.KNOWN: [g.PUSH, g.POP], a - 2: [g.POP], a: [g.MOVS, g.PUSH, g.MOVS, g.POP]})
        self.assertEqual(gaps.Finder(parts, gaps.Listing({**g.listing().code, a - 2: (2, 1)}, {}, {g.KNOWN})).functions(),
                         {})                                                                 # it calls nothing
        # one that is whole in what another one found loads as data gives way, and the other stays
        a, x = g.CODE + 0x20, g.CODE + 0x2c
        parts = g.image({g.KNOWN: [g.PUSH, g.POP], a: [g.PUSH, *g.bl(a + 2, g.KNOWN), 0x4801, g.POP, g.POP],
                         x: [*g.bl(x, g.KNOWN), g.POP]})
        listing = gaps.Listing({**g.listing().code, a + 10: (2, 1)}, {}, {g.KNOWN, a + 10})
        self.assertEqual(gaps.Finder(parts, listing).functions(), {a: (1, "prologue")})
        # not in the middle of a function: code of one, at no start, follows the gap
        parts = g.image({g.KNOWN: [g.PUSH, g.POP], a - 2: [g.POP], a: body})
        inner = gaps.Listing({**g.listing().code, a - 2: (2, 1), a + 0x20: (2, 1)}, {}, {g.KNOWN})
        self.assertEqual(gaps.Finder(parts, inner).functions(), {})
        inner.functions.add(a + 0x20)
        self.assertEqual(gaps.Finder(parts, inner).functions(), {a: (1, "whole")})
        # nor where a function goes on, past the zeros
        parts = g.image({g.KNOWN: [g.PUSH, g.POP], a - 2: [g.POP, 0], a + 2: [g.MOVS, g.PUSH, *g.bl(a + 6, g.KNOWN), g.POP]})
        listing = gaps.Listing({**g.listing().code, a - 2: (2, 1)}, {}, {g.KNOWN})
        self.assertEqual(gaps.Finder(parts, listing).functions(), {a + 2: (1, "whole")})
        self.assertEqual(gaps.Finder(parts, listing._replace(flows={a + 2})).functions(), {})
        # nor one that goes back into the function before it
        back = 0xe000 | ((a - 4) - (a + 4 + 4)) >> 1 & 0x7ff
        parts = g.image({g.KNOWN: [g.PUSH, g.POP], a - 4: [g.MOVS, g.POP], a: [*g.bl(a, g.KNOWN), back]})
        listing = gaps.Listing({**g.listing().code, a - 4: (2, 1), a - 2: (2, 1)}, {}, {g.KNOWN, a - 4})
        self.assertEqual(gaps.Finder(parts, listing).functions(), {})
        jump = 0xe000                                                                         # over a halfword it doesn't run
        parts = g.image({g.KNOWN: [g.PUSH, g.POP], a - 2: [g.POP], a: [g.PUSH, *g.bl(a + 2, g.KNOWN), jump, 0x1234, g.POP]})
        self.assertEqual(gaps.Finder(parts, gaps.Listing({**g.listing().code, a - 2: (2, 1)}, {}, {g.KNOWN})).functions(),
                         {a: (1, "prologue")})                                               # not whole, but it pushes

    def test_whole_gives_way(self):
        """Evidence of another kind comes first at the same address, and two
        with it that meet drop each other, whole or not in between."""
        g = Gaps()
        a, b = g.CODE + 0x20, g.CODE + 0x40
        parts = g.image({g.KNOWN: [g.PUSH, g.POP]}, [(g.DATA, g.KNOWN | 1), (g.DATA + 4, a | 1)])
        finder = gaps.Finder(parts, g.listing())
        flows = {(a, 0): gaps.Flow(True, {a: 4}, {(g.KNOWN, 1)}, ""), (a, 1): gaps.Flow(True, {a: 2}, set(), "")}
        with (mock.patch.object(gaps.Finder, "candidates", lambda self: {(a, 0): "start"}),     # and a table at (a, 1)
              mock.patch.object(gaps, "flow", lambda image, listing, address, thumb, *rest, **k: flows[address, thumb]),
              mock.patch.object(gaps, "whole", lambda image, f: True)):
            self.assertEqual(finder.functions(), {a: (1, "table")})
        # being whole counts only after the rest: here the table needs a call found in the same pass
        reasons = {(a, 0): lambda pairs: ["whole"], (a, 1): lambda pairs: ["table"] if (b, 1) in pairs else [],
                   (b, 1): lambda pairs: ["call"]}
        flows = {(a, 0): gaps.Flow(True, {a: 4}, set(), ""), (a, 1): gaps.Flow(True, {a: 2}, set(), ""),
                 (b, 1): gaps.Flow(True, {b: 2}, set(), "")}
        with (mock.patch.object(gaps.Finder, "candidates", lambda self: {c: "start" for c in reasons}),
              mock.patch.object(gaps, "flow", lambda image, listing, address, thumb, *rest, **k: flows[address, thumb]),
              mock.patch.object(gaps.Finder, "_reasons", lambda self, c, e, f, pairs, *rest: reasons[c](pairs))):
            self.assertEqual(finder.functions(), {a: (1, "table"), b: (1, "call")})
        accepted = {a: (1, "table"), b: (1, "call"), a + 8: (1, "whole")}
        flows = {(a, 1): gaps.Flow(True, {a: 2}, set(), "", [(a + 8, 4)]), (b, 1): gaps.Flow(True, {a + 8: 2, b: 2}, set(), ""),
                 (a + 8, 1): gaps.Flow(True, {a + 8: 2}, set(), "")}
        self.assertEqual(finder.alone(accepted, flows), {})
        del accepted[b]
        self.assertEqual(finder.alone(accepted, flows), {a: (1, "table")})
        f = gaps.Flow(True, {a + 4: 2, a: 2}, set(), "")         # it goes back before its entry
        self.assertFalse(gaps.whole(gaps.Image(parts), f))
        f = gaps.Flow(True, {a: 2, a + 0x10000: 2}, set(), "")   # far: no byte by byte
        self.assertFalse(gaps.whole(gaps.Image(parts), f))

    def test_leaf_partitions(self):
        """Uncalled leaf functions cleanly partitioning a gap between owned
        code and an owned function are recovered; all-zero gaps and stray
        non-return words are rejected."""
        K = 0x04000000
        BX_LR = 0xe12fff1e
        MOV_R0_1 = 0xe3a00001
        MOV_R0_2 = 0xe3a00002
        # Known ARM function at K+0x00, gap at K+0x08..K+0x20 with two back-to-back ARM leaf functions
        # (second tail-calls K+0x00), followed by known ARM function at K+0x20.
        # b K+0x00 from K+0x18: offset = (0x00 - (0x18 + 8)) >> 2 = -8 = 0xfffff8 -> 0xeafffff8
        B_TO_K = 0xeafffff8
        buf = bytearray(0x60)
        words = {
            0x00: MOV_R0_1, 0x04: BX_LR,                # known fn1
            0x08: MOV_R0_1, 0x0c: BX_LR,                # leaf fn A (8 B)
            0x10: MOV_R0_2, 0x14: MOV_R0_1, 0x18: B_TO_K,  # leaf fn B (12 B, tail-call)
            0x1c: BX_LR,                                 # leaf fn C (4 B, single bx lr)
            0x20: MOV_R0_2, 0x24: BX_LR,                # known fn2
            0x28: 0x00000000, 0x2c: 0x00000000,         # all-zero gap (must be rejected)
            0x30: MOV_R0_1, 0x34: BX_LR,                # known fn3
            0x38: 0x00003468,                           # stray data word (not a return; rejected)
            0x3c: MOV_R0_1, 0x40: BX_LR,                # known fn4
        }
        for off, w in words.items():
            struct.pack_into("<I", buf, off, w)
        parts = [segments.Segment("kern", K, segments.PF_R | segments.PF_X, bytes(buf))]
        code = {K + off: (4, 0) for off in (0x00, 0x04, 0x20, 0x24, 0x30, 0x34, 0x3c, 0x40)}
        listing = gaps.Listing(code, {}, {K, K + 0x20, K + 0x30, K + 0x3c})
        found, cleared = gaps.leaf_partitions(parts, listing)
        self.assertEqual(found, {K + 0x08: (0, "leaf"), K + 0x10: (0, "leaf"), K + 0x1c: (0, "leaf")})
        self.assertEqual(cleared, [])

    def test_in_function_code(self):
        """Unreachable code strictly inside an owned function: Thumb branch
        trampolines, ARM add-pc delay NOP, and unreachable ARM blocks."""
        K = 0x04000000
        buf = bytearray(0x80)
        # 1. Thumb fn at K+0x00: owned at K+0x00 (b +6 -> K+0x0a), gap at K+0x02..K+0x06
        #    with two Thumb b trampolines targeting K+0x06 (owned) and K+0x08 (owned).
        #    0x00: b 0x06 (disp=+1 -> 0xe001), 0x02: b 0x06 (disp=0 -> 0xe000), 0x04: b 0x08 (disp=0 -> 0xe000),
        #    0x06: movs r0,#0 (0x2000), 0x08: bx lr (0x4770).
        struct.pack_into("<5H", buf, 0x00, 0xe001, 0xe000, 0xe000, 0x2000, 0x4770)
        # 2. ARM fn at K+0x20:
        #    0x20: add pc, pc, r0, lsl #2 (0xe08ff100)
        #    0x24: mov r0, r0 (0xe1a00000)  <-- pipeline delay NOP gap
        #    0x28: bx lr (0xe12fff1e)
        #    0x2c: mov r0, #1 (0xe3a00001)  <-- unreachable ARM block gap (8 B)
        #    0x30: b K+0x34 (0xeaffffff)
        #    0x34: bx lr (0xe12fff1e)
        struct.pack_into("<6I", buf, 0x20, 0xe08ff100, 0xe1a00000, 0xe12fff1e, 0xe3a00001, 0xeaffffff, 0xe12fff1e)
        parts = [segments.Segment("kern", K, segments.PF_R | segments.PF_X, bytes(buf))]
        code = {
            K + 0x00: (2, 1), K + 0x06: (2, 1), K + 0x08: (2, 1),
            K + 0x20: (4, 0), K + 0x28: (4, 0), K + 0x34: (4, 0),
        }
        listing = gaps.Listing(code, {}, {K, K + 0x20})
        bodies = {
            K: [(K + 0x00, K + 0x01), (K + 0x06, K + 0x09)],
            K + 0x20: [(K + 0x20, K + 0x23), (K + 0x28, K + 0x2b), (K + 0x34, K + 0x37)],
        }
        found = gaps.in_function_code(gaps.Image(parts), parts, listing, bodies)
        self.assertEqual(found, [
            (K + 0x02, 2, 1, K),
            (K + 0x04, 2, 1, K),
            (K + 0x24, 4, 0, K + 0x20),
            (K + 0x2c, 8, 0, K + 0x20),
        ])
        # Reject a Thumb trampoline targeting outside the owning function
        struct.pack_into("<H", buf, 0x02, 0xe00d)  # targets K+0x20 (different fn)
        parts2 = [segments.Segment("kern", K, segments.PF_R | segments.PF_X, bytes(buf))]
        found2 = gaps.in_function_code(gaps.Image(parts2), parts2, listing, bodies)
        self.assertEqual([x for x in found2 if x[3] == K], [])


class GapsBounded(unittest.TestCase):
    """Whole data objects bounded by indexing code, copies, descriptors and
    tagged formats (tools/gaps.py)."""
    K = 0x04000000

    def _thumb_bl(self, pc, target):
        d = (target - (pc + 4)) >> 1
        return [0xf000 | ((d >> 11) & 0x7ff), 0xf800 | (d & 0x7ff)]

    def _thumb_ldr_pc(self, rd, pc, pool):
        return 0x4800 | (rd << 8) | ((pool - ((pc + 4) & ~3)) >> 2)

    def _thumb_b(self, cc, pc, target):
        d = (target - (pc + 4)) >> 1
        if cc is None:
            return 0xe000 | (d & 0x7ff)
        return 0xd000 | (cc << 8) | (d & 0xff)

    def _make_thumb(self, funcs, words=(), size=0x400, data_stubs=()):
        """Build a kern segment with Thumb functions {entry: [halfwords]},
        32-bit pool/table words [(off, val)], and optional defined data stubs."""
        buf = bytearray(size)
        code, bodies = {}, {}
        for entry, halves in funcs.items():
            off = entry - self.K
            struct.pack_into(f"<{len(halves)}H", buf, off, *halves)
            at = entry
            i = 0
            while i < len(halves):
                sz = 4 if (halves[i] >> 11) == 0b11110 else 2
                code[at] = (sz, 1)
                at += sz
                i += sz // 2
            bodies[entry] = [(entry, at - 1)]
        for off, val in words:
            struct.pack_into("<I", buf, off, val)
        parts = [segments.Segment("kern", self.K, segments.PF_R | segments.PF_X, bytes(buf))]
        data = {a: n for a, n in data_stubs}
        listing = gaps.Listing(code, data, set(funcs))
        return parts, listing, bodies

    def _table_image(self, data):
        return gaps.Image([segments.Segment("user", self.K, segments.PF_R | segments.PF_X, bytes(data))])

    def test_thumb_islands_and_matching_returns(self):
        k = self.K
        buf = bytearray(64)
        struct.pack_into("<HH", buf, 0, 0xe004, 0xe003)  # both branches to +12
        struct.pack_into("<H", buf, 12, 0x4770)
        struct.pack_into("<5H", buf, 16, 0xb51c, 0xf000, 0xf802, 0xbd1c, 0x4770)
        struct.pack_into("<2H", buf, 36, 0xa300, 0x4718)
        code = {k + x: (2, 1) for x in (0, 12, 16, 24)}
        code.update({k + 18: (4, 1), k + 32: (4, 0), k + 40: (4, 0)})
        listing = gaps.Listing(code, {k + 4: 8}, {k, k + 16, k + 24, k + 32})
        bodies = {k: [(k, k + 1), (k + 12, k + 13)], k + 16: [(k + 16, k + 21)],
                  k + 24: [(k + 24, k + 25)], k + 32: [(k + 32, k + 35), (k + 40, k + 43)]}

        def islands():
            image = self._table_image(buf)
            return gaps.in_function_code(image, [image.segment(k)], listing, bodies)

        self.assertEqual(islands(), [(k + 2, 2, 1, k), (k + 22, 2, 1, k + 16), (k + 36, 4, 1, k + 32)])
        struct.pack_into("<H", buf, 2, 0xe005)  # another owner
        struct.pack_into("<H", buf, 22, 0xbd18)  # different frame
        struct.pack_into("<H", buf, 38, 0x4710)  # different register
        self.assertFalse([item for item in islands() if item[2] == 1])

    def test_pool_branch_needs_terminal_data_and_same_owner(self):
        k = self.K
        buf = bytearray(18)
        struct.pack_into("<H", buf, 12, self._thumb_b(None, k + 12, k + 14))
        listing = gaps.Listing({k: (2, 1), k + 14: (2, 1), k + 16: (2, 1)}, {k + 2: 8}, {k, k + 16})
        bodies = {k: [(k, k + 1), (k + 14, k + 15)], k + 16: [(k + 16, k + 17)]}

        def parse():
            image = self._table_image(buf)
            return gaps.in_function_code(image, [image.segment(k)], listing, bodies)

        self.assertEqual(parse(), [(k + 12, 2, 1, k)])
        image = self._table_image(buf)
        self.assertIn((k + 10, 2, "padding"), gaps.data([image.segment(k)], listing, infunc=parse()))
        buf[10] = 1
        self.assertFalse(parse())
        listing = listing._replace(data={k + 2: 6}, refs={k + 8: [(k, False)]})
        buf[8:12] = b"abc\0"
        self.assertEqual(parse(), [(k + 12, 2, 1, k)])
        struct.pack_into("<H", buf, 12, self._thumb_b(None, k + 12, k + 16))
        self.assertFalse(parse())

    def test_shared_literal_requires_agreement(self):
        k = self.K
        buf = bytearray(32)
        struct.pack_into("<III", buf, 0, 0xe59f0010, 0xe59f100c, 0xe59f200c)
        image = self._table_image(buf)
        listing = gaps.Listing({k + i: (4, 0) for i in (0, 4, 8)}, {}, {k})
        for distance, expected in ((20, True), (16, False), (24, False)):
            specs = {"shared_literals": [(k + 24, 24, distance)]}
            items = gaps.data([image.segment(k)], listing, descriptors=specs)
            self.assertEqual((k + 24, 4, "literal") in items, expected)

    def test_halfword_switch_requires_guard_and_owned_targets(self):
        k = self.K
        buf = bytearray(24)
        code = {k + i: (2, 1) for i in (*range(0, 14, 2), 18, 20, 22)}
        listing = gaps.Listing(code, {}, {k, k + 22})
        bodies = {k: [(k, k + 13), (k + 18, k + 21)], k + 22: [(k + 22, k + 23)]}
        for count, last, valid in ((2, 2, True), (1, 2, False), (2, 3, False)):
            struct.pack_into("<H", buf, 0, 0x2b00 + count)
            struct.pack_into("<HH", buf, 14, 1, last)
            image = self._table_image(buf)
            items = gaps.data([image.segment(k)], listing, bodies=bodies, descriptors={"halfword_switch": [(k, 2)]})
            self.assertEqual((k + 14, 4, "descriptor") in items, valid)

    def test_arm_pc_arithmetic_uses_pipeline_address(self):
        k = self.K
        buf = bytearray(64)
        struct.pack_into("<II", buf, 16, 0xe24f0018, 0xe28f100c)
        listing = gaps.Listing({k + 16: (4, 0), k + 20: (4, 0)}, {}, {k + 16})
        self.assertEqual(gaps._code_computed_ptrs(self._table_image(buf), listing, {k + 16: [(k + 16, k + 23)]}),
                         {k, k + 40})

    def test_short_names_need_complete_consecutive_strings(self):
        k = self.K
        buf = bytearray(40)
        buf[32:] = b"a\0\0long\0"
        struct.pack_into("<4I", buf, 0, k + 32, k + 34, k + 34, k + 35)

        def parse():
            return gaps.short_names(self._table_image(buf), gaps.Units({}), k, 4, 4)

        self.assertEqual(parse(), [(k + 32, k + 34), (k + 34, k + 35)])
        buf[39] = 1
        self.assertFalse(parse())
        buf[39] = 0
        struct.pack_into("<I", buf, 12, k + 36)
        self.assertFalse(parse())

    def test_replicas_and_terminal_pairs_require_complete_records(self):
        k = self.K
        code = [self._thumb_ldr_pc(0, k, k + 24), 0xa108, 0x4770]
        specs = {"replicas": [(k, 4, k + 80, 8)], "end_pairs": [(k, 0, 2)], "empty_prefixes": [k + 2]}
        for matched in (True, False):
            words = [(24, k + 48), (36, int(not matched)), (52, 7), (56, 9), (80, 7),
                     (84, 9 if matched else 8), (64, 0xffffffff), (68, 0xffffffff if matched else 0)]
            parts, listing, bodies = self._make_thumb({k: code}, words, size=96)
            items = gaps.data(parts, listing, bodies=bodies, descriptors=specs)
            for address, length in ((80, 8), (64, 8), (36, 1)):
                self.assertEqual((k + address, length, "descriptor") in items, matched)

    def test_level_bands_stop_on_paired_sentinel(self):
        k = self.K
        buf = bytearray(24)
        struct.pack_into("<HHBBHHBBHHBB", buf, 0, 1, 5, 0, 25, 3, 8, 0, 50, 65535, 65535, 0, 100)

        def parse():
            return gaps.power_levels(self._table_image(buf), gaps.Units({}), k)

        self.assertEqual(parse(), [(k, k + 18)])
        for index, value in ((5, 101), (6, 0), (10, 1), (14, 0), (17, 80)):
            old, buf[index] = buf[index], value
            self.assertFalse(parse())
            buf[index] = old

    def test_clock_dividers_must_predict_every_rate(self):
        k = self.K
        buf = bytearray(128)
        struct.pack_into("<4I", buf, 0, k + 16, k + 76, 0, k + 96)
        struct.pack_into("<2I", buf, 96, 2, 5)
        for i, freq in enumerate((10, 18, 24, 36, 72)):
            struct.pack_into("<I", buf, 16 + i * 12, freq * 1000000)
            if i:
                struct.pack_into("<I", buf, 76 + i * 4, (4 - i) * 256 + 1)
        for changed in (False, True):
            buf[40] = int(changed)
            spans = gaps.clock_tables(self._table_image(buf), gaps.Units({}), k)
            self.assertEqual((k + 76, k + 96) in spans, not changed)

    def test_tamil_split_vowels_require_three_complete_rows(self):
        k = self.K
        buf = bytearray(struct.pack("<9H", 0xbc6, 0xbbe, 0, 0xbc7, 0xbbe, 0, 0xbc6, 0xbd7, 0))
        for last, expected in ((0, [(k, k + 18)]), (1, [])):
            buf[-1] = last
            image = self._table_image(buf)
            self.assertEqual(gaps.standard_tables(image, [image.segment(k)], gaps.Listing({}, {}, set())), expected)

    def test_partial_table_keeps_previously_defined_field(self):
        k = self.K
        code = [self._thumb_ldr_pc(0, k, k + 24), 0x4770]
        parts, listing, bodies = self._make_thumb({k: code}, [(24, k + 64)], size=96)
        specs = {"literal_tables": [(k, 1, 4)], "partial_tables": [(k, 0, 2, 4)]}
        items = gaps.data(parts, listing, bodies=bodies, descriptors=specs)
        self.assertEqual(sorted(item for item in items if k + 64 <= item[0] < k + 72),
                         [(k + 64, 4, "descriptor"), (k + 68, 4, "table")])

    def test_partial_literal_respects_data_code_and_avoid_ranges(self):
        k = self.K
        parts, listing, _ = self._make_thumb({k: [self._thumb_ldr_pc(0, k, k + 16), 0x4770]},
                                             [(16, 123)], size=32, data_stubs=[(k + 19, 5)])
        listing = listing._replace(refs={k + 16: [(k, True)]})
        item = (k + 16, 3, "literal")
        self.assertIn(item, gaps.data(parts, listing))
        self.assertNotIn(item, gaps.data(parts, listing, avoid=[(k + 18, k + 20)]))
        self.assertNotIn(item, gaps.data(parts, listing._replace(loose={k})))
        self.assertNotIn(item, gaps.data(parts, listing._replace(flows={k + 16})))

    def test_format_prefixes_need_consecutive_adr_slots(self):
        k = self.K
        parts, listing, _ = self._make_thumb({k: [0xa003, 0xa104, 0x4770]}, [(20, 45)], size=32)
        image = gaps.Image(parts)
        code = gaps.Units(listing.code)
        self.assertEqual(gaps.format_prefixes(image, listing, code, [k, k + 2]), [(k + 16, k + 24)])
        self.assertFalse(gaps.format_prefixes(image, listing, code, [k, k + 4]))
        self.assertFalse(gaps.format_prefixes(image, listing, code, [k + 2, k]))

    def test_reverse_alphabet_and_fixed_tag_directory(self):
        k = self.K
        buf = bytearray(384)
        buf[:128] = bytes(range(128))
        buf[256:] = bytes(range(128))
        self.assertEqual(gaps.inverse_alphabet(self._table_image(buf), gaps.Units({}), k + 128),
                         [(k + 256, k + 384)])
        latin = bytearray(b" " * 256)
        for i in range(128):
            if i not in (32, 36, 64, 96):
                latin[i] = i
        for i, c in ((36, "¤"), (64, "¡"), (96, "¿")):
            latin[ord(c)] = i
        self.assertIn((k + 384, k + 640), gaps.inverse_alphabet(
            self._table_image(buf + latin), gaps.Units({}), k + 128, k + 384))
        latin[255] = 1
        self.assertEqual(gaps.inverse_alphabet(self._table_image(buf + latin), gaps.Units({}), k + 128, k + 384),
                         [(k + 256, k + 384)])
        buf[383] = 1
        self.assertFalse(gaps.inverse_alphabet(self._table_image(buf), gaps.Units({}), k + 128))
        buf = bytearray(296) + bytearray(b"TEST\0" * 74)
        for i in range(74):
            struct.pack_into("<I", buf, 4 * i, k + 296 + i * 5)
        self.assertEqual(gaps.four_char_tags(self._table_image(buf), gaps.Units({}), k), [(k + 296, k + 666)])
        buf[292] += 1
        self.assertFalse(gaps.four_char_tags(self._table_image(buf), gaps.Units({}), k))
        buf[292] -= 1
        buf[-1] = 1
        self.assertFalse(gaps.four_char_tags(self._table_image(buf), gaps.Units({}), k))

    def test_module_count_stream_length_and_window_terminator(self):
        k = self.K
        loads = [self._thumb_ldr_pc(0, k, k + 32), self._thumb_ldr_pc(1, k + 2, k + 36), 0x4770]
        words = [(32, k + 64), (36, k + 128), (64, k + 80), (68, 1), (92, k + 1),
                 (156, k + 180), (160, 12), (208, 0xf002), (212, 1), (216, 0xf027),
                 (220, 0xf001), (224, k + 1), (228, 0xf029)]
        specs = {"module_records": [k], "compressed_stream": [k + 2],
                 "extra_window": [k + 208], "window_counts": {0xf002: 1, 0xf027: 0, 0xf001: 1}}

        def ranges(values):
            parts, listing, bodies = self._make_thumb({k: loads}, values, size=256, data_stubs=[(k + 32, 8)])
            return [item for item in gaps.data(parts, listing, bodies=bodies, descriptors=specs)
                    if item[2] in ("wintab", "descriptor")]

        self.assertEqual(ranges(words), [(k + 80, 24, "descriptor"), (k + 180, 12, "descriptor"),
                                         (k + 208, 24, "wintab")])
        self.assertFalse(ranges(words + [(68, 2), (160, 80), (228, 0)]))
        self.assertFalse(ranges(words + [(92, k), (160, 0), (224, k)]))

    def test_initialized_kernel_data_references_require_terminated_text(self):
        k = self.K
        buf = bytearray(b"test\0bad")
        image = self._table_image(buf)
        ram = segments.Segment("kern_data2", k + 256, segments.PF_R | segments.PF_W, struct.pack("<II", k, k + 5))
        parts = [image.segment(k), ram]
        listing = gaps.Listing({}, {}, set())
        self.assertEqual(gaps.whole_strings(gaps.Image(parts), parts, listing, set(), []), [(k, k + 5, "cstring")])
        self.assertFalse(gaps.whole_strings(gaps.Image(parts), parts, listing, set(), [], sources={"user"}))

    def test_literal_layouts_require_a_load_and_fit_the_segment(self):
        k = self.K
        pool, base = k + 64, k + 128
        code = [self._thumb_ldr_pc(0, k, pool), 0x4770]
        parts, listing, bodies = self._make_thumb({k: code}, [(64, base)], size=160, data_stubs=[(pool, 4)])
        specs = [(k, 4, 8), (k + 2, 1, 1), (k + 4, 3, 4), (k, 5, 8)]
        spans = gaps.literal_tables(gaps.Image(parts), listing, gaps.Units(listing.code), specs)
        self.assertEqual(spans, [(base, base + 32)])
        items = gaps.data(parts, listing, bodies=bodies, descriptors={"literal_tables": specs})
        self.assertIn((base, 32, "descriptor"), items)
        loose = listing._replace(loose={k})
        self.assertFalse(gaps.literal_tables(gaps.Image(parts), loose, gaps.Units(listing.code), specs))

    def test_literal_slices_leave_unselected_records_alone(self):
        k = self.K
        base = k + 128
        code = [self._thumb_ldr_pc(0, k, k + 64), 0x4770]
        parts, listing, bodies = self._make_thumb({k: code}, [(64, base)], size=176, data_stubs=[(k + 64, 4)])
        specs = [(k, 0, 1, 12), (k, 2, 2, 12), (k, 4, 1, 12), (k, -1, 1, 12)]
        items = gaps.data(parts, listing, bodies=bodies, descriptors={"literal_slices": specs})
        self.assertEqual([(a, n) for a, n, kind in items if kind == "descriptor"],
                         [(base, 12), (base + 24, 24)])

    def test_literal_pairs_require_two_disjoint_arrays_in_the_same_segment(self):
        k = self.K
        base = k + 128
        code = [self._thumb_ldr_pc(0, k, k + 64), 0x4770]
        parts, listing, bodies = self._make_thumb({k: code}, [(64, base)], size=160, data_stubs=[(k + 64, 4)])
        pairs = [(k, -24, 16, 4, 4), (k, -12, 0, 4, 4), (k, -132, 0, 4, 4),
                 (k, -48, 20, 4, 4), (k, -128, 0, 4, 4), (k + 2, -32, 0, 4, 4)]
        image, units = gaps.Image(parts), gaps.Units(listing.code)
        self.assertEqual(gaps.literal_tables(image, listing, units, (), pairs=pairs),
                         [(base - 24, base - 8), (base + 16, base + 32)])
        items = gaps.data(parts, listing, bodies=bodies, descriptors={"literal_pairs": pairs})
        self.assertEqual([(a, n) for a, n, kind in items if kind == "descriptor"],
                         [(base - 24, 16), (base + 16, 16)])

    def test_literal_copies_require_distinct_owned_loads_and_a_full_match(self):
        k = self.K
        src, dest = k + 128, k + 160
        code = [self._thumb_ldr_pc(0, k, k + 64), self._thumb_ldr_pc(1, k + 2, k + 68), 0x4770]
        specs = [(k + 2, k, 4, 4)]
        for address, last, match in ((dest, 7, True), (dest, 8, False), (src, 7, False),
                                     (src + 4, 7, False), (dest + 4, 7, False)):
            words = [(64, src), (68, address), (172, last)] + [(off, 7) for off in range(128, 172, 4)]
            parts, listing, bodies = self._make_thumb({k: code}, words, size=176, data_stubs=[(k + 64, 8)])
            items = gaps.data(parts, listing, bodies=bodies, descriptors={"literal_copies": specs})
            self.assertEqual([(a, n) for a, n, kind in items if kind == "descriptor"],
                             [(dest, 16)] if match else [])
            loose = listing._replace(loose={k})
            self.assertFalse(gaps.literal_tables(gaps.Image(parts), loose, gaps.Units(listing.code),
                                                 (), copies=specs))

    def test_overlapping_proofs_preserve_stubs_and_unclaimed_pieces(self):
        from capstone import arm as A
        k = self.K
        copy, pool, base = k + 32, k + 64, k + 128
        call = [self._thumb_ldr_pc(1, k, pool), 0x2210, *self._thumb_bl(k + 4, copy), 0x4770]
        parts, listing, bodies = self._make_thumb({k: call, copy: [0x4770]}, [(64, base + 12)], size=256,
                                                 data_stubs=[(base + 20, 4)])
        # An overlapping descriptor alone cannot extend the first object.
        # The copy proves its own range, including both sides of the stub.
        specs = {"headers": [(base, 16, ()), (base + 12, 16, ())]}

        def objects(avoid=()):
            found = gaps.data(parts, listing, bodies=bodies, descriptors=specs, avoid=avoid,
                              copy_fns={copy: (A.ARM_REG_R1,)})
            return [item for item in found if item[2] in ("descriptor", "copy")]

        self.assertEqual(objects(), [(base, 16, "descriptor"), (base + 16, 4, "copy"), (base + 24, 4, "copy")])
        self.assertEqual(objects([(base + 24, base + 26)]), [(base, 16, "descriptor")])

    def test_matching_stream_requires_full_layout_and_end(self):
        k = self.K
        buf = bytearray(128)
        for off in (0, 32, 64, 96):
            struct.pack_into("<8I", buf, off, 10, off, 11, 0, 12, 13, off, 99)
        buf[32 + 28] = 0   # no terminator
        buf[64 + 16] = 11  # valid tag, wrong sequence
        image = self._table_image(buf)
        layout = []
        self.assertEqual(gaps.walk_tagged(image, k, {10: 1, 11: 1, 12: 0, 13: 1}, {99}, layout=layout), 32)
        parts = [image.segment(k)]
        matches = gaps.matching_tagged_tables(image, parts, gaps.Units({}), [tuple(layout)])
        self.assertEqual(matches, [(k, k + 32), (k + 96, k + 128)])
        self.assertEqual(gaps.matching_tagged_tables(image, parts, gaps.Units({k + 100: (2, 1)}), [tuple(layout)]),
                         [(k, k + 32)])
        self.assertFalse(gaps.matching_tagged_tables(image, parts, gaps.Units({}), [tuple(layout[1:])]))

    def test_returned_menu_lists_end_on_the_second_halfword(self):
        k = self.K
        pool, table = k + 32, k + 64
        getter = [self._thumb_ldr_pc(0, k, pool), 0x4770]

        def parse(end):
            words = [(32, table), (64, 0x0001ffff), (68, 0x00020001), (72, end), (76, 0xffffffff)]
            parts, listing, bodies = self._make_thumb({k: getter}, words, size=80, data_stubs=[(pool, 4)])
            items = gaps.data(parts, listing, bodies=bodies, descriptors={"menu_lists": [k]})
            return [item for item in items if item[2] == "descriptor"]

        self.assertEqual(parse(0xffffffff), [(table, 12, "descriptor")])
        self.assertEqual(parse(0xffff0000), [])  # stop at the malformed first terminator

    def test_power_config_requires_capacity_markers_zero_tails_and_callback(self):
        k = self.K
        buf = bytearray(0x364)
        for index, value in ((0, 6), (6, 18), (24, 4), (25, 12)):
            struct.pack_into("<I", buf, index * 24, value)
        struct.pack_into("<I", buf, 0x360, k + 1)

        def parse():
            return gaps.power_config(self._table_image(buf), gaps.Units({}), k, k + 1)

        self.assertEqual(parse(), [(k, k + len(buf))])
        buf[40] = 1
        self.assertFalse(parse())
        buf[40] = 0
        buf[6 * 24] = 17
        self.assertFalse(parse())
        buf[6 * 24] = 18
        buf[0x360] = 0
        self.assertFalse(parse())

    def test_clock_tables_bound_levels_and_stop_on_first_key(self):
        k = self.K
        buf = bytearray(128)
        struct.pack_into("<4I", buf, 0, k + 16, k + 52, k + 64, k + 96)
        struct.pack_into("<6I", buf, 64, 100, 2, 200, 3, 0xffff, 0)
        struct.pack_into("<2I", buf, 96, 2, 3)

        def parse():
            return gaps.clock_tables(self._table_image(buf), gaps.Units({}), k)

        fixed = [(k + 16, k + 52), (k + 96, k + 106)]
        self.assertEqual(parse(), fixed + [(k + 64, k + 88)])
        buf[68] = 1  # outside the allowed level range
        self.assertEqual(parse(), fixed)
        buf[68] = 2
        buf[84] = 1  # terminal key with nonzero payload
        self.assertEqual(parse(), fixed)
        buf[100] = 16  # rows would run off the segment
        self.assertFalse(parse())

    def test_code_string_preserves_a_defined_suffix(self):
        k = self.K
        pool, base = k + 32, k + 64
        code = [self._thumb_ldr_pc(0, k, pool), 0x4770]
        words = [(32, base)] + [(64 + i, 0x41414141) for i in range(0, 20, 4)]
        parts, listing, bodies = self._make_thumb({k: code}, words, size=88, data_stubs=[(pool, 4), (base + 8, 13)])
        items = gaps.data(parts, listing, bodies=bodies)
        self.assertEqual([item for item in items if item[2] == "string_part"], [(base, 8, "string_part")])
        self.assertNotIn((base, 8, "string_part"), gaps.data(parts, listing, bodies=bodies, avoid=[(base, base + 1)]))

    def test_window_stream_requires_a_handler_id_and_complete_record(self):
        k = self.K
        buf = bytearray(128)
        counts = {0xf000: 1, 0xf001: 1, 0xf002: 1, 0xf010: 2}
        code = {k: (2, 1)}
        words = [0xf000, 2, 0xf001, k + 1, 0xf002, 0x70021, 0xf010, 42, 0xf029, 0xf029]

        def parse(values, functions=(k,)):
            struct.pack_into("<10I", buf, 32, *values)
            image = self._table_image(buf)
            listing = gaps.Listing(code, {}, set(functions))
            return gaps.window_streams(image, [image.segment(k)], listing, counts)

        self.assertEqual(parse(words), [(k + 32, k + 72)])
        self.assertFalse(parse(words, ()))
        values = words.copy()
        values[1] = 4  # Invalid mode cannot extend the stream backwards.
        self.assertEqual(parse(values), [(k + 40, k + 72)])
        for index, value in ((3, k), (5, 0), (5, 64 << 16), (6, 0xf029), (6, 0xf011), (9, 1)):
            values = words.copy()
            values[index] = value
            self.assertFalse(parse(values))
        code[k + 52] = (2, 1)
        self.assertFalse(parse(words))

    def test_thumb_adr_strings_use_aligned_pc(self):
        k = self.K
        # Both addresses use the same aligned PC, even at the second halfword.
        parts, listing, bodies = self._make_thumb({k: [0xa00f, 0xa110, 0x4770]},
                                                  [(64, 0x00636261), (68, 0x00666564)])
        image = gaps.Image(parts)
        ptrs = gaps._code_computed_ptrs(image, listing, bodies)
        self.assertEqual(ptrs, {k + 64, k + 68})
        strings = gaps.whole_strings(image, parts, listing, ptrs, [])
        self.assertEqual(strings, [(k + 64, k + 68, "cstring"), (k + 68, k + 72, "cstring")])
        listing = listing._replace(loose={k + 2})
        self.assertEqual(gaps._code_computed_ptrs(image, listing, bodies), {k + 64})

    def test_callback_words_require_distinct_owned_entries_with_matching_modes(self):
        k = self.K
        code = {k: (4, 0), k + 4: (2, 1), k + 6: (2, 1), k + 8: (2, 1)}
        listing = gaps.Listing(code, {}, set(code))
        buf = bytearray(64)

        def parse(values, known=listing, pieces=((k + 16, k + 48),)):
            struct.pack_into("<8I", buf, 16, *values)
            return list(gaps.callback_words(self._table_image(buf), known, gaps.Units(code), pieces))

        values = [k, k + 5, k + 7, 0, k, k + 5, k, k + 5]
        self.assertEqual(parse(values), [k + 16, k + 20, k + 24])
        self.assertFalse(parse(values, listing._replace(loose={k + 4})))
        self.assertFalse(parse(values, listing._replace(functions={k, k + 4})))
        values[2] = k + 6
        self.assertFalse(parse(values))
        values[2] = k + 9
        self.assertEqual(parse(values, pieces=[(k + 20, k + 24)]), [k + 20])

    def test_driver_directory_follows_separate_headers_configs_and_callbacks(self):
        k = self.K
        buf = bytearray(1144)
        code = {k: (2, 1), k + 2: (2, 1)}
        listing = gaps.Listing(code, {}, set(code))
        expected = []
        for i in range(6):
            header, config, vector = 288 + i * 32, 500 + i * 24, 712 + i * 72
            struct.pack_into("<I", buf, 32 + i * 44 + 20, k + header)
            struct.pack_into("<II", buf, header + 20, k + config, k + vector)
            struct.pack_into("<17I", buf, vector, *([k + 1] * 9 + [0, 0] + [k + 3] * 6))
            expected.extend([(k + header, k + header + 32), (k + config, k + config + 24),
                             (k + vector, k + vector + 68)])

        def parse():
            return gaps.driver_records(self._table_image(buf), listing, gaps.Units(code), k + 32)

        self.assertEqual(parse(), expected)
        buf[712 + 36] = 1
        self.assertFalse(parse())
        buf[712 + 36] = 0
        struct.pack_into("<I", buf, 1140, k + 1)
        self.assertFalse(parse())
        struct.pack_into("<I", buf, 1140, 0)
        buf[1136] = 2
        self.assertFalse(parse())
        buf[1136] = 3
        struct.pack_into("<I", buf, 288 + 20, k + len(buf) - 23)
        self.assertFalse(parse())

    def test_word_masks_need_the_full_progression_and_a_stop(self):
        k = self.K
        buf = bytearray(80)
        struct.pack_into("<17I", buf, 8, *((1 << i) - 1 for i in range(17)))

        def parse(width=16):
            return gaps.mask_words(self._table_image(buf), gaps.Units({}), k, 8, width)

        self.assertEqual(parse(), [(k + 8, k + 76)])
        self.assertFalse(parse(12))
        buf[48] ^= 1
        self.assertFalse(parse())

    def test_separate_jpeg_values_require_the_complete_zero_tail(self):
        k = self.K
        listing = gaps.Listing({}, {}, set())
        values = [pat[17:] for pat, tail in gaps._STANDARD_PATTERNS if tail == 94]
        self.assertEqual(len(values), 2)
        for symbols in values:
            for tail, valid in ((bytes(94), True), (bytes(93), False), (bytes(93) + b"x", False)):
                image = self._table_image(symbols + tail)
                spans = gaps.standard_tables(image, [image.segment(k)], listing)
                self.assertEqual((k, k + 256) in spans, valid)

    def test_drawing_masks_use_inclusive_radius_and_independent_pointers(self):
        k = self.K
        buf = bytearray(400)
        starts = [k + i for i in (32, 72, 116, 156, 300)]
        struct.pack_into("<5I", buf, 0, *starts)

        def parse(other=k, code=None):
            return gaps.drawing_masks(self._table_image(buf), gaps.Units(code or {}), k, other)

        expected = [(a, a + n) for a, n in zip(starts, (4, 36, 36, 100, 100))]
        self.assertEqual(parse(), expected)
        for i, ptr in enumerate(starts[:3]):
            c, e = i + 1, i + 5
            struct.pack_into("<9I", buf, ptr - k, c, e, c, e, 12, e, c, e, c)
        self.assertEqual(parse(), [(k + 32, k + 68)] + expected[1:])
        self.assertEqual(parse(code={k + 64: (4, 0)}), expected)
        buf[64] += 1
        self.assertEqual(parse(), expected)
        self.assertFalse(parse(k + 4))
        self.assertFalse(parse(code={k + 396: (4, 0)}))
        struct.pack_into("<I", buf, 16, k + 304)
        self.assertFalse(parse())

    def test_coefficient_banks_need_four_complete_bounded_progressions(self):
        k = self.K
        buf = bytearray(250)
        bases = [k + i * 62 for i in range(4)]
        for i, (amplitude, power) in enumerate(((-15000, 2), (20000, 4), (12000, 1), (-9000, 3))):
            for j in range(31):
                sample = round(amplitude * 10 ** (-3 * power * j / 160))
                struct.pack_into("<h", buf, 62 * i + 2 * j, sample)

        def parse(sites=bases, code=None):
            return gaps.coefficient_banks(self._table_image(buf), gaps.Units(code or {}), sites)

        self.assertEqual(parse(), [(a, a + 62) for a in bases])
        self.assertFalse(parse(bases[:-1] + [None]))
        self.assertFalse(parse(code={k + 122: (2, 1)}))
        buf[12] ^= 4  # Still monotone, but inconsistent with the other samples.
        self.assertFalse(parse())
        buf[12] ^= 4
        struct.pack_into("<h", buf, 248, round(-9000 * 10 ** (-9 * 31 / 160)))
        self.assertFalse(parse())
        del buf[248:]
        self.assertFalse(parse())

    def test_shape_tables_follow_only_counted_polygon_points(self):
        k = self.K
        buf = bytearray(144)
        struct.pack_into("<I", buf, 0, 1)
        struct.pack_into("<II", buf, 20, 2, k + 48)
        struct.pack_into("<H6xI", buf, 48, 1, k + 80)
        struct.pack_into("<H6xI", buf, 60, 0, k + 88)
        struct.pack_into("<4I", buf, 80, 4, k + 128, 2, k + 104)

        def parse(code=None):
            return gaps.shape_tables(self._table_image(buf), gaps.Units(code or {}), k, k + 16)

        ops = [(k + 48, k + 72)]
        self.assertEqual(parse(), ops + [(k + 80, k + 88), (k + 128, k + 144)])
        self.assertEqual(parse({k + 132: (4, 0)}), ops)
        buf[80] = 5  # Last point would be outside the segment.
        self.assertEqual(parse(), ops)
        buf[20] = 9
        self.assertFalse(parse())
        buf[0] = 99
        self.assertFalse(parse())

    def test_profile_sizes_include_the_header_exactly_once(self):
        k = self.K
        buf = bytearray(12 * 44 + 12 * 16)
        expected = []
        for i in range(12):
            start = 528 + 16 * i
            size = 8 if i % 2 == 0 else 16
            struct.pack_into("<I32xII", buf, i * 44, 1, size, k + start)
            struct.pack_into("<HH", buf, start, 1, size - 4)
            expected.append((k + start, k + start + size))

        def parse(code=None):
            return gaps.profile_arrays(self._table_image(buf), gaps.Units(code or {}), k)

        self.assertEqual(parse(), expected)
        self.assertFalse(parse({k + len(buf) - 2: (2, 1)}))
        buf[-14] = 16
        self.assertFalse(parse())
        buf[-14] = 12
        struct.pack_into("<I", buf, 524, k + len(buf) - 12)
        self.assertFalse(parse())

    def test_vector_fill_needs_complete_group_and_independent_ends(self):
        k = self.K
        code = {k + i: (2, 1) for i in range(0, 70, 2)}
        listing = gaps.Listing(code, {}, set(code))
        buf = bytearray(4000)
        start, expected = 512, []
        for i in range(20):
            struct.pack_into("<I8xI", buf, 128 + 16 * i, 1000 + i, k + start)
            methods = [a + 1 for a in code]
            if i >= 8:
                methods[15:21] = [0] * 6
            struct.pack_into("<35I", buf, start, *methods)
            start += 140
            if i < 8:
                expected.append((k + start, k + start + 16))
                start += 16
                if i < 2:
                    struct.pack_into("<I", buf, start, 1)
                    start += 4
        struct.pack_into("<I", buf, start, 1)

        limits = [b for _, b in expected[:2]]

        def parse(view=listing, anchors=limits):
            return gaps.vector_fill(self._table_image(buf), view, gaps.Units(code), k + 128, anchors)

        self.assertFalse(parse(anchors=[limits[0], limits[1] + 4]))

        self.assertEqual(parse(), expected)
        self.assertFalse(parse(listing._replace(refs={expected[1][0]: [(k, True)]})))
        buf[expected[2][1] - k - 4] = 1  # interrupted before the independent anchor
        self.assertFalse(parse())
        buf[expected[2][1] - k - 4] = 0
        buf[512 + 8] = buf[512 + 4]  # duplicate required method
        self.assertFalse(parse())

    def test_payload_resource_fields_and_row_limit(self):
        k = self.K
        code = [self._thumb_ldr_pc(i, k + 2 * i, k + 24 + 4 * i) for i in range(4)] + [0x4770]
        specs = {"payloads": [(k, 8)], "id_triples": [(k + 2, k + 112)],
                 "row_limits": [(k + 4, 4, 12)], "constant_copies": [(k + 6, k + 240, 2)]}
        for bad in (0, 1):
            words = [(24, k + 48), (28, k + 80), (32, k + 184), (36, 73), (56, k + 248),
                     (60, 8 + bad), (80, 1), (84, 7), (88, 5), (112, 1), (116, 1 + bad),
                     (120, 5), (132, 3), (240, 73 + bad)]
            words.extend((a + 12 * i + 4, 10 + i + (bad if a == 184 else 0))
                         for a in (136, 184) for i in range(4))
            parts, listing, bodies = self._make_thumb({k: code}, words, size=256)
            items = gaps.data(parts, listing, bodies=bodies, descriptors=specs)
            for off, size in ((248, 8), (112, 12), (132, 4)):
                self.assertEqual((k + off, size, "descriptor") in items, not bad)
            self.assertEqual((k + 240, 2, "literal") in items, not bad)

    def test_terminated_comparison_and_packed_tokens(self):
        k = self.K
        specs = {"comparison_strings": [(k + 2, 4)], "token_groups": [(k + 64, 8)]}
        for bad in (0, 1):
            code = [0x2204, 0xa107, 0x4770]
            words = [(32, 123), (36, bad)] + [(64 + 4*i, 0x4141 + i) for i in range(8)]
            words[-1] = (92, 0x4141 + (bad << 16))
            parts, listing, bodies = self._make_thumb({k: code}, words, size=112)
            items = gaps.data(parts, listing, bodies=bodies, descriptors=specs)
            self.assertEqual((k + 36, 1, "string_part") in items, not bad)
            self.assertEqual((k + 64, 3, "cstring") in items, not bad)

    def test_independent_zero_run_boundaries(self):
        k = self.K
        specs = {"state_trailer": [(k, k + 2, k + 4)], "halfword_maps": [(k + 6, 5, k + 8)],
                 "vector_trailer": [(k + 128, k + 10)]}
        code = [self._thumb_ldr_pc(0, k, k + 24), 0x4478]
        code += [self._thumb_ldr_pc(i, k + 2 * i, k + 24 + 4 * i) for i in range(2, 6)] + [0x4770]
        for bad in (0, 1):
            words = [(24, 58), (32, k + 48), (36, k + 80), (40, k + 86), (44, k + 228),
                     (52, k + 74), (72, 0x410000 + bad), (84, bad << 8), (220, 0xe1a0f001),
                     (224, bad), (228, 1)]
            words.extend((160 + 4 * i, k + 1) for i in range(8))
            parts, listing, bodies = self._make_thumb({k: code}, words, size=256)
            listing.code.update({k + i: (4, 0) for i in range(192, 224, 4)})
            listing = listing._replace(loose={k + 220})
            listing.functions.update((k + 128, k + 192))
            items = gaps.data(parts, listing, bodies=bodies, descriptors=specs)
            for off, size, kind in ((72, 2, "fill"), (85, 1, "padding"), (224, 4, "fill")):
                self.assertEqual((k + off, size, kind) in items, not bad)

    def test_parallel_rectangles_and_resource_module_transition(self):
        k = self.K
        code = [self._thumb_ldr_pc(i, k + 2 * i, k + 24 + 4 * i) for i in range(5)] + [0x4770]
        specs = {"rectangles": [(k, k + 2)], "resource_runs": [(k + 4, k + 6, k + 8, k + 224)]}
        for bad in (0, 1):
            words = [(24, k + 64), (28, k + 64)] + [(i, k + 128) for i in (32, 36, 40)]
            words += [(68, 8 << 16 | 6), (76, 8 << 16 | 6), (80, 2 << 16 | 1),
                      (84, 7 << 16 | (6 + bad)), (224, 73)]
            words += [(128 + 4 * i, 73 if i == 17 else 5) for i in range(19)]
            words.append((204, (1 - bad) << 16))
            parts, listing, bodies = self._make_thumb({k: code}, words, size=256)
            items = gaps.data(parts, listing, bodies=bodies, descriptors=specs)
            for off, size in ((64, 24), (128, 76)):
                self.assertEqual((k + off, size, "table") in items, not bad)

    def test_null_callback_flanked_by_ordered_entries(self):
        k = self.K
        funcs = {k: [self._thumb_ldr_pc(0, k, k + 24), 0x4770], k + 4: [0x4770], k + 8: [0x4770]}
        specs = {"callback_slots": [(k, 2, 1)]}
        for bad in (0, 1):
            words = [(24, k + 40), (44, k + 1), (48, k + 5), (56, k + 9 - bad)]
            parts, listing, bodies = self._make_thumb(funcs, words, size=80)
            items = gaps.data(parts, listing, bodies=bodies, descriptors=specs)
            self.assertEqual((k + 52, 4, "descriptor") in items, not bad)

    def test_seed_alignment_requires_the_entire_reciprocal_table(self):
        k = self.K
        specs = {"division_seeds": [k + 17]}
        for bad in (0, 1):
            parts, listing, bodies = self._make_thumb({k: [0x4770]}, size=96)
            data = bytearray(parts[0].data)
            data[17:81] = bytes(round(16384 / (i + 0.5)) for i in range(127, 63, -1))
            data[80] ^= bad << 7
            items = gaps.data([parts[0]._replace(data=bytes(data))], listing, bodies=bodies, descriptors=specs)
            self.assertEqual((k + 16, 1, "padding") in items, not bad)

    def test_dispatch_group_cross_checks_records_and_optional_methods(self):
        k = self.K
        buf = bytearray(640 + 20 * 140)
        code = {k: (2, 1), k + 2: (2, 1)}
        listing = gaps.Listing(code, {}, set(code))
        struct.pack_into("<III", buf, 4, k + 8, k + 32, 20)
        expected = []
        for i in range(20):
            start = 640 + 140 * i
            struct.pack_into("<III", buf, 32 + i * 12, i, k + 1, 0)
            struct.pack_into("<I8xI", buf, 288 + i * 16, i, k + start)
            methods = [k + 1] * 35
            if i % 2:
                methods[15:21] = [0] * 6
            struct.pack_into("<35I", buf, start, *methods)
            expected.append((k + start, k + start + 140))

        def group():
            return gaps.dispatch_group(self._table_image(buf), listing, gaps.Units(code), k + 4, k + 288)

        def vectors():
            return gaps.method_vectors(self._table_image(buf), listing, gaps.Units(code), k + 288)

        self.assertEqual(group(), [(k + 32, k + 272)])
        self.assertEqual(vectors(), expected)
        buf[12] = 19
        self.assertFalse(group())
        buf[12] = 20
        buf[288 + 19 * 16] = 3
        self.assertFalse(group())
        struct.pack_into("<I", buf, 640 + 15 * 4, 0)
        self.assertFalse(vectors())
        struct.pack_into("<I", buf, 640 + 15 * 4, k + 1)
        struct.pack_into("<I", buf, len(buf) - 4, k + 3)
        self.assertFalse(vectors())
        struct.pack_into("<I", buf, len(buf) - 4, k + 1)
        struct.pack_into("<I", buf, 640 + 5 * 4, k)
        self.assertFalse(vectors())

    def test_division_seeds_require_all_normalized_indices_in_reverse(self):
        k = self.K
        values = bytearray(round(16384 / (i + 0.5)) for i in range(127, 63, -1))

        def parse():
            return gaps.division_seeds(self._table_image(values), gaps.Units({}), k)

        self.assertEqual(parse(), [(k, k + 64)])
        values[0] = 0
        self.assertFalse(parse())
        values[0] = values[1]
        self.assertFalse(parse())

    def test_unreduced_scaler_row_requires_normalized_repeated_phases(self):
        import math
        k = self.K
        pairs = sorted(((m, n) for m in range(2, 17) for n in range(1, m) if math.gcd(m, n) == 1),
                       key=lambda p: p[1] / p[0])
        buf = bytearray(512 + 9 * 18)
        for i, (m, n) in enumerate(pairs):
            struct.pack_into("<BB", buf, 2 * i, m, n)
            struct.pack_into("<I", buf, 160 + 4 * i, (n << 16) // m)
            if n == 6:
                off = 512 + 18 * (m - 7)
                buf[off:off + 18] = bytes([128, 64, 64] * 6)
        buf[-18:] = bytes([64, 64, 128] + [120, 76, 60, 10, 80, 166] * 2 + [120, 76, 60])

        def parse():
            return gaps.scaler_tables(self._table_image(buf), gaps.Units({}), k, k + 160, [(6, k + 512)], 16)

        extra = (k + 512 + 7 * 18, k + len(buf))
        self.assertIn(extra, parse())
        buf[-1] += 1
        self.assertNotIn(extra, parse())
        buf[-2] -= 1
        self.assertNotIn(extra, parse())

    def test_sinhala_decompositions_require_all_four_slots(self):
        k = self.K
        buf = bytearray(struct.pack("<12H", 0xdd9, 0xdca, 0, 0xdd9, 0xdcf, 0,
                                    0xdd9, 0xdcf, 0xdca, 0xdd9, 0xddf, 0))
        for last, expected in ((0, [(k, k + 24)]), (1, [])):
            buf[-1] = last
            image = self._table_image(buf)
            self.assertEqual(gaps.standard_tables(image, [image.segment(k)], gaps.Listing({}, {}, set())), expected)

    def test_jpeg_natural_order_requires_the_entire_guard(self):
        k = self.K
        indices = sorted(range(64), key=lambda i: (i // 8 + i % 8, i if (i // 8 + i % 8) % 2 else -i))

        def parse(guard):
            values = indices + guard
            image = self._table_image(struct.pack(f"<{len(values)}I", *values))
            return gaps.standard_tables(image, [image.segment(k)], gaps.Listing({}, {}, set()))

        for last, expected in ((63, [(k, k + 80)]), (62, [])):
            image = self._table_image(bytes(indices + [63] * 15 + [last]))
            self.assertEqual(gaps.standard_tables(image, [image.segment(k)], gaps.Listing({}, {}, set())), expected)
        self.assertEqual(parse([63] * 16), [(k, k + 320)])
        self.assertFalse(parse([63] * 15))
        self.assertFalse(parse([63] * 15 + [62]))

    def test_reciprocal_seeds_require_the_full_normalized_domain(self):
        import math
        k = self.K
        values = bytearray(math.ceil(2**14 / i) for i in range(128, 256))

        def parse():
            image = self._table_image(bytes(16) + values)
            return gaps.standard_tables(image, [image.segment(k)], gaps.Listing({}, {}, set()))

        self.assertEqual(parse(), [(k + 16, k + 144)])
        values[-1] -= 1
        self.assertFalse(parse())

    def test_tag_banks_require_matching_count_loads_and_complete_tags(self):
        k = self.K
        base = k + 128
        code = [0x2803, self._thumb_ldr_pc(1, k + 2, k + 64), self._thumb_ldr_pc(2, k + 4, k + 68), 0x4770]
        spec = (k, k + 2, k + 4)

        def parse(offset=12, last=0, loose=()):
            words = [(64, base), (68, base + offset)] + [(i, 0x41424344) for i in (128, 132, 136, 140)]
            parts, listing, bodies = self._make_thumb({k: code}, words + [(148, last)], size=176)
            listing = listing._replace(loose=set(loose))
            return gaps.tag_banks(gaps.Image(parts), listing, *spec)

        self.assertEqual(parse(), [(base, base + 24)])
        self.assertFalse(parse(offset=16))
        self.assertFalse(parse(last=1))
        for site in spec:
            self.assertFalse(parse(loose=[site]))

        words = [(64, base), (68, base + 12)] + [(i, 0x41424344) for i in (128, 132, 136, 140)]
        parts, listing, bodies = self._make_thumb({k: code}, words, size=176, data_stubs=[(64 + k, 8)])
        specs = {"headers": [(base + 17, 12, ())], "tag_banks": [spec]}
        items = gaps.data(parts, listing, bodies=bodies, descriptors=specs)
        self.assertIn((base + 17, 12, "descriptor"), items)
        self.assertIn((base, 17, "table"), items)

    def test_text_markers_match_both_headers_fills_and_delimiters(self):
        k = self.K
        buf = bytearray(120)
        buf[12:44] = b"sample01A" + b"_" * 22 + b"!"
        buf[76:96] = b"sample01B" + b"_" * 10 + b"!"
        code = {fn + i: (4, 0) for fn in (k, k + 64) for i in (0, 4, 8)}
        listing = gaps.Listing(code, {}, {k, k + 64})

        def parse():
            return gaps.text_markers(self._table_image(buf), listing, gaps.Units(code), k, k + 64)

        self.assertEqual(parse(), [(k + 12, k + 44), (k + 76, k + 96)])
        for offset in (0, 76, 84, 85, 95):
            old = buf[offset]
            buf[offset] = ord("A")
            self.assertFalse(parse())
            buf[offset] = old

    def test_menu_style_eleven_requires_a_known_module_and_matching_items(self):
        k = self.K
        buf = bytearray(144)
        struct.pack_into("<7I", buf, 0, k + 64, 11, *([0x40000001] * 4), 2)
        for at in (64, 104):
            struct.pack_into("<I16xI", buf, at, 0x000b0001, 0x40000002)

        def parse(module):
            return gaps.menu_group_tables(self._table_image(buf), gaps.Units({}), k, module, set(), 28, 0, 4, 24, 40)

        self.assertEqual(sorted(parse(11)), [(k, k + 28), (k + 64, k + 144)])
        self.assertFalse(parse(None))
        self.assertFalse(parse(10))
        buf[4] = 12
        self.assertFalse(parse(11))
        buf[4] = 11
        buf[126] = 1
        self.assertFalse(parse(11))

    def test_month_lengths_require_both_years(self):
        import calendar
        days = bytearray(calendar.monthrange(year, m)[1] for year in (2025, 2024) for m in range(1, 13))
        k = self.K

        def parse():
            image = self._table_image(bytes(16) + days)
            return gaps.standard_tables(image, [image.segment(k)], gaps.Listing({}, {}, set()))

        self.assertIn((k + 16, k + 40), parse())
        days[13] = days[1]
        self.assertFalse(parse())

    def test_record_directory_requires_both_terminators(self):
        k = self.K
        buf = bytearray(112)
        struct.pack_into("<IIII", buf, 0, 7, k + 64, 9, k + 64)
        struct.pack_into("<I", buf, 64, 1)
        struct.pack_into("<I", buf, 80, 2)

        def parse():
            return gaps.indexed_record_tables(self._table_image(buf), gaps.Units({}), k, 16)

        self.assertEqual(parse(), [(k + 64, k + 112)])  # shared target once
        buf[108] = 1  # zero key with a nonempty tail
        self.assertEqual(parse(), [])
        buf[108] = 0
        buf[96] = 3  # no record sentinel in the segment
        self.assertEqual(parse(), [])
        buf[96] = 0
        self.assertEqual(gaps.indexed_record_tables(self._table_image(buf[:16]), gaps.Units({}), k, 16), [])
        self.assertEqual(gaps.indexed_record_tables(self._table_image(buf), gaps.Units({k + 80: (2, 1)}), k, 16), [])

    def test_word_transfer_count_is_in_words(self):
        from capstone import arm as A
        k = self.K
        loader, pool, table = k + 32, k + 64, k + 128
        call = [self._thumb_ldr_pc(0, k, pool), 0x2103, *self._thumb_bl(k + 4, loader), 0x4770]
        parts, listing, bodies = self._make_thumb({k: call, loader: [0x4770]}, [(64, table)], size=160)
        specs = {"registered": [(loader, A.ARM_REG_R0, A.ARM_REG_R1, 4)]}
        found = gaps.data(parts, listing, bodies=bodies, descriptors=specs)
        self.assertIn((table, 12, "descriptor"), found)

    def test_calendar_checks_both_days_and_stops_after_december(self):
        k = self.K
        buf = bytearray([0x96] * 25)

        def parse():
            return gaps.calendar_table(self._table_image(buf), gaps.Units({}), k, 2)

        self.assertEqual(parse(), [(k, k + 24)])
        for bad in (0x06, 0x90):
            buf[23] = bad
            self.assertEqual(parse(), [])

    def test_cluster_tables_skip_unreachable_rows_and_stop_on_negative_states(self):
        k = self.K
        buf = bytearray(400)
        struct.pack_into("<I", buf, 4, (1 << 25) | 1)
        buf[384:393] = bytes([255, 2, 254, 3, 3, 3, 0, 2, 255])

        def parse():
            return gaps.cluster_tables(self._table_image(buf), gaps.Units({}), k, k + 384, 3, (2,))

        self.assertEqual(parse(), [(k, k + 387), (k + 390, k + 393)])
        buf[387:390] = bytes([0, 255, 2])
        self.assertEqual(parse(), [(k, k + 393)])
        buf[388] = 3  # an unknown successor invalidates the skipped row only
        self.assertEqual(parse(), [(k, k + 387), (k + 390, k + 393)])
        buf[390] = 5  # the last row would run past the segment
        self.assertEqual(parse(), [])
        buf[390] = 0
        buf[4] = 3
        self.assertEqual(parse(), [])

    def test_transform_matches_independent_tables(self):
        k = self.K
        n = 64
        buf = bytearray(1024)
        half = list(range(48)) + [32767] * 16
        struct.pack_into("<128h", buf, 0, *half, *reversed(half))
        # Rotate the unit vector instead of computing the angle of each pair.
        import cmath
        for start, groups, harmonics in [(256, 32, (1,)), (512, 4, (2, 1, 3)), (608, 16, (2, 1, 3))]:
            step = cmath.rect(1, cmath.pi / (2 * groups))
            for i in range(groups):
                for h in harmonics:
                    z = step ** (i * h)
                    if groups == 32:
                        x, y = z.real * 32767, z.imag * 32767
                    else:
                        x, y = (z.real - z.imag) * (1 << 30), z.imag * (1 << 30)
                    struct.pack_into("<ii", buf, start, round(x), round(y))
                    start += 8

        def parse():
            return gaps.transform_tables(self._table_image(buf), gaps.Units({}), k, k + 256, k + 512, n)

        spans = [(k, k + 256), (k + 256, k + 512), (k + 512, k + 992)]
        self.assertEqual(parse(), spans)
        for i, (_, end) in enumerate(spans):
            buf[end - k - 1] ^= 1
            self.assertEqual(parse(), spans[:i] + spans[i + 1:])
            buf[end - k - 1] ^= 1

    def test_scaler_ratios_and_sparse_weights(self):
        k = self.K
        buf = bytearray(128)
        pairs = [(5, 1), (4, 1), (3, 1), (5, 2), (2, 1), (5, 3), (3, 2), (4, 3), (5, 4)]
        for i, (m, n) in enumerate(pairs):
            struct.pack_into("BB", buf, 2 * i, m, n)
            struct.pack_into("<I", buf, 32 + 4 * i, int(65536 * n / m))
        for pos in (80, 92):
            buf[pos:pos + 6] = bytes([64, 128, 64, 0, 255, 0])

        def parse():
            return gaps.scaler_tables(self._table_image(buf), gaps.Units({}), k, k + 32, [(2, k + 80)], 5)

        self.assertEqual(parse(), [(k, k + 18), (k + 80, k + 98)])
        buf[86] = 1  # nonzero hole for the reducible ratio 2/4
        self.assertEqual(parse(), [(k, k + 18)])
        buf[86] = 0
        buf[96] = 1
        self.assertEqual(parse(), [(k, k + 18)])
        buf[32] ^= 1
        self.assertEqual(parse(), [])

    def test_command_table_checks_nested_arguments(self):
        k = self.K
        buf = bytearray(256)
        struct.pack_into("<HHIII", buf, 0, 0, 2, k + 32, 3, k + 48)
        struct.pack_into("<II", buf, 32, 3, k + 40)
        buf[40:43] = b"ABC"
        struct.pack_into("<HHIHHIHHI", buf, 48, 1, 2, k + 80, 2, 1, k + 96, 3, 0, 0)
        struct.pack_into("<iiii", buf, 80, -10, 0, 10, 12)
        struct.pack_into("<II", buf, 96, 2, k + 104)
        buf[104:106] = b"OK"

        def parse(code=None):
            return gaps.command_tables(self._table_image(buf), gaps.Units(code or {}), k, 1)

        self.assertEqual(parse(), [(k + a, k + b) for a, b in
                                   [(0, 16), (32, 40), (40, 44), (48, 72), (80, 96), (96, 104), (104, 107)]])
        self.assertEqual(parse({k + 82: (2, 1)}), [])
        for offset, value in [(0, 1), (16, 1), (52, 252), (56, 4), (88, 13), (106, 1)]:
            with self.subTest(offset=offset):
                old = buf[offset]
                buf[offset] = value
                self.assertEqual(parse(), [])
                buf[offset] = old

    def test_shaping_follows_only_reachable_rows(self):
        k = self.K
        buf = bytearray(300)
        buf[:19] = bytes(range(19))
        buf[100] = 2
        buf[176] = 2

        def parse():
            return gaps.shaping_tables(self._table_image(buf), gaps.Units({}), k, k + 100, [(k + 240, 4)])

        self.assertEqual(parse(), [(k, k + 92), (k + 100, k + 138), (k + 176, k + 214), (k + 240, k + 264)])
        buf[177] = 9
        self.assertEqual(parse(), [])
        buf[177] = 0
        buf[176] = 6
        self.assertEqual(parse(), [])
        buf[176] = 0
        buf[18] = 19
        self.assertEqual(parse(), [])

    def test_quantizers_require_every_reciprocal(self):
        k = self.K
        buf = bytearray([3] * 64) + struct.pack("<64H", *([2731] * 64)) + bytearray([13] * 64)

        def parse():
            return gaps.quantizer_tables(self._table_image(buf), gaps.Units({}), k, k + 64, k + 192, 1)

        self.assertEqual(parse(), [(k, k + 64), (k + 64, k + 192), (k + 192, k + 256)])
        buf[190] ^= 1
        self.assertEqual(parse(), [])
        buf[190] ^= 1
        buf[63] = 0
        self.assertEqual(parse(), [])

    def test_cmp_and_rshift_and_ptr_return_tables(self):
        """Unsigned cmp+branch bounds a direct indexed load (including a stub
        at its start), a right-shifted index, and a pointer-returning accessor;
        a signed compare does not."""
        K = self.K
        f_u = K + 0x00          # unsigned cmp r0, #4; bhs out; ldr r1, =tab1; lsls r0, #2; ldr r0, [r1, r0]; bx lr
        f_s = K + 0x20          # signed cmp r0, #4; bge out; ldr r1, =tab_bad; lsls r0, #2; ldr r0, [r1, r0]; bx lr
        f_p = K + 0x40          # cmp r0, #5; bhs out; ldr r1, =tab2; lsls r0, #3; adds r0, r0, r1; bx lr
        f_r = K + 0x60          # subs r1, r0, #0x20; cmp r1, #0x40; bhs out; ldr r2, =tab3; lsrs r1, r0, #4; lsls r1, #2; adds r1, r1, r2; subs r1, #8; ldrh r0, [r1]; bx lr
        tab1, tab_bad, tab2, tab3 = K + 0x100, K + 0x140, K + 0x180, K + 0x1c0
        pool = K + 0x90
        funcs = {
            f_u: [0x2804, self._thumb_b(2, f_u + 2, f_u + 10), self._thumb_ldr_pc(1, f_u + 4, pool),
                  0x0080, 0x5808, 0x4770],
            f_s: [0x2804, self._thumb_b(10, f_s + 2, f_s + 10), self._thumb_ldr_pc(1, f_s + 4, pool + 4),
                  0x0080, 0x5808, 0x4770],
            f_p: [0x2805, self._thumb_b(2, f_p + 2, f_p + 10), self._thumb_ldr_pc(1, f_p + 4, pool + 8),
                  0x00c0, 0x1840, 0x4770],
            f_r: [0x1e41, 0x391f, 0x2940, self._thumb_b(2, f_r + 6, f_r + 22), self._thumb_ldr_pc(2, f_r + 8, pool + 12),
                  0x0901, 0x0089, 0x1889, 0x3908, 0x8808, 0x8848, 0x4770],
        }
        parts, listing, bodies = self._make_thumb(
            funcs, [(pool - K, tab1), (pool + 4 - K, tab_bad), (pool + 8 - K, tab2), (pool + 12 - K, tab3)],
            data_stubs=[(tab1, 4), (pool, 16)])       # Ghidra already put a 4-byte stub at tab1
        found = [x for x in gaps.data(parts, listing, bodies=bodies) if x[2] == "table"]
        self.assertEqual(found, [
            (tab1, 16, "table"),        # whole object replaces the 4-byte stub
            (tab2, 40, "table"),        # 5 * 8 via returned pointer
            (tab3, 16, "table"),        # (0x40 >> 4) * 4 = 16 via right-shifted index
        ])

    def test_conditional_arm_load_and_bsearch(self):
        """Conditional ARM load directly after cmp bounds a byte table, and an
        ARM binary search (lo=0, hi=N-1, mid=(lo+hi)>>1) bounds its table."""
        K = self.K
        tab_cond, tab_bs = K + 0x100, K + 0x140
        buf = bytearray(0x300)
        # f_cond at K+0: cmp r0, #3; ldrls r1, [pc, #0x40]; ldrbls r0, [r1, r0]; bx lr
        f_cond = [0xe3500003, 0x959f1040, 0x97d10000, 0xe12fff1e]
        # f_bs at K+0x20:
        #   mov r4, #0; mov ip, #9; ldr r6, [pc, #0x20] (pool at K+0x50 -> tab_bs)
        #   loop (K+0x2c): add r3, r4, ip; asr r3, r3, #1; add r5, r6, r3, lsl #2; ldrh r7, [r5];
        #   cmp r7, r0; addlo r4, r3, #1; subhi ip, r3, #1; bne loop; bx lr
        f_bs = [0xe3a04000, 0xe3a0c009, 0xe59f6020,
                0xe084300c, 0xe1a030c3, 0xe0865103, 0xe1d570b0,
                0xe1570000, 0x32834001, 0x8243c001, 0x1afffff7, 0xe12fff1e]
        struct.pack_into(f"<{len(f_cond)}I", buf, 0, *f_cond)
        struct.pack_into(f"<{len(f_bs)}I", buf, 0x20, *f_bs)
        struct.pack_into("<2I", buf, 0x4c, tab_cond, tab_bs)
        parts = [segments.Segment("kern", K, segments.PF_R | segments.PF_X, bytes(buf))]
        code = {K + 4 * i: (4, 0) for i in range(len(f_cond))}
        code |= {K + 0x20 + 4 * i: (4, 0) for i in range(len(f_bs))}
        listing = gaps.Listing(code, {K + 0x4c: 8}, {K, K + 0x20})
        bodies = {K: [(K, K + 4 * len(f_cond) - 1)], K + 0x20: [(K + 0x20, K + 0x20 + 4 * len(f_bs) - 1)]}
        found = [x for x in gaps.data(parts, listing, bodies=bodies) if x[2] == "table"]
        self.assertEqual(found, [(tab_cond, 4, "table"), (tab_bs, 40, "table")])

    def test_uint16_counting_loop_and_touching_tables(self):
        """A uint16 counting loop (lsls #16; lsrs #16) bounds a multi-field
        record table whole, and two touching tables remain separate objects."""
        K = self.K
        tab1, tab2 = K + 0x100, K + 0x130       # 6 * 8 = 0x30 bytes, then 4 * 8 = 0x20 bytes
        pool = K + 0x60

        def loop_fn(entry, pool_off, n):
            # ldr r3, [pc, ...]; movs r1, #0; loop (+4): lsls r2, r1, #3; ldrh r0, [r3, r2];
            # adds r2, r2, r3; ldr r0, [r2, #4]; adds r1, r1, #1; lsls r1, r1, #16; lsrs r1, r1, #16;
            # cmp r1, #n; blo loop; bx lr
            return [self._thumb_ldr_pc(3, entry, pool_off), 0x2100,
                    0x00ca, 0x5a98, 0x18d2, 0x6850, 0x3101, 0x0409, 0x0c09,
                    0x2900 | n, self._thumb_b(3, entry + 20, entry + 4), 0x4770]

        funcs = {K: loop_fn(K, pool, 6), K + 0x20: loop_fn(K + 0x20, pool + 4, 4)}
        parts, listing, bodies = self._make_thumb(funcs, [(pool - K, tab1), (pool + 4 - K, tab2)], data_stubs=[(pool, 8)])
        found = [x for x in gaps.data(parts, listing, bodies=bodies) if x[2] == "table"]
        self.assertEqual(found, [(tab1, 48, "table"), (tab2, 32, "table")])

    def test_copies_and_inline_ldm(self):
        """Constant-length memcpy calls (direct and through a veneer) and
        inline ldm loads bound whole copy objects."""
        K = self.K
        memcpy_fn, veneer_fn, caller_fn = K + 0x00, K + 0x10, K + 0x20
        src1, src2 = K + 0x100, K + 0x140
        pool = K + 0x60
        buf = bytearray(0x200)
        # memcpy_fn (Thumb): bx lr
        struct.pack_into("<H", buf, 0, 0x4770)
        # veneer_fn (ARM): ldr pc, [pc, #-4]; .word memcpy_fn | 1
        struct.pack_into("<2I", buf, 0x10, gaps.VENEER, memcpy_fn | 1)
        # caller_fn (Thumb at K+0x20): ldr r1, =src1; movs r2, #24; blx veneer_fn; bx lr
        # Thumb blx to ARM veneer_fn (K+0x10):
        pc_blx = caller_fn + 4
        d = ((veneer_fn - ((pc_blx + 4) & ~3)) >> 1) & 0x3fffff
        blx = [0xf000 | ((d >> 11) & 0x7ff), 0xe800 | (d & 0x7fe)]
        caller = [self._thumb_ldr_pc(1, caller_fn, pool), 0x2218, *blx, 0x4770]
        struct.pack_into(f"<{len(caller)}H", buf, 0x20, *caller)
        # ldm_fn (ARM at K+0x40): ldr r1, [pc, #0x1c] (pool+4); ldmia r1!, {r2, r3, r4, r5}; bx lr
        ldm_fn = [0xe59f101c, 0xe8b1003c, 0xe12fff1e]
        struct.pack_into(f"<{len(ldm_fn)}I", buf, 0x40, *ldm_fn)
        struct.pack_into("<2I", buf, 0x60, src1, src2)
        parts = [segments.Segment("kern", K, segments.PF_R | segments.PF_X, bytes(buf))]
        code = {memcpy_fn: (2, 1), veneer_fn: (4, 0),
                caller_fn: (2, 1), caller_fn + 2: (2, 1), caller_fn + 4: (4, 1), caller_fn + 8: (2, 1),
                K + 0x40: (4, 0), K + 0x44: (4, 0), K + 0x48: (4, 0)}
        listing = gaps.Listing(code, {K + 0x14: 4, K + 0x60: 8}, {memcpy_fn, veneer_fn, caller_fn, K + 0x40})
        bodies = {caller_fn: [(caller_fn, caller_fn + 9)], K + 0x40: [(K + 0x40, K + 0x4b)]}
        from capstone import arm as A
        found = [x for x in gaps.data(parts, listing, bodies=bodies, copy_fns={memcpy_fn: (A.ARM_REG_R1,)})
                 if x[2] == "copy"]
        self.assertEqual(found, [(src1, 24, "copy"), (src2, 16, "copy")])

    def test_descriptors_and_tagged_format_and_safety(self):
        """Registered tables, fixed descriptors from bounded tables, bitmap
        tables, header descriptors, tagged streams, and safety against code,
        avoid, flow gaps and straddling data."""
        K = self.K
        reg_fn, win_fn, caller, lookup_fn = K + 0x00, K + 0x04, K + 0x10, K + 0x40
        reg_tab, win_tab, desc_tab, fixed_obj, hdr, hdr_sub, bm_tab, bm_data = (
            K + 0x100, K + 0x120, K + 0x140, K + 0x180, K + 0x1a0, K + 0x1c0, K + 0x200, K + 0x220)
        pool = K + 0x80
        # caller: ldr r1, =reg_tab; movs r2, #5; bl reg_fn; ldr r0, =win_tab; bl win_fn; bx lr
        c_code = [self._thumb_ldr_pc(1, caller, pool), 0x2205, *self._thumb_bl(caller + 4, reg_fn),
                  self._thumb_ldr_pc(0, caller + 8, pool + 4), *self._thumb_bl(caller + 10, win_fn), 0x4770]
        # lookup_fn: cmp r0, #2; bhs out; ldr r1, =desc_tab; lsls r0, #3; adds r0, r0, r1; ldr r0, [r0, #4]; bx lr
        l_code = [0x2802, self._thumb_b(2, lookup_fn + 2, lookup_fn + 12), self._thumb_ldr_pc(1, lookup_fn + 4, pool + 8),
                  0x00c0, 0x1840, 0x6840, 0x4770]
        words = [
            (pool - K, reg_tab), (pool + 4 - K, win_tab), (pool + 8 - K, desc_tab),
            # win_tab: tag 0x10 (1 word payload), tag 0x11 (2 words payload), terminator 0xff
            (win_tab - K, 0x10), (win_tab + 4 - K, 1), (win_tab + 8 - K, 0x11),
            (win_tab + 12 - K, 2), (win_tab + 16 - K, 3), (win_tab + 20 - K, 0xff),
            # desc_tab: 2 entries of 8 bytes, entry 0 points to fixed_obj (24 bytes)
            (desc_tab + 4 - K, fixed_obj),
            # hdr: 12-byte header with ptr at +0 (-> hdr_sub) and u16 count=4 at +4 (elem_size=4)
            (hdr - K, hdr_sub), (hdr + 4 - K, 4),
            # bm_tab: 2 entries of (u16 idx, u16 mask): (0, 0b1011) -> 3, (3, 0b1111) -> 7 => 7*2 = 14 bytes
            (bm_tab - K, (0b1011 << 16) | 0), (bm_tab + 4 - K, (0b1111 << 16) | 3),
        ]
        funcs = {reg_fn: [0x4770], win_fn: [0x4770], caller: c_code, lookup_fn: l_code}
        parts, listing, bodies = self._make_thumb(funcs, words, size=0x300, data_stubs=[(pool, 12)])
        from capstone import arm as A
        descriptors = {
            "registered": [(reg_fn, A.ARM_REG_R1, A.ARM_REG_R2, 2)],
            "fixed_from_tables": [({lookup_fn}, 4, 24)],
            "headers": [(hdr, 12, [(0, 4, 2, 4)])],
        }
        tagged = [(win_fn, A.ARM_REG_R0, {0x10: 1, 0x11: 2}, frozenset({0xff}))]
        found = gaps.data(parts, listing, bodies=bodies, descriptors=descriptors, tagged=tagged)
        self.assertIn((reg_tab, 10, "descriptor"), found)
        self.assertIn((win_tab, 24, "wintab"), found)
        self.assertIn((fixed_obj, 24, "descriptor"), found)
        self.assertIn((hdr, 12, "descriptor"), found)
        self.assertIn((hdr_sub, 16, "descriptor"), found)
        # Bitmap helper directly
        img = gaps.Image(parts)
        self.assertEqual(gaps.bitmap_table_range(img, gaps.Units(listing.code), [(bm_tab, 2)], bm_data, 2),
                         [(bm_data, bm_data + 14)])
        # Safety: avoid or straddling data or flow gap blocks whole object definition
        avoid_found = gaps.data(parts, listing, avoid=[(win_tab + 4, win_tab + 8)], bodies=bodies, tagged=tagged)
        self.assertNotIn((win_tab, 24, "wintab"), avoid_found)
        straddle = listing._replace(data={**listing.data, win_tab - 2: 4})
        self.assertNotIn((win_tab, 24, "wintab"), gaps.data(parts, straddle, bodies=bodies, tagged=tagged))
        flowing = listing._replace(flows={win_tab + 8})
        self.assertNotIn((win_tab, 24, "wintab"), gaps.data(parts, flowing, bodies=bodies, tagged=tagged))
        # Trailing 2 zero bytes after reg_tab (10 bytes -> ends at +0x10a) up to aligned defined unit at +0x10c become padding
        padded = listing._replace(data={**listing.data, reg_tab + 12: 4})
        pad_found = gaps.data(parts, padded, bodies=bodies, descriptors={"registered": [(reg_fn, A.ARM_REG_R1, A.ARM_REG_R2, 2)]})
        self.assertIn((reg_tab + 10, 2, "padding"), pad_found)

    def test_bidi_closes_reachable_states_and_requires_matching_actions(self):
        k = self.K
        buf = bytearray(40)
        buf[:6] = bytes([1, 2, 0, 2, 1, 0])

        def parse(code=None):
            return gaps.bidi_tables(self._table_image(buf), gaps.Units(code or {}), k, k + 8, 2, (0,))

        self.assertEqual(parse(), [(k, k + 6), (k + 8, k + 20)])
        self.assertFalse(parse({k + 18: (2, 1)}))
        buf[9] = 2  # unexpected action bits
        self.assertFalse(parse())
        buf[9] = 0
        buf[1] = 100  # missing transition row
        self.assertFalse(parse())
        buf[:6] = bytes([0, 2, 0, 2, 2, 0])
        self.assertFalse(parse())  # no path to row one

    def test_substitution_tail_requires_stride_keys_results_and_sentinel(self):
        k = self.K
        buf = bytearray(1600)
        for start in range(0, 1400, 200):
            for i in range(8):
                struct.pack_into("<HH", buf, start + 4 * i, i + 1, 50)
            struct.pack_into("<H", buf, start + 32, 65535)
        for i in range(36):
            struct.pack_into("<HH", buf, 1400 + 4 * i, i % 8 + 1, 0xe100 + i)
        struct.pack_into("<H", buf, 1544, 65535)

        def parse(offset=1400):
            bases = {k + i for i in range(0, 1400, 200)}
            return gaps.input_map_tails(self._table_image(buf), gaps.Units({}), bases, 50, k + offset)

        tail = (k + 1548, k + 1600)
        self.assertIn(tail, parse())
        self.assertNotIn(tail, parse(1404))
        for i in (1410, 1544, 1546, 1599):
            buf[i] ^= 1
            self.assertNotIn(tail, parse())
            buf[i] ^= 1
        for i in range(1400, 1544, 4):
            buf[i] = 1
        self.assertNotIn(tail, parse())
        self.assertEqual(len(parse()), 7)

    def test_relative_word_requires_matching_call_and_arm_entry(self):
        k = self.K
        buf = bytearray(64)
        struct.pack_into("<HH", buf, 4, 0xf000, 0xe80c)  # BLX from Thumb enters ARM at +32
        code = {k + 4: (4, 1), k + 32: (4, 0)}
        listing = gaps.Listing(code, {}, {k + 4, k + 32})
        specs = {"relative_entry": [(k + 16, k + 4)]}
        for off, ok in ((16, True), (12, False)):
            struct.pack_into("<I", buf, 16, off)
            items = gaps.data([self._table_image(buf).segment(k)], listing, descriptors=specs)
            self.assertEqual((k + 16, 4, "literal") in items, ok)
        code[k + 32] = (2, 1)
        struct.pack_into("<I", buf, 16, 16)
        items = gaps.data([self._table_image(buf).segment(k)], listing, descriptors=specs)
        self.assertNotIn((k + 16, 4, "literal"), items)

    def test_pool_words_require_independent_checks(self):
        k = self.K
        code = [self._thumb_ldr_pc(i, k + 2 * i, k + 24 + 4 * i) for i in range(4)] + [0x4770]
        specs = {"pool_pointer": [(k + 56, k, k + 2)], "pool_factor": [(k + 72, k + 4, k + 6)]}
        stubs = [(k + off, 4) for off in (48, 52, 60, 64)]
        for changed, valid in ((0, True), (1, False)):
            words = [(24, 0x30000), (28, 0x30000 + changed), (32, 2**32 - 301), (36, 150 + changed),
                     (48, 0x2fff0), (52, 0x2fffc), (56, 0x30000), (60, 0x30004), (64, 0x30010), (72, 301)]
            parts, listing, _ = self._make_thumb({k: code}, words, size=96, data_stubs=stubs)
            items = gaps.data(parts, listing, descriptors=specs)
            for i in (56, 72):
                self.assertEqual((k + i, 4, "literal") in items, valid)

    def test_address_pair_and_repeated_factors_require_complete_matches(self):
        k = self.K
        code = [self._thumb_ldr_pc(0, k, k + 24), self._thumb_ldr_pc(1, k + 2, k + 28), 0x4770]
        specs = {"address_pair": [(k + 32, 100, 104)], "fixed_factors": [(k, k + 2)]}
        for changed, ok in ((0, True), (1, False)):
            words = [(24, k + 48), (28, k + 52), (32, k + 72), (36, k + 76 + changed),
                     (48, 0x00030003), (52, 0x2ff00), (56, 0x2ff00 + changed), (72, 100), (76, 104)]
            parts, listing, bodies = self._make_thumb({k: code}, words, size=96)
            items = gaps.data(parts, listing, bodies=bodies, descriptors=specs)
            for i, size in ((48, 12), (72, 8)):
                self.assertEqual((k + i, size, "descriptor") in items, ok)

    def test_wide_line_separators_require_terminator_and_code_reference(self):
        k = self.K
        listing = gaps.Listing({}, {}, set())
        for text, valid in (("\r\n", True), ("\n\n", True), ("\r\r", False), ("\nX", False)):
            image = self._table_image((text + "\0").encode("utf-16le"))
            parts = [image.segment(k)]
            expected = [(k, k + 6, "wstring")] if valid else []
            self.assertEqual(gaps.whole_strings(image, parts, listing, {k}, []), expected)
            self.assertFalse(gaps.whole_strings(image, parts, listing, set(), []))

    def test_wide_string_accepts_only_zero_fill_to_halfword(self):
        k = self.K
        code = [self._thumb_ldr_pc(0, k, k + 24), 0x4770]
        for fill in (0, 1):
            words = [(24, k + 34), (32, (ord("X") << 16) | (fill << 8)), (36, ord("Y"))]
            parts, listing, bodies = self._make_thumb({k: code}, words, 48, [(k + 28, 5), (k + 34, 2)])
            listing = listing._replace(refs={k + 34: [(k, False)]})
            items = gaps.data(parts, listing, bodies=bodies)
            self.assertIn((k + 34, 6, "wstring"), items)
            self.assertEqual((k + 33, 1, "padding") in items, not fill)

            # The same alignment applies if the new string first splits
            # the original gap instead of replacing an existing stub.
            items = gaps.data(parts, listing._replace(data={k + 28: 5}), bodies=bodies)
            self.assertIn((k + 34, 6, "wstring"), items)
            self.assertEqual((k + 33, 1, "padding") in items, not fill)

    def test_final_wide_names_require_complete_quartet_and_zero_alignment(self):
        k = self.K
        buf = bytearray(2) + bytearray(("abcd\0" * 4).encode("utf-16le")) + bytearray(2)
        listing = gaps.Listing({}, {k + i: 10 for i in range(2, 42, 10)}, set())

        def parse():
            return gaps.data([self._table_image(buf).segment(k)], listing)

        tail = (k + 42, 2, "padding")
        self.assertIn(tail, parse())
        for i in (10, 41, 43):
            buf[i] = 1
            self.assertNotIn(tail, parse())
            buf[i] = 0

    def test_odd_map_pair_needs_equal_width_and_zero_alignment(self):
        k = self.K
        code = [self._thumb_ldr_pc(0, k, k + 24), self._thumb_ldr_pc(1, k + 2, k + 28), 0x4770]
        for width, fill, ok in ((5, 0, True), (3, 0, False), (5, 1, False)):
            words = [(24, k + 48), (28, k + 54), (52, fill << 8)]
            parts, listing, bodies = self._make_thumb({k: code}, words, size=64)
            specs = {"literal_tables": [(k, 5, 1), (k + 2, width, 1)]}
            items = gaps.data(parts, listing, bodies=bodies, descriptors=specs)
            self.assertEqual((k + 53, 1, "padding") in items, ok)

    def test_input_map_slots_require_all_keys_terminators_and_empty_tails(self):
        k = self.K
        buf = bytearray(48)
        for off in (0, 16, 32):
            struct.pack_into("<6H", buf, off, 1, 10, 2, 20, 0xffff, 0)

        def parse():
            return gaps.input_map_tails(self._table_image(buf), gaps.Units({}), {0, k, k + 16, k + 32}, 4)

        self.assertEqual(parse(), [(k + 12, k + 16), (k + 28, k + 32), (k + 44, k + 48)])
        buf[47] = 1
        self.assertFalse(parse())
        buf[47] = 0
        buf[20] = 1  # duplicate key
        self.assertFalse(parse())
        buf[20] = 2
        buf[8] = 0
        self.assertFalse(parse())

    def test_menu_records_require_matching_resources_and_valid_item_sizes(self):
        k = self.K
        buf = bytearray(256)
        entry = (k + 128, 2, 0x40070001, 0x40000001, 0x40000001, 0x40000001, 3)
        struct.pack_into("<7I", buf, 28, *entry)

        def parse(module):
            return gaps.menu_group_tables(self._table_image(buf), gaps.Units({}), k, module, set(), 28, 0, 4, 24, 40)

        group = [(k, k + 28), (k + 28, k + 56)]
        items = [(k + 128, k + 248)]
        self.assertEqual(sorted(parse(7)), group + items)
        self.assertFalse(set(group) & set(parse(8)))
        self.assertEqual(parse(None), items)
        buf[52] = 4  # item array would overrun the segment
        self.assertFalse(parse(7))

    def test_shared_menu_title_requires_all_items_to_confirm_both_modules(self):
        k = self.K
        buf = bytearray(160)
        struct.pack_into("<7I", buf, 0, k + 64, 2, 0x40090004, *([0x40000001] * 3), 2)
        for at in (64, 104):
            struct.pack_into("<I16xI", buf, at, 0x00070001, 0x40090005)

        def parse():
            return gaps.menu_group_tables(self._table_image(buf), gaps.Units({}), k, 7, set(), 28, 0, 4, 24, 40)

        self.assertEqual(sorted(parse()), [(k, k + 28), (k + 64, k + 144)])
        buf[126] = 8
        self.assertFalse(parse())
        buf[126] = 9
        buf[106] = 6
        self.assertFalse(parse())

    def test_ram_menu_pair_allows_later_rom_groups_without_claiming_ram(self):
        k = self.K
        buf = bytearray(256)
        ram = k + 4096
        for off, ptr, count in ((56, ram, 3), (84, ram, 3), (112, k + 160, 2)):
            struct.pack_into("<7I", buf, off, ptr, 2, *([0x40000001] * 4), count)

        def parse(pairs):
            return gaps.menu_group_tables(self._table_image(buf), gaps.Units({}), k, 0, pairs, 28, 0, 4, 24, 40)

        self.assertFalse(parse({(ram, 2)}))
        self.assertEqual(sorted(parse({(ram, 3)})), [(k, k + 56), (k + 56, k + 84), (k + 84, k + 112),
                                                    (k + 112, k + 140), (k + 160, k + 240)])

    def test_returned_fixed_and_menu_groups_and_subtables(self):
        """Returned fixed objects, registered menu-group descriptor tables, and
        count-prefixed subtables bound their targets whole."""
        K = self.K
        menu_fn, caller, ret_fn, idx_fn = K + 0x00, K + 0x10, K + 0x30, K + 0x50
        menu_grp, menu_items, fixed_ret, idx_tab, sub_base = (
            K + 0x100, K + 0x140, K + 0x180, K + 0x1c0, K + 0x200)
        pool = K + 0x80
        # caller: ldr r1, =menu_grp; bl menu_fn; bx lr
        c_code = [self._thumb_ldr_pc(1, caller, pool), *self._thumb_bl(caller + 2, menu_fn), 0x4770]
        # ret_fn: ldr r0, =fixed_ret; bx lr
        r_code = [self._thumb_ldr_pc(0, ret_fn, pool + 4), 0x4770]
        # idx_fn: cmp r0, #2; bhs out; ldr r1, =idx_tab; lsls r0, #2; ldrh r0, [r1, r0]; bx lr
        i_code = [0x2802, self._thumb_b(2, idx_fn + 2, idx_fn + 10), self._thumb_ldr_pc(1, idx_fn + 4, pool + 8),
                  0x0080, 0x5a08, 0x4770]
        words = [
            (pool - K, menu_grp), (pool + 4 - K, fixed_ret), (pool + 8 - K, idx_tab),
            # menu_grp: entry 0 all zeros (28B), entry 1 has ptr=menu_items (+0), style=1 (+4), count=3 (+0x18)
            (menu_grp + 28 - K, menu_items), (menu_grp + 28 + 4 - K, 1), (menu_grp + 28 + 0x18 - K, 3),
            # idx_tab: 2 entries of 4 bytes: (key, u16 halfword offset into sub_base) -> offsets 0 and 5 halfwords
            (idx_tab - K, (0 << 16) | 1), (idx_tab + 4 - K, (5 << 16) | 2),
            # sub_base+0: count=2 (2 + 2*4 = 10B); sub_base+10: count=1 (2 + 1*4 = 6B)
            (sub_base - K, 2), (sub_base + 8 - K, (1 << 16) | 0),
        ]
        funcs = {menu_fn: [0x4770], caller: c_code, ret_fn: r_code, idx_fn: i_code}
        parts, listing, bodies = self._make_thumb(funcs, words, size=0x300, data_stubs=[(pool, 12)])
        from capstone import arm as A
        descriptors = {
            "returned_fixed": [(ret_fn, 32)],
            "menu_groups": [(menu_fn, A.ARM_REG_R1, 28, 0, 4, 0x18, 12)],
            "count_prefixed": [(idx_fn, idx_tab, 2, 2, sub_base, 4)],
        }
        found = gaps.data(parts, listing, bodies=bodies, descriptors=descriptors)
        self.assertIn((fixed_ret, 32, "descriptor"), found)
        self.assertNotIn((menu_grp, 56, "descriptor"), found)
        self.assertIn((menu_items, 36, "descriptor"), found)
        self.assertIn((sub_base, 10, "descriptor"), found)
        self.assertIn((sub_base + 10, 6, "descriptor"), found)

    def test_counting_loop_rejects_bypass_and_other_loop(self):
        """A compare that a loop back-edge can bypass does not bound a table,
        and nested loops distinguish their counters by increment site."""
        K = self.K
        f_byp, f_nest = K + 0x00, K + 0x30
        tab_byp, tab_nest = K + 0x100, K + 0x140
        pool = K + 0x80
        # f_byp: ldr r3, =tab_byp; movs r1, #0;
        #   loop (+4): lsls r2, r1, #2; ldr r0, [r3, r2]; adds r1, #1;
        #   cmp r0, #0; beq loop (bypasses cmp r1, #10!); cmp r1, #10; bhi out; b loop; out: bx lr
        byp = [self._thumb_ldr_pc(3, f_byp, pool), 0x2100,
               0x008a, 0x5898, 0x3101,
               0x2800, self._thumb_b(0, f_byp + 12, f_byp + 4),
               0x290a, self._thumb_b(8, f_byp + 16, f_byp + 20),
               self._thumb_b(None, f_byp + 18, f_byp + 4), 0x4770]
        # f_nest: ldr r3, =tab_nest; movs r4, #0;
        #   outer (+4): movs r1, #0;
        #   inner (+6): lsls r2, r1, #2; ldr r0, [r3, r2]; adds r1, #1; cmp r1, #3; blo inner;
        #   adds r4, #1; cmp r4, #9; blo outer; bx lr
        nest = [self._thumb_ldr_pc(3, f_nest, pool + 4), 0x2400,
                0x2100,
                0x008a, 0x5898, 0x3101, 0x2903, self._thumb_b(3, f_nest + 14, f_nest + 6),
                0x3401, 0x2c09, self._thumb_b(3, f_nest + 20, f_nest + 4), 0x4770]
        parts, listing, bodies = self._make_thumb(
            {f_byp: byp, f_nest: nest}, [(pool - K, tab_byp), (pool + 4 - K, tab_nest)], data_stubs=[(pool, 8)])
        found = [x for x in gaps.data(parts, listing, bodies=bodies) if x[2] == "table"]
        self.assertEqual(found, [(tab_nest, 12, "table")])

    def test_sentinel_loops_direct_and_memcmp(self):
        """Proven cycle-cut sentinel loops (direct field compare and memcmp
        against a stack-copied ROM sentinel) bound tables; an inner check or a
        counting-bounded loop does not."""
        K = self.K
        f_ok, f_inner, f_mc, memcpy_fn, memcmp_fn = K + 0x00, K + 0x30, K + 0x60, K + 0x90, K + 0x94
        tab_ok, tab_inner, tab_mc, sent_src = K + 0x100, K + 0x140, K + 0x180, K + 0x1e0
        pool = K + 0xa0
        # f_ok: ldr r4, =tab_ok; ldr r5, =0xffff; movs r1, #0;
        #   loop (+6): lsls r2, r1, #2; ldrh r3, [r4, r2]; cmp r3, r5; beq out;
        #   adds r1, #1; b loop; out: bx lr
        ok_code = [self._thumb_ldr_pc(4, f_ok, pool), self._thumb_ldr_pc(5, f_ok + 2, pool + 4), 0x2100,
                   0x008a, 0x5aa3, 0x42ab, self._thumb_b(0, f_ok + 12, f_ok + 18),
                   0x3101, self._thumb_b(None, f_ok + 16, f_ok + 6), 0x4770]
        # f_inner: same loop, but cmp r3, #0; beq cont (jumps back to inc_at, NOT an exit!) + cmp r1, #4
        inner_code = [self._thumb_ldr_pc(4, f_inner, pool + 8), 0x2100,
                      0x008a, 0x5aa3, 0x2b00, self._thumb_b(0, f_inner + 10, f_inner + 12),
                      0x3101, 0x2903, self._thumb_b(3, f_inner + 16, f_inner + 4), 0x4770]
        # f_mc: sub sp, #8; mov r0, sp; ldr r1, =sent_src; movs r2, #4; bl memcpy_fn; movs r5, #0;
        #   b check; body (+16): adds r5, #1; check (+18): lsls r0, r5, #3; ldr r1, =tab_mc;
        #   adds r0, r0, r1; mov r1, sp; movs r2, #3; bl memcmp_fn; cmp r0, #0; bne body; add sp, #8; bx lr
        mc_code = [0xb082, 0x4668, self._thumb_ldr_pc(1, f_mc + 4, pool + 12), 0x2204,
                   *self._thumb_bl(f_mc + 8, memcpy_fn), 0x2500, self._thumb_b(None, f_mc + 14, f_mc + 18),
                   0x3501,
                   0x00e8, self._thumb_ldr_pc(1, f_mc + 20, pool + 16), 0x1840, 0x4669, 0x2203,
                   *self._thumb_bl(f_mc + 28, memcmp_fn), 0x2800, self._thumb_b(1, f_mc + 34, f_mc + 16),
                   0xb002, 0x4770]
        words = [
            (pool - K, tab_ok), (pool + 4 - K, 0xffff), (pool + 8 - K, tab_inner),
            (pool + 12 - K, sent_src), (pool + 16 - K, tab_mc),
            # tab_ok: 3 entries of 4B + sentinel 0xffff at index 3 -> 16B
            (tab_ok - K, 1), (tab_ok + 4 - K, 2), (tab_ok + 8 - K, 3), (tab_ok + 12 - K, 0xffff),
            # tab_inner: has 0 at index 1, bounded by cmp r1, #3 -> 12B (counting loop, not sentinel)
            (tab_inner - K, 1), (tab_inner + 4 - K, 0), (tab_inner + 8 - K, 2),
            # sent_src: 0x00444e45 ("END\0")
            (sent_src - K, 0x00444e45),
            # tab_mc: 2 entries of 8B + matching "END" at index 2 -> 24B
            (tab_mc - K, 0x00414141), (tab_mc + 8 - K, 0x00424242), (tab_mc + 16 - K, 0x00444e45),
        ]
        funcs = {f_ok: ok_code, f_inner: inner_code, f_mc: mc_code, memcpy_fn: [0x4770], memcmp_fn: [0x4770]}
        parts, listing, bodies = self._make_thumb(funcs, words, size=0x240, data_stubs=[(pool, 20), (sent_src, 4)])
        from capstone import arm as A
        copy_fns = {memcpy_fn: (A.ARM_REG_R1,), memcmp_fn: (A.ARM_REG_R0, A.ARM_REG_R1)}
        found = [x for x in gaps.data(parts, listing, bodies=bodies, copy_fns=copy_fns) if x[2] == "table"]
        self.assertIn((tab_ok, 16, "table"), found)
        self.assertIn((tab_mc, 24, "table"), found)
        self.assertIn((tab_inner, 10, "table"), found)

    def test_bsearch_non_pow2_half_open_and_paired_and_ram_init(self):
        """Half-open binary search with stride 6, auto-paired (ptr, count)
        descriptor table, init-written RAM descriptor, and read-only RAM check."""
        K = self.K
        # 1. ARM half-open bsearch with stride 6: lo=0, hi=5 (`movhi r2, r1` -> 5 entries * 6 = 30B)
        tab_bs = K + 0x100
        buf = bytearray(0x300)
        # f_bs at K+0: mov r3, #0; mov r2, #5; ldr r5, [pc, #0x40] (pool at K+0x50 -> tab_bs);
        #   loop (K+0xc): add r1, r3, r2; asr r1, r1, #1; add ip, r1, r1, lsl #1;
        #   add ip, r5, ip, lsl #1; ldrh r7, [ip]; cmp r7, r0; movhi r2, r1; addlo r3, r1, #1;
        #   cmp r3, r2; blt loop; bx lr
        f_bs = [0xe3a03000, 0xe3a02005, 0xe59f5040,
                0xe0831002, 0xe1a010c1, 0xe081c081, 0xe085c08c, 0xe1dc70b0,
                0xe1570000, 0x81a02001, 0x32813001, 0xe1530002, 0xbafffff5, 0xe12fff1e]
        struct.pack_into(f"<{len(f_bs)}I", buf, 0, *f_bs)
        struct.pack_into("<I", buf, 0x50, tab_bs)
        parts = [segments.Segment("kern", K, segments.PF_R | segments.PF_X, bytes(buf))]
        code = {K + 4 * i: (4, 0) for i in range(len(f_bs))}
        listing = gaps.Listing(code, {K + 0x50: 4}, {K})
        bodies = {K: [(K, K + 4 * len(f_bs) - 1)]}
        found = [x for x in gaps.data(parts, listing, bodies=bodies) if x[2] == "table"]
        self.assertEqual(found, [(tab_bs, 30, "table")])

        # 2. Auto-paired (ptr, count) bounded table + init-written RAM descriptor + ro_ram
        f_pair, f_init, f_use, f_wr, memcpy_fn = K + 0x00, K + 0x30, K + 0x50, K + 0x80, K + 0x90
        pair_tab, sub1, sub2, ram_tab, ro_target, rw_target = (
            K + 0x100, K + 0x120, K + 0x140, K + 0x160, K + 0x1a0, K + 0x1c0)
        ram_struct, ro_desc, rw_desc = K + 0x200, K + 0x220, K + 0x240
        pool = K + 0xa0
        # f_pair: cmp r3, #2; bhs out; ldr r4, =pair_tab; lsls r3, #3; ldr r1, [r4, r3];
        #   adds r3, r3, r4; ldr r2, [r3, #4]; lsls r2, #1; bl memcpy_fn; out: bx lr
        pair_c = [0x2b02, self._thumb_b(2, f_pair + 2, f_pair + 20), self._thumb_ldr_pc(4, f_pair + 4, pool),
                  0x00db, 0x58e1, 0x191b, 0x685a, 0x0052, *self._thumb_bl(f_pair + 16, memcpy_fn), 0x4770]
        # f_init: ldr r1, =ram_tab; str r1, [r0]; movs r1, #3; str r1, [r0, #4]; bx lr
        init_c = [self._thumb_ldr_pc(1, f_init, pool + 4), 0x6001, 0x2103, 0x6041, 0x4770]
        # f_use: push {r4, lr}; ldr r0, =ram_struct; bl f_init; ldr r5, =ram_struct; movs r4, #0; b cmp;
        #   body (+14): lsls r1, r4, #3; ldr r0, [r5]; ldr r0, [r0, r1]; adds r4, #1;
        #   cmp (+22): ldr r0, [r5, #4]; cmp r0, r4; bgt body; pop {r4, pc}
        use_c = [0xb510, self._thumb_ldr_pc(0, f_use + 2, pool + 8), *self._thumb_bl(f_use + 4, f_init),
                 self._thumb_ldr_pc(5, f_use + 8, pool + 8), 0x2400, self._thumb_b(None, f_use + 12, f_use + 22),
                 0x00e1, 0x6828, 0x5840, 0x3401,
                 0x6868, 0x42a0, self._thumb_b(12, f_use + 26, f_use + 14), 0xbd10]
        # f_wr: writes to rw_desc+4 -> ro_ram check must reject rw_desc while accepting ro_desc!
        wr_c = [self._thumb_ldr_pc(0, f_wr, pool + 12), 0x2100, 0x6041, 0x4770]
        words = [
            (pool - K, pair_tab), (pool + 4 - K, ram_tab), (pool + 8 - K, ram_struct), (pool + 12 - K, rw_desc),
            (pair_tab - K, sub1), (pair_tab + 4 - K, 6), (pair_tab + 8 - K, sub2), (pair_tab + 12 - K, 4),
            (ro_desc + 4 - K, ro_target), (ro_desc + 8 - K, 20),
            (rw_desc + 4 - K, rw_target), (rw_desc + 8 - K, 20),
        ]
        parts2, listing2, bodies2 = self._make_thumb(
            {f_pair: pair_c, f_init: init_c, f_use: use_c, f_wr: wr_c, memcpy_fn: [0x4770]},
            words, size=0x280, data_stubs=[(pool, 16), (ro_desc, 12), (rw_desc, 12)])
        from capstone import arm as A
        found2 = gaps.data(parts2, listing2, bodies=bodies2, copy_fns={memcpy_fn: (A.ARM_REG_R1,)},
                           descriptors={"ro_ram": [(ro_desc, 4, 8, 2, 1), (rw_desc, 4, 8, 2, 1)]})
        self.assertIn((sub1, 12, "descriptor"), found2)
        self.assertIn((sub2, 8, "descriptor"), found2)
        self.assertIn((ram_tab, 24, "descriptor"), found2)
        self.assertIn((ro_target, 20, "descriptor"), found2)
        self.assertNotIn((rw_target, 20, "descriptor"), found2)

    def test_copy_can_leave_a_terminated_tag_without_its_nul(self):
        from capstone import arm as A
        k = self.K
        fn = k + 16
        code = [self._thumb_ldr_pc(1, k, k + 32), 0x2204, *self._thumb_bl(k + 4, fn), 0x4770]
        for text, terminated in ((b"test", True), (b"\x01xyz", False)):
            parts, listing, bodies = self._make_thumb(
                {k: code, fn: [0x4770]}, [(32, k + 64), (64, int.from_bytes(text, "little"))],
                size=80, data_stubs=[(k + 32, 4)])
            items = gaps.data(parts, listing, bodies=bodies, copy_fns={fn: (A.ARM_REG_R1,)})
            self.assertIn((k + 64, 4, "copy"), items)
            self.assertEqual((k + 68, 1, "string_part") in items, terminated)

    def test_scheduled_cmp_branch_and_multi_arm_copy(self):
        """A non-flag-updating instruction scheduled between cmp and branch
        still bounds a loop, and a shared memcpy bounds every branch arm's
        source."""
        K = self.K
        f_sched, f_copy, memcpy_fn = K + 0x00, K + 0x30, K + 0x70
        tab_s, src_a, src_b = K + 0x100, K + 0x140, K + 0x180
        pool = K + 0x80
        # f_sched: ldr r4, =tab_s; movs r1, #0;
        #   loop (+4): lsls r2, r1, #2; ldr r3, [r4, r2]; adds r1, #1;
        #   cmp r1, #4; str r3, [r0]; blo loop; bx lr
        sched_c = [self._thumb_ldr_pc(4, f_sched, pool), 0x2100,
                   0x008a, 0x58a3, 0x3101,
                   0x2904, 0x6003, self._thumb_b(3, f_sched + 14, f_sched + 4), 0x4770]
        # f_copy: cmp r3, #0; beq arm_b; ldr r1, =src_a; b do_cp;
        #   arm_b (+8): ldr r1, =src_b; do_cp (+10): movs r2, #20; bl memcpy_fn; bx lr
        copy_c = [0x2b00, self._thumb_b(0, f_copy + 2, f_copy + 8),
                  self._thumb_ldr_pc(1, f_copy + 4, pool + 4), self._thumb_b(None, f_copy + 6, f_copy + 10),
                  self._thumb_ldr_pc(1, f_copy + 8, pool + 8),
                  0x2214, *self._thumb_bl(f_copy + 12, memcpy_fn), 0x4770]
        words = [(pool - K, tab_s), (pool + 4 - K, src_a), (pool + 8 - K, src_b)]
        parts, listing, bodies = self._make_thumb(
            {f_sched: sched_c, f_copy: copy_c, memcpy_fn: [0x4770]},
            words, size=0x200, data_stubs=[(pool, 12)])
        from capstone import arm as A
        found = gaps.data(parts, listing, bodies=bodies, copy_fns={memcpy_fn: (A.ARM_REG_R1,)})
        self.assertIn((tab_s, 16, "table"), found)
        self.assertIn((src_a, 20, "copy"), found)
        self.assertIn((src_b, 20, "copy"), found)

    def test_interprocedural_spills_huffman_range_and_ret_copy(self):
        """Interprocedural bounds cover prologue-spilled (count, ptr) loops,
        JPEG Huffman (bits[17], val[sum]), ARM range descriptors, and
        return-to-copy 1-hop pointer tables."""
        K = self.K
        from capstone import arm as A
        # 1. Thumb: prologue-spilled param loop + JPEG Huffman + return-to-copy
        f_call, f_loop, f_huff, f_tab, f_get, f_use, memcpy_fn = (
            K + 0x00, K + 0x30, K + 0x60, K + 0xa0, K + 0xc0, K + 0xe0, K + 0x110)
        pool = K + 0x120
        sp_tab, h_bits, h_val = K + 0x180, K + 0x1c0, K + 0x1e0
        tab1, tab2, obj0, obj1 = K + 0x200, K + 0x220, K + 0x240, K + 0x260
        # f_call: movs r0, #4; ldr r1, =sp_tab; bl f_loop;
        #   ldr r2, =h_bits; ldr r3, =h_val; bl f_huff; bx lr
        call_c = [0x2004, self._thumb_ldr_pc(1, f_call + 2, pool), *self._thumb_bl(f_call + 4, f_loop),
                  self._thumb_ldr_pc(2, f_call + 8, pool + 4), self._thumb_ldr_pc(3, f_call + 10, pool + 8),
                  *self._thumb_bl(f_call + 12, f_huff), 0x4770]
        # f_loop: push {r0, r1, r4, lr}; sub sp, #4; movs r0, #0; b cmp;
        #   body (+8): ldr r2, [sp, #8]; lsls r3, r0, #3; ldr r3, [r2, r3]; adds r0, #1;
        #   cmp (+16): ldr r1, [sp, #4]; cmp r0, r1; blo body; add sp, #4; pop {r0, r1, r4, pc}
        loop_c = [0xb513, 0xb081, 0x2000, self._thumb_b(None, f_loop + 6, f_loop + 16),
                  0x9a02, 0x00c3, 0x58d3, 0x3001,
                  0x9901, 0x4288, self._thumb_b(3, f_loop + 20, f_loop + 8), 0xb001, 0xbd13]
        # f_huff: push {r4, r5, lr}; movs r4, r2; movs r5, r3; movs r1, r4; movs r2, #17; bl memcpy_fn;
        #   movs r2, #0; movs r0, #1; loop (+16): ldrb r1, [r4, r0]; adds r0, #1; adds r2, r1, r2;
        #   cmp r0, #16; ble loop; movs r1, r5; bl memcpy_fn; pop {r4, r5, pc}
        huff_c = [0xb530, 0x0014, 0x001d, 0x0021, 0x2211, *self._thumb_bl(f_huff + 10, memcpy_fn),
                  0x2200, 0x2001, 0x5c21, 0x3001, 0x188a,
                  0x2810, self._thumb_b(13, f_huff + 26, f_huff + 18), 0x0029,
                  *self._thumb_bl(f_huff + 30, memcpy_fn), 0xbd30]
        # f_tab: cmp r0, #2; bhs out; ldr r1, =tab1; lsls r0, #3; adds r0, r0, r1; out: bx lr
        tab_c = [0x2802, self._thumb_b(2, f_tab + 2, f_tab + 10),
                 self._thumb_ldr_pc(1, f_tab + 4, pool + 12), 0x00c0, 0x1840, 0x4770]
        # f_get: ldr r1, =tab2; lsls r0, #2; ldr r0, [r1, r0]; bx lr
        get_c = [self._thumb_ldr_pc(1, f_get, pool + 16), 0x0080, 0x5808, 0x4770]
        # f_use: push {r4, lr}; bl f_tab; ldr r0, [r0, #4]; bl f_get; movs r1, r0; movs r2, #16; bl memcpy_fn; pop {r4, pc}
        use_c = [0xb510, *self._thumb_bl(f_use + 2, f_tab), 0x6840, *self._thumb_bl(f_use + 8, f_get),
                 0x0001, 0x2210, *self._thumb_bl(f_use + 16, memcpy_fn), 0xbd10]
        words = [
            (pool - K, sp_tab), (pool + 4 - K, h_bits), (pool + 8 - K, h_val),
            (pool + 12 - K, tab1), (pool + 16 - K, tab2),
            # h_bits: bits[1]=3, bits[2]=5 -> sum=8
            (h_bits - K, 0x00050300),
            # tab1: 2 entries of 8B, field +4 holds indices 0 and 1
            (tab1 + 4 - K, 0), (tab1 + 12 - K, 1),
            # tab2: pointers to obj0 and obj1
            (tab2 - K, obj0), (tab2 + 4 - K, obj1),
        ]
        parts, listing, bodies = self._make_thumb(
            {f_call: call_c, f_loop: loop_c, f_huff: huff_c, f_tab: tab_c, f_get: get_c, f_use: use_c, memcpy_fn: [0x4770]},
            words, size=0x2a0, data_stubs=[(pool, 20)])
        found = gaps.data(parts, listing, bodies=bodies, copy_fns={memcpy_fn: (A.ARM_REG_R1,)})
        self.assertIn((sp_tab, 32, "descriptor"), found)
        self.assertIn((h_bits, 17, "descriptor"), found)
        self.assertIn((h_val, 8, "descriptor"), found)
        self.assertIn((obj0, 16, "descriptor"), found)
        self.assertIn((obj1, 16, "descriptor"), found)

        # 2. ARM range-descriptor callee: `ldrh r2,[r0]; cmp r2,r1; bhi; ldrh r3,[r0,#2]; cmp r3,r1; ldrhs r0,[r0,#4]; subhs r1,r1,r2; ldrhs r0,[r0,r1,lsl #2]; bx lr`
        buf = bytearray(0x200)
        f_rng, f_rcall = K + 0x00, K + 0x30
        r_desc, r_tab = K + 0x80, K + 0x100
        rng_c = [0xe1d020b0, 0xe1520001, 0x8a000004, 0xe1d030b2, 0xe1530001,
                 0x25900004, 0x20411002, 0x27900101, 0xe12fff1e]
        # f_rcall (K+0x30): ldr r0, [pc, #8] (K+0x40 -> r_desc); bl f_rng; bx lr
        rcall_c = [0xe59f0008, 0xebfffff1, 0xe12fff1e]
        struct.pack_into(f"<{len(rng_c)}I", buf, 0, *rng_c)
        struct.pack_into(f"<{len(rcall_c)}I", buf, 0x30, *rcall_c)
        struct.pack_into("<I", buf, 0x40, r_desc)
        struct.pack_into("<HHI", buf, 0x80, 0x100, 0x109, r_tab)   # 10 entries * 4 = 40 B
        parts2 = [segments.Segment("kern", K, segments.PF_R | segments.PF_X, bytes(buf))]
        code2 = {**{f_rng + 4 * i: (4, 0) for i in range(len(rng_c))},
                 **{f_rcall + 4 * i: (4, 0) for i in range(len(rcall_c))}}
        listing2 = gaps.Listing(code2, {K + 0x40: 4}, {f_rng, f_rcall})
        bodies2 = {f_rng: [(f_rng, f_rng + 4 * len(rng_c) - 1)], f_rcall: [(f_rcall, f_rcall + 4 * len(rcall_c) - 1)]}
        found2 = gaps.data(parts2, listing2, bodies=bodies2)
        self.assertIn((r_tab, 40, "descriptor"), found2)
        self.assertIn((r_desc, 8, "descriptor"), found2)

    def test_switch_paired_and_interval_clamps(self):
        """Switch-paired helper + caller stride loop, leaf clamping function
        preserving callee-saved registers, and ldrb+cmp+tst+inner-loop font."""
        K = self.K
        # 1. Switch-paired helper + caller + leaf clamp function
        f_hlp, f_cll, f_clmp, f_use = K + 0x00, K + 0x50, K + 0x90, K + 0xc0
        pool = K + 0xf0
        t0, t1, t2, t3, ctab = K + 0x140, K + 0x150, K + 0x160, K + 0x170, K + 0x190
        # f_hlp: movs r3, r0; mov pc, r1 (sw_at = f_hlp+2);
        #   4 arms at +4, +12, +20, +28: ldr r0, =tI; movs r2, #(I+1); strh r2, [r3]; bx lr
        hlp_c = [0x0003, 0x468f,
                 self._thumb_ldr_pc(0, f_hlp + 4, pool), 0x2201, 0x801a, 0x4770,
                 self._thumb_ldr_pc(0, f_hlp + 12, pool + 4), 0x2202, 0x801a, 0x4770,
                 self._thumb_ldr_pc(0, f_hlp + 20, pool + 8), 0x2203, 0x801a, 0x4770,
                 self._thumb_ldr_pc(0, f_hlp + 28, pool + 12), 0x2204, 0x801a, 0x4770]
        # f_cll: push {r4, lr}; sub sp, #8; mov r0, sp; bl f_hlp (+6..+9); str r0, [sp, #4] (+10); movs r4, #0 (+12);
        #   b cmp (+14 -> +26); body (+16): ldr r2, [sp, #4]; lsls r3, r4, #2; ldr r0, [r2, r3]; adds r4, #1;
        #   cmp (+24 -> +26): mov r1, sp; ldrh r1, [r1]; cmp r4, r1; blo body (+30 -> +16); add sp, #8; pop {r4, pc}
        cll_c = [0xb510, 0xb082, 0x4668, *self._thumb_bl(f_cll + 6, f_hlp), 0x9001, 0x2400,
                 self._thumb_b(None, f_cll + 14, f_cll + 24),
                 0x9a01, 0x00a3, 0x58d0, 0x3401,
                 0x4669, 0x8809, 0x428c, self._thumb_b(3, f_cll + 30, f_cll + 16), 0xb002, 0xbd10]
        # f_clmp: cmp r0, #10; bhs hi; movs r0, #10; bx lr; hi (+8): cmp r0, #19; bls ret; movs r0, #19; ret (+14): bx lr
        clmp_c = [0x280a, self._thumb_b(2, f_clmp + 2, f_clmp + 8), 0x200a, 0x4770,
                  0x2813, self._thumb_b(9, f_clmp + 10, f_clmp + 14), 0x2013, 0x4770]
        # f_use: push {r4, lr}; bl f_clmp; movs r4, r0; bl f_hlp; ldr r1, =ctab; subs r4, #10; ldrb r0, [r1, r4]; pop {r4, pc}
        use_c = [0xb510, *self._thumb_bl(f_use + 2, f_clmp), 0x0004, *self._thumb_bl(f_use + 8, f_hlp),
                 self._thumb_ldr_pc(1, f_use + 12, pool + 16), 0x3c0a, 0x5d08, 0xbd10]
        words = [(pool - K, t0), (pool + 4 - K, t1), (pool + 8 - K, t2), (pool + 12 - K, t3), (pool + 16 - K, ctab)]
        parts, listing, bodies = self._make_thumb(
            {f_hlp: hlp_c, f_cll: cll_c, f_clmp: clmp_c, f_use: use_c},
            words, size=0x1c0, data_stubs=[(pool, 20)])
        jumps = {f_hlp + 2: [f_hlp + 4, f_hlp + 12, f_hlp + 20, f_hlp + 28]}
        found = [x for x in gaps.data(parts, listing, bodies=bodies, jumps=jumps) if x[2] == "table"]
        for addr, sz in ((t0, 4), (t1, 8), (t2, 12), (t3, 16), (ctab, 10)):
            self.assertIn((addr, sz, "table"), found)

        # 2. ARM ldrb + cmp #0x20; bls + tst #0x80; subeq #0x20; andeq lsl #4; beq + inner loop 16
        buf = bytearray(0x700)
        font_base = K + 0x80
        # ldrb r0,[r2],#1; cmp r0,#0x20; bls +5(zero); tst r0,#0x80; ldreq r1,[pc,#0x3c]; subeq r0,r0,#0x20;
        # andeq r0,r1,r0,lsl #4; beq +1(merge); zero: mov r0,#0; merge: ldr r1,[pc,#0x2c]; mov r4,#0;
        # add r7,r1,r0; loop: ldrb r8,[r7],#1; add r4,r4,#1; cmp r4,#16; blo loop; bx lr
        arm_c = [0xe4d20001, 0xe3500020, 0x9a000004, 0xe3100080, 0x059f103c, 0x02400020,
                 0x00010200, 0x0a000000, 0xe3a00000, 0xe59f102c, 0xe3a04000,
                 0xe0817000, 0xe4d78001, 0xe2844001, 0xe3540010, 0x3afffffb, 0xe12fff1e]
        struct.pack_into(f"<{len(arm_c)}I", buf, 0, *arm_c)
        struct.pack_into("<II", buf, 0x54, 0xffff, font_base)
        parts2 = [segments.Segment("kern", K, segments.PF_R | segments.PF_X, bytes(buf))]
        code2 = {K + 4 * i: (4, 0) for i in range(len(arm_c))}
        listing2 = gaps.Listing(code2, {K + 0x54: 8}, {K})
        bodies2 = {K: [(K, K + 4 * len(arm_c) - 1)]}
        found2 = [x for x in gaps.data(parts2, listing2, bodies=bodies2) if x[2] == "table"]
        self.assertEqual(found2, [(font_base, 96 * 16, "table")])

    def test_flex_dfa_reachability(self):
        """Auto-detected Flex DFA bounds all seven tables by exact state
        reachability."""
        K = self.K
        fn, pool = K + 0x00, K + 0x60
        yy_accept, yy_ec, yy_meta, yy_base, yy_def, yy_nxt, yy_chk = (
            K + 0x100, K + 0x120, K + 0x520, K + 0x540, K + 0x560, K + 0x580, K + 0x5c0)
        # Compact Thumb Flex DFA inner loop matching the 7-table signature:
        # top (+0): ldrb r3,[r5]; ldr r6,=yy_ec; ldr r7,=yy_accept; lsls r3,#2; ldr r3,[r6,r3];
        #   lsls r6,r2,#1; ldrh r6,[r7,r6]; b check (+32);
        # fail (+16): ldr r6,=yy_def; mov r2,ip; ldrh r2,[r6,r2]; movs r6,#12; cmp r2,r6; blo check;
        #   ldr r6,=yy_meta; lsls r3,#2; ldr r3,[r6,r3];
        # check (+34): ldr r6,=yy_base; lsls r7,r2,#1; ldrh r6,[r6,r7]; mov ip,r7; ldr r7,=yy_chk;
        #   adds r6,r6,r3; lsls r6,#1; ldrh r6,[r7,r6]; cmp r6,r2; bne fail;
        #   ldr r6,=yy_base; lsls r2,#1; ldrh r2,[r6,r2]; adds r2,r2,r3; ldr r3,=yy_nxt;
        #   lsls r2,#1; ldrh r2,[r3,r2]; lsls r3,r2,#1; ldrh r3,[r6,r3]; movs r6,#14; cmp r3,r6; bne top; bx lr
        c = [
            0x782b, self._thumb_ldr_pc(6, fn + 2, pool), self._thumb_ldr_pc(7, fn + 4, pool + 4),
            0x009b, 0x58f3, 0x0056, 0x5bbe, self._thumb_b(None, fn + 14, fn + 34),
            self._thumb_ldr_pc(6, fn + 16, pool + 8), 0x4662, 0x5ab2, 0x260c, 0x42b2,
            self._thumb_b(3, fn + 26, fn + 34), self._thumb_ldr_pc(6, fn + 28, pool + 12), 0x009b, 0x58f3,
            self._thumb_ldr_pc(6, fn + 34, pool + 16), 0x0057, 0x5bf6, 0x46bc,
            self._thumb_ldr_pc(7, fn + 42, pool + 20), 0x18f6, 0x0076, 0x5bbe, 0x4296,
            self._thumb_b(1, fn + 52, fn + 16),
            self._thumb_ldr_pc(6, fn + 54, pool + 16), 0x0052, 0x5ab2, 0x18d2,
            self._thumb_ldr_pc(3, fn + 62, pool + 24), 0x0052, 0x5a9a, 0x0053, 0x5af3,
            0x260e, 0x42b3, self._thumb_b(1, fn + 76, fn + 0), 0x4770,
        ]
        buf = bytearray(0x640)
        for i, h in enumerate(c):
            struct.pack_into("<H", buf, i * 2, h)
        for idx, val in enumerate((yy_ec, yy_accept, yy_def, yy_meta, yy_base, yy_chk, yy_nxt)):
            struct.pack_into("<I", buf, (pool - K) + 4 * idx, val)
        # 4 equivalence classes (0..3); states: 1 (base=0, def=11), 2 (base=4, def=11), 11 (jam, base=14, def=11)
        for i in range(256):
            struct.pack_into("<I", buf, (yy_ec - K) + 4 * i, i % 4)
        for i in range(4):
            struct.pack_into("<I", buf, (yy_meta - K) + 4 * i, i)
        # yy_base & yy_def for states 0..11
        struct.pack_into("<H", buf, (yy_base - K) + 2 * 1, 0)
        struct.pack_into("<H", buf, (yy_def - K) + 2 * 1, 11)
        struct.pack_into("<H", buf, (yy_base - K) + 2 * 2, 4)
        struct.pack_into("<H", buf, (yy_def - K) + 2 * 2, 11)
        struct.pack_into("<H", buf, (yy_base - K) + 2 * 11, 14)
        struct.pack_into("<H", buf, (yy_def - K) + 2 * 11, 11)
        # Transitions: state 1 on c=1 -> state 2; state 11 (jam) on c=0..3 -> state 11
        struct.pack_into("<H", buf, (yy_chk - K) + 2 * 1, 1)
        struct.pack_into("<H", buf, (yy_nxt - K) + 2 * 1, 2)
        for cc in range(4):
            struct.pack_into("<H", buf, (yy_chk - K) + 2 * (14 + cc), 11)
            struct.pack_into("<H", buf, (yy_nxt - K) + 2 * (14 + cc), 11)
        parts = [segments.Segment("user", K, segments.PF_R | segments.PF_X, bytes(buf))]
        code = {fn + 2 * i: (2, 1) for i in range(len(c))}
        listing = gaps.Listing(code, {pool: 28}, {fn})
        bodies = {fn: [(fn, fn + 2 * len(c) - 1)]}
        found = [x for x in gaps.data(parts, listing, bodies=bodies) if x[2] == "table"]
        for addr, sz in ((yy_ec, 1024), (yy_meta, 16), (yy_accept, 24), (yy_base, 24), (yy_def, 24), (yy_nxt, 36), (yy_chk, 36)):
            self.assertIn((addr, sz, "table"), found)

    def test_self_indexed_ptr_stepping_and_eq_copy(self):
        """Self-indexed asserted tables, constant-base pointer-stepping loops
        (step-up and countdown), and equality-narrowed multi-arm copies."""
        K = self.K
        # 1. Self-indexed asserted table:
        #   lsls r1, r0, #3; ldr r2, =tbl1; ldr r1, [r2, r1]; cmp r1, r0; beq ok; blx stub; ok: bx lr
        fn1, stub = K + 0x00, K + 0x20
        pool1, tbl1 = K + 0x30, K + 0x100
        # Thumb BL to stub from fn1+10 (pc=fn1+14, off=stub-(fn1+14)=0x12): 0xf000, 0xf809
        c1 = [0x00c1, self._thumb_ldr_pc(2, fn1 + 2, pool1), 0x5851, 0x4281,
              self._thumb_b(0, fn1 + 8, fn1 + 14), 0xf000, 0xf809, 0x4770]
        # 2. Step-up pointer-stepping loop:
        #   ldr r1, =tbl2; movs r2, #0; loop: ldr r3, [r1]; adds r1, #8; adds r2, #1; cmp r2, #5; blo loop; bx lr
        fn2, pool2, tbl2 = K + 0x40, K + 0x60, K + 0x180
        c2 = [self._thumb_ldr_pc(1, fn2 + 0, pool2), 0x2200,
              0x680b, 0x3108, 0x3201, 0x2a05, self._thumb_b(3, fn2 + 12, fn2 + 4), 0x4770]
        # 3. Countdown pointer-stepping loop:
        #   ldr r1, =tbl3; movs r2, #4; b test; loop: ldrh r3, [r1]; adds r1, #2;
        #   test: movs r3, r2; subs r2, #1; cmp r3, #0; bne loop; bx lr
        fn3, pool3, tbl3 = K + 0x70, K + 0x90, K + 0x200
        c3 = [self._thumb_ldr_pc(1, fn3 + 0, pool3), 0x2204, self._thumb_b(None, fn3 + 4, fn3 + 10),
              0x880b, 0x3102, 0x0013, 0x3a01, 0x2b00, self._thumb_b(1, fn3 + 16, fn3 + 6), 0x4770]
        # 4. Equality-narrowed multi-arm memcpy:
        #   cmp r3, #1; bne other; ldr r1, =src1; movs r2, #16; b call;
        #   other: movs r2, r0; call: bl memcpy; bx lr
        fn4, memcpy_fn, pool4, src1 = K + 0xa0, K + 0xc0, K + 0xd0, K + 0x240
        # BL from fn4+12 (pc=fn4+16) to fn4+0x20 (off=0x10): 0xf000, 0xf808
        c4 = [0x2b01, self._thumb_b(1, fn4 + 2, fn4 + 10), self._thumb_ldr_pc(1, fn4 + 4, pool4),
              0x2210, self._thumb_b(None, fn4 + 8, fn4 + 12), 0x0002, 0xf000, 0xf808, 0x4770]
        buf = bytearray(0x280)
        code, data = {}, {}
        for fn, insns in ((fn1, c1), (fn2, c2), (fn3, c3), (fn4, c4)):
            off = fn - K
            for i, h in enumerate(insns):
                struct.pack_into("<H", buf, off + 2 * i, h)
            i = 0
            while i < len(insns):
                sz = 4 if (insns[i] & 0xf800) == 0xf000 else 2
                code[fn + 2 * i] = (sz, 1)
                i += sz // 2
        for fn in (stub, memcpy_fn):
            struct.pack_into("<H", buf, fn - K, 0x4770)
            code[fn] = (2, 1)
        for p, val in ((pool1, tbl1), (pool2, tbl2), (pool3, tbl3), (pool4, src1)):
            struct.pack_into("<I", buf, p - K, val)
            data[p] = 4
        # Populate tbl1: 6 entries with id == 0..5, then entry 6 with id == 99
        for i in range(6):
            struct.pack_into("<II", buf, (tbl1 - K) + 8 * i, i, 0x100 + i)
        struct.pack_into("<II", buf, (tbl1 - K) + 8 * 6, 99, 0)
        parts = [segments.Segment("user", K, segments.PF_R | segments.PF_X, bytes(buf))]
        listing = gaps.Listing(code, data, {fn1, fn2, fn3, fn4, stub, memcpy_fn})
        bodies = {
            fn1: [(fn1, fn1 + 2 * len(c1) - 1)],
            fn2: [(fn2, fn2 + 2 * len(c2) - 1)],
            fn3: [(fn3, fn3 + 2 * len(c3) - 1)],
            fn4: [(fn4, fn4 + 2 * len(c4) - 1)],
            stub: [(stub, stub + 1)],
            memcpy_fn: [(memcpy_fn, memcpy_fn + 1)],
        }
        copy_fns = {memcpy_fn: (gaps.A.ARM_REG_R1,)}
        found = gaps.data(parts, listing, bodies=bodies, copy_fns=copy_fns)
        self.assertIn((tbl1, 6 * 8, "table"), found)
        self.assertIn((tbl2, 5 * 8, "table"), found)
        self.assertIn((tbl3, 4 * 2, "table"), found)
        self.assertIn((src1, 16, "copy"), found)

    def test_global_sentinel_and_bounded_shift_callee(self):
        """Global-handoff sentinel loops (scanner reading pointer stored by a
        writer) and 1-hop interprocedural bounded-shift callees."""
        K = self.K
        RAM = 0x04300000
        glob = RAM + 0x10
        # 1. Global-handoff sentinel:
        #   writer: ldr r0, =glob; ldr r1, =tbl1; str r1, [r0]; bx lr
        #   scanner: ldr r0, =glob; ldr r0, [r0]; movs r1, #0;
        #     loop: lsls r2, r1, #2; ldr r3, [r0, r2]; cmp r3, #0; beq done; adds r1, #1; b loop; done: bx lr
        writer, scanner = K + 0x00, K + 0x20
        pool_w, pool_s, tbl1 = K + 0x50, K + 0x58, K + 0x100
        cw = [self._thumb_ldr_pc(0, writer + 0, pool_w), self._thumb_ldr_pc(1, writer + 2, pool_w + 4),
              0x6001, 0x4770]
        cs = [self._thumb_ldr_pc(0, scanner + 0, pool_s), 0x6800, 0x2100,
              0x008a, 0x5883, 0x2b00, self._thumb_b(0, scanner + 12, scanner + 18),
              0x3101, self._thumb_b(None, scanner + 16, scanner + 6), 0x4770]
        # 2. 1-hop bounded-shift callee:
        #   caller: movs r3, #1; lsls r3, #20; cmp r0, #0; blt ret; cmp r0, r3; bge ret; bl callee; ret: bx lr
        #   callee: asrs r2, r0, #16; lsls r3, r2, #2; ldr r1, =tbl2; ldr r0, [r1, r3]; bx lr
        caller, callee, pool_c, tbl2 = K + 0x70, K + 0x90, K + 0xb0, K + 0x140
        # BL from caller+12 (pc=caller+16) to callee=caller+0x20 (off=0x10): 0xf000, 0xf808
        cc = [0x2301, 0x051b, 0x2800, self._thumb_b(11, caller + 6, caller + 16),
              0x4298, self._thumb_b(10, caller + 10, caller + 16), 0xf000, 0xf808, 0x4770]
        ce = [0x1402, 0x0093, self._thumb_ldr_pc(1, callee + 4, pool_c), 0x58c8, 0x4770]
        buf = bytearray(0x200)
        code, data = {}, {}
        for fn, insns in ((writer, cw), (scanner, cs), (caller, cc), (callee, ce)):
            off = fn - K
            for i, h in enumerate(insns):
                struct.pack_into("<H", buf, off + 2 * i, h)
            i = 0
            while i < len(insns):
                sz = 4 if (insns[i] & 0xf800) == 0xf000 else 2
                code[fn + 2 * i] = (sz, 1)
                i += sz // 2
        for p, val in ((pool_w, glob), (pool_w + 4, tbl1), (pool_s, glob), (pool_c, tbl2)):
            struct.pack_into("<I", buf, p - K, val)
            data[p] = 4
        # tbl1: 4 nonzero words + 0 sentinel => 20 bytes
        struct.pack_into("<5I", buf, tbl1 - K, 1, 2, 3, 4, 0)
        parts = [segments.Segment("user", K, segments.PF_R | segments.PF_X, bytes(buf)),
                 segments.Segment("kern_data", RAM, segments.PF_R | segments.PF_W, bytes(0x40))]
        listing = gaps.Listing(code, data, {writer, scanner, caller, callee})
        bodies = {
            writer: [(writer, writer + 2 * len(cw) - 1)],
            scanner: [(scanner, scanner + 2 * len(cs) - 1)],
            caller: [(caller, caller + 2 * len(cc) - 1)],
            callee: [(callee, callee + 2 * len(ce) - 1)],
        }
        found = [x for x in gaps.data(parts, listing, bodies=bodies) if x[2] == "table"]
        self.assertIn((tbl1, 20, "table"), found)
        self.assertIn((tbl2, 16 * 4, "table"), found)

    def test_bne_exclusion_wintab_wrapper_global_and_loose_clear(self):
        """Single-value bne exclusion preserves [0, n-1] table bounds; wintab
        traces 1-hop parameter wrappers and RAM-global handoffs; proven whole
        objects clear unexecuted loose code and fill untaken sub-pieces around
        straddling data units."""
        K = self.K
        RAM = 0x04300000
        glob = RAM + 0x10
        from capstone import arm as A
        # 1. bne single-value exclusion:
        #   cmp r0, #4; bhs out; cmp r0, #2; bne use; movs r0, #0; bx lr;
        #   use (+12): ldr r1, =tab1; lsls r0, #2; ldr r0, [r1, r0]; out: bx lr
        f_bne = K + 0x00
        c_bne = [0x2804, self._thumb_b(2, f_bne + 2, f_bne + 18),
                 0x2802, self._thumb_b(1, f_bne + 6, f_bne + 12), 0x2000, 0x4770,
                 self._thumb_ldr_pc(1, f_bne + 12, K + 0x90), 0x0080, 0x5808, 0x4770]
        # 2. wintab: consumer f_wt(r0), wrapper f_wrap(r1 -> r0) -> f_wt, caller passes wt1 via f_wrap;
        #    and f_guse reads [glob] -> f_wt while f_gset writes wt2 -> [glob]
        f_wt, f_wrap, f_call, f_guse, f_gset = K + 0x20, K + 0x30, K + 0x40, K + 0x50, K + 0x68
        pool = K + 0x90
        tab1, wt1, wt2 = K + 0x100, K + 0x140, K + 0x180
        c_wrap = [0x0008, *self._thumb_bl(f_wrap + 2, f_wt), 0x4770]
        c_call = [self._thumb_ldr_pc(1, f_call, pool + 4), *self._thumb_bl(f_call + 2, f_wrap), 0x4770]
        c_guse = [self._thumb_ldr_pc(0, f_guse, pool + 8), 0x6800, *self._thumb_bl(f_guse + 4, f_wt), 0x4770]
        c_gset = [self._thumb_ldr_pc(0, f_gset, pool + 8), self._thumb_ldr_pc(1, f_gset + 2, pool + 12), 0x6001, 0x4770]
        words = [
            (pool - K, tab1), (pool + 4 - K, wt1), (pool + 8 - K, glob), (pool + 12 - K, wt2),
            (wt1 - K, 0x10), (wt1 + 4 - K, 1), (wt1 + 8 - K, 0xff),
            (wt2 - K, 0x10), (wt2 + 4 - K, 2), (wt2 + 8 - K, 0xff),
        ]
        funcs = {f_bne: c_bne, f_wt: [0x4770], f_wrap: c_wrap, f_call: c_call, f_guse: c_guse, f_gset: c_gset}
        parts, listing, bodies = self._make_thumb(funcs, words, size=0x200, data_stubs=[(pool, 16)])
        parts.append(segments.Segment("kern_data2", RAM, segments.PF_R | segments.PF_W, bytes(0x40)))
        # Put unexecuted loose code inside tab1 and a straddling 4-byte unit at wt2 - 2
        listing = listing._replace(
            code={**listing.code, tab1 + 4: (2, 1)},
            loose={tab1 + 4},
            data={**listing.data, wt2 - 2: 4},
        )
        clear_out = []
        tagged = [(f_wt, A.ARM_REG_R0, {0x10: 1}, frozenset({0xff}))]
        found = gaps.data(parts, listing, bodies=bodies, tagged=tagged, clear_out=clear_out)
        self.assertIn((tab1, 16, "table"), found)
        self.assertEqual(clear_out, [(tab1 + 4, 2)])
        self.assertIn((wt1, 12, "wintab"), found)
        # wt2 (12 B) straddles wt2 - 2..wt2 + 2: straddling unit untouched, strictly undefined tail wt2 + 2..wt2 + 12 defined
        self.assertNotIn((wt2, 12, "wintab"), found)
        self.assertIn((wt2 + 2, 10, "wintab"), found)

    def test_standard_tables_and_whole_strings(self):
        """Standard published formats (AES S-box/InvS-box/Rcon, RVCT ctype,
        JPEG Annex K Huffman, USB 2.0 descriptors, SPRD-SECUREFLAG header) and
        whole fragmented/table-pointed ASCII & UTF-16LE strings."""
        K = self.K
        f_ptrs = K + 0x00
        pool = K + 0x40
        usb_base = K + 0x100
        str_base = K + 0x160
        wstr_addr = K + 0x190
        ptr_tab = K + 0x1c0
        tbl_str = K + 0x1e0
        sbox_addr = K + 0x200
        ctype_addr = K + 0x340
        huff_addr = K + 0x460
        sec_addr = K + 0x600  # 512-byte aligned
        # f_ptrs: ldr r0, =usb_base; ldr r1, =str_base; adds r1, #4; ldr r2, =wstr_addr;
        #   cmp r3, #1; bhs out; ldr r0, =ptr_tab; lsls r3, #2; ldr r0, [r0, r3]; out: bx lr
        c_ptrs = [
            self._thumb_ldr_pc(0, f_ptrs, pool),
            self._thumb_ldr_pc(1, f_ptrs + 2, pool + 4),
            0x3104,  # adds r1, #4 -> str_base + 4
            self._thumb_ldr_pc(2, f_ptrs + 6, pool + 8),
            0x2b01, self._thumb_b(2, f_ptrs + 10, f_ptrs + 18),
            self._thumb_ldr_pc(0, f_ptrs + 12, pool + 12),
            0x009b, 0x58c0, 0x4770,
        ]
        buf = bytearray(0x900)
        for i, h in enumerate(c_ptrs):
            struct.pack_into("<H", buf, i * 2, h)
        for i, val in enumerate((usb_base, str_base, wstr_addr, ptr_tab)):
            struct.pack_into("<I", buf, (pool - K) + 4 * i, val)
        # USB: 18-byte Device descriptor followed at +20 (2 zero align bytes) by 18-byte Config(9)+Interface(9)
        dev_desc = bytes([18, 1, 0x00, 0x02, 0, 0, 0, 64, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1])
        cfg_desc = bytes([9, 2, 18, 0, 1, 1, 0, 0x80, 50, 9, 4, 0, 0, 0, 8, 6, 80, 0])
        buf[usb_base - K:usb_base - K + 18] = dev_desc
        buf[usb_base + 20 - K:usb_base + 20 - K + 18] = cfg_desc
        # Fragmented ASCII string at str_base + 4 with a 4-byte stub inside at +8
        msg = b"hello    world\x00"
        buf[str_base + 4 - K:str_base + 4 - K + len(msg)] = msg
        # UTF-16LE string at wstr_addr
        wmsg = "OKAY\x00".encode("utf-16le")
        buf[wstr_addr - K:wstr_addr - K + len(wmsg)] = wmsg
        # Bounded 1-entry pointer table at ptr_tab pointing to tbl_str
        struct.pack_into("<I", buf, ptr_tab - K, tbl_str)
        tmsg = b"FLASH_CHIP\x00"
        buf[tbl_str - K:tbl_str - K + len(tmsg)] = tmsg
        # Standard patterns: AES S-box (index 0), RVCT ctype (index 3), JPEG K.5 AC + zero tail (index 6)
        sbox_pat = gaps._STANDARD_PATTERNS[0][0]
        ctype_pat = gaps._STANDARD_PATTERNS[3][0]
        k5_pat, k5_tail = gaps._STANDARD_PATTERNS[6]
        buf[sbox_addr - K:sbox_addr - K + len(sbox_pat)] = sbox_pat
        buf[ctype_addr - K:ctype_addr - K + len(ctype_pat)] = ctype_pat
        buf[huff_addr - K:huff_addr - K + len(k5_pat)] = k5_pat  # zero tail already zeroed in buf
        # SPRD-SECUREFLAG 512-byte header followed by 0x524c56ff VLR magic
        buf[sec_addr - K:sec_addr - K + 16] = b"SPRD-SECUREFLAG\x00"
        buf[sec_addr + 0x20 - K:sec_addr + 0x24 - K] = b"CODE"
        buf[sec_addr + 0x30 - K:sec_addr + 0x34 - K] = b"VLR:"
        struct.pack_into("<I", buf, sec_addr + 0x200 - K, 0x524c56ff)

        parts = [segments.Segment("kern", K, segments.PF_R | segments.PF_X, bytes(buf))]
        code = {f_ptrs + 2 * i: (2, 1) for i in range(len(c_ptrs))}
        data = {pool: 16, str_base + 8: 4}  # 4-byte stub inside msg
        listing = gaps.Listing(code, data, {f_ptrs})
        bodies = {f_ptrs: [(f_ptrs, f_ptrs + 2 * len(c_ptrs) - 1)]}
        found = gaps.data(parts, listing, bodies=bodies)
        self.assertIn((usb_base, 18, "standard"), found)
        self.assertIn((usb_base + 20, 18, "standard"), found)
        self.assertIn((sbox_addr, 256, "standard"), found)
        self.assertIn((ctype_addr, 257, "standard"), found)
        self.assertIn((huff_addr, len(k5_pat) + k5_tail, "standard"), found)
        self.assertIn((sec_addr, 0x200, "standard"), found)
        self.assertIn((str_base + 4, len(msg), "cstring"), found)
        self.assertIn((wstr_addr, len(wmsg), "wstring"), found)
        self.assertIn((tbl_str, len(tmsg), "cstring"), found)


def _run_case(name):
    """Run one TestCase class in a worker process and return counts and details."""
    suite = unittest.defaultTestLoader.loadTestsFromName(name, sys.modules[__name__])
    result = unittest.TestResult()
    suite.run(result)
    return (result.testsRun,
            [(str(t), tb) for t, tb in result.failures],
            [(str(t), tb) for t, tb in result.errors],
            [(str(t), reason) for t, reason in result.skipped],
            [(str(t), tb) for t, tb in result.expectedFailures],
            [str(t) for t in result.unexpectedSuccesses])


def _run_parallel(workers):
    """Run all TestCase classes in this module across worker processes."""
    mod = sys.modules[__name__]
    heavy = ("Tracks", "Runtime", "GhidraSession", "GhidraLock", "GhidraLog",
             "Regress", "Ledger", "Citations", "Worktree", "Progress")
    rank = {name: i for i, name in enumerate(heavy)}
    names = sorted((name for name, obj in vars(mod).items()
                    if isinstance(obj, type) and issubclass(obj, unittest.TestCase)
                    and obj is not unittest.TestCase and obj.__module__ == __name__
                    and unittest.defaultTestLoader.getTestCaseNames(obj)),
                   key=lambda n: (rank.get(n, len(heavy)), n))
    start = time.monotonic()
    total, failures, errors, skipped, xfail, xpass = 0, [], [], [], [], []
    with concurrent.futures.ProcessPoolExecutor(max_workers=workers) as pool:
        for ran, fl, er, sk, xf, xp in pool.map(_run_case, names):
            total += ran
            failures.extend(fl)
            errors.extend(er)
            skipped.extend(sk)
            xfail.extend(xf)
            xpass.extend(xp)
            ok = ran - len(fl) - len(er) - len(sk) - len(xf) - len(xp)
            sys.stderr.write("." * ok + "s" * len(sk) + "x" * len(xf) + "u" * len(xp) + "F" * len(fl) + "E" * len(er))
            sys.stderr.flush()
    elapsed = time.monotonic() - start
    sys.stderr.write("\n")
    for kind, items in (("ERROR", errors), ("FAIL", failures)):
        for test, tb in items:
            sys.stderr.write(f"{'=' * 70}\n{kind}: {test}\n{'-' * 70}\n{tb}\n")
    sys.stderr.write(f"{'-' * 70}\nRan {total} tests in {elapsed:.3f}s\n\n")
    bad = ([f"failures={len(failures)}"] if failures else []) + \
          ([f"errors={len(errors)}"] if errors else []) + \
          ([f"unexpected successes={len(xpass)}"] if xpass else [])
    info = ([f"skipped={len(skipped)}"] if skipped else []) + \
           ([f"expected failures={len(xfail)}"] if xfail else [])
    if bad:
        sys.stderr.write(f"FAILED ({', '.join(bad + info)})\n")
        return 1
    sys.stderr.write("OK" + (f" ({', '.join(info)})" if info else "") + "\n")
    return 0


if __name__ == "__main__":
    workers = int(os.environ.get("UNIT_JOBS", "0")) or min(os.cpu_count() or 1, 8)
    if len(sys.argv) == 1 and workers > 1:
        sys.exit(_run_parallel(workers))
    unittest.main()
