"""Power-chip (SC1161-style) interrupt sources: the RTC and the EIC.

The firmware's RTC driver (flash 0x16c54..0x17146, state at 0x42f9c5c):
  0x82001180/84/88/8c  current seconds / minutes / hours / days (read via ADI)
  0x82001190/94/98/9c  set seconds / minutes / hours / days (0x16ee2..)
  0x820011a0/a4/a8/ac  alarm seconds / minutes / hours / days
  0x820011b0           interrupt enable (the firmware leaves 0xff02, 0xff12
                       while an alarm is set)
  0x820011b4           event status: bit 1 = minute tick, bit 4 = alarm (the
                       handler, flash 0x16cbe, turns the alarm into MMI
                       event 0x72 and clears its enable bit), bits 8-11 =
                       that time field's update done, 12-15 alarm field's
  0x820011b8           write 1s to clear status bits
After writing the time it marks bits 8-11 pending and busy-waits ~2 ms for
the RTC interrupt handler (irq 66, registered as 0x16cbe) to clear them.
Days count from 2000-01-01 (the firmware's default time is day 0x20d1,
2023-01-01). The counters run from --rtc-time, the host's local time by
default.

0x820011d0 is a spare word that the RTC's supply keeps. On this chip it is
only read there; a new value goes to 0x820011d4 (flash 0x17028 reads the one
and writes the other for ID 0x1161a000, but uses 0x820011d4 for both on the
older 0x11310001), so a write there sets it. Its high byte is 0xbb while the
time is good; the low one 0xa5 with an alarm set and 0xa4 without.

The EIC (external interrupt controller) at 0x82001200 turns input lines
into interrupts: bit 0 is the charger, bit 1 the power key, bit 8 battery
detect (see Machine.eic_inputs):
  +0x00 level, of the lines whose bit is set in +0x04 (kern 0x403e292)
  +0x14 polarity   +0x18 enable   +0x1c raw   +0x20 masked   +0x24 clear
  +0x28 trigger: write a line's bit to have it looked at (kern 0x403e3b6)
  +0x40 + 4n: line n: low 12 bits how many ms it has to keep the level,
        bit 14 whether it has to (kern 0x403e6a8, 0x403e580)
Its handler (irq 69, kern 0x403e4b0) goes through the pending lines: turns one
off, calls its callback with the level, which has the opposite level wait
next, clears it, turns it on and triggers it again. So a line interrupts once
for each trigger, when it has kept the level of its polarity for its time;
that the time is in ms is inferred, from 50 for the key and 200 for the
charger.

Power-chip interrupts reach the ARM as INTC bank 1 bit 4 (irq 36); the
dispatcher (flash 0x1666e) then reads the source bits from 0x82001020,
where bit 2 is the RTC (irq 66) and bit 5 the EIC (irq 69). 0x82001028
switches each source on: flash 0x166d6 sets a line's bit there and 0x1674a
clears it.

0x82001414 resets the chip's blocks while a bit is set: 2 the watchdog, 3 the
EIC, 5 the ADC (flash 0x1cc5c, 0x1ce10, 0x1ccee), and the RTC's bus side, PWM
and codec (1, 4, 6: 0x1cbc6, 0x1d028, 0x208c2), of which nothing is known to
be lost.

Why the chip was reset is in 0x82001574, bits 7, 11 and 12 (flash 0x110e4,
0x11098, 0x110d4); setting bit 14 or 15 of 0x82001578 clears bit 11 or 12
(0x110a8, 0x110f2; inferred). None is set after the power key. Three marks,
0x82001568, 0x8200156c and 0x82001570, are 0 after power-on, and the firmware
sets them all to 0x1f1f (0x1111e). Finding the second one 0 and the first not,
it takes the last run for ended by the watchdog (0x111da), so a restart by the
watchdog clears that one and leaves the others (inferred; with that, and the
RAM kept, the phone boots again without a key, as observed in the emulator).

Switching off (holding the red key, then Switch off!) ends in flash
0x10d5c: it sets the power-down bit of each supply (0x82001438..9c),
unlocks 0x82001588 with 0x6e7f and writes 0x1f to 0x82001418, then spins
at 0x10e0a. Bits 0-4 of 0x82001418 are the power-down bits of five supplies
that the chip runs from (the table at 0x43027ec has 0x02, 0x04, 0x08 and 0x10
for four of them) and 0x17b00 uses bit 5 for the crystal; all five together,
with the unlock, are taken as the chip cutting its own power.
"""
import datetime
from functools import partial

RTC_COUNT = (0x82001180, 0x82001184, 0x82001188, 0x8200118c)
RTC_SET = (0x82001190, 0x82001194, 0x82001198, 0x8200119c)
RTC_ALARM = (0x820011a0, 0x820011a4, 0x820011a8, 0x820011ac)
RTC_INT_EN = 0x820011b0
RTC_INT_MIN = 1 << 1
RTC_INT_ALARM = 1 << 4
RTC_SET_DONE = 0xff00      # bits 8-11 time set done, 12-15 alarm set done
RTC_EPOCH = datetime.datetime(2000, 1, 1)
UNIT_SECONDS = (1, 60, 3600, 86400)
UNIT_MODULO = (60, 60, 24, 1 << 16)
RTC_INT_STS = 0x820011b4
POWER_DOWN = 0x82001418
RTC_INT_CLR = 0x820011b8
ANA_INT_STS, ANA_INT_EN = 0x82001020, 0x82001028
ANA_IRQ_LINE = 36          # INTC bank 1 bit 4
ANA_INT_RTC = 1 << 2
ANA_INT_EIC = 1 << 5
EIC_BASE = 0x82001200
EIC_DATA, EIC_MASK, EIC_IEV, EIC_IE, EIC_RIS, EIC_MIS, EIC_CLR, EIC_TRIG, EIC_TIME = (
    0x00, 0x04, 0x14, 0x18, 0x1c, 0x20, 0x24, 0x28, 0x40)
EIC_LINES = 16
EIC_TIME_MS, EIC_TIME_ON = 0xfff, 1 << 14
RTC_SPARE, RTC_SPARE_SET = 0x820011d0, 0x820011d4
BLOCK_RESET = 0x82001414
RESET_WATCHDOG, RESET_EIC, RESET_ADC = 1 << 2, 1 << 3, 1 << 5
RESET_CAUSE, RESET_CONTROL = 0x82001574, 0x82001578
RESET_CLEARS = {1 << 14: 1 << 11, 1 << 15: 1 << 12}     # bit of RESET_CONTROL -> of RESET_CAUSE
MARKS = (0x82001568, 0x8200156c, 0x82001570)
MARK_WATCHDOG = MARKS[1]        # the one that a restart by the watchdog clears
POWER_ALL = 0x1f
RTC_LATCH_BLOCKS = 4000    # about 1 ms of emulated time


class Pmic:
    def __init__(self, machine, start):
        self.m = machine
        self.rtc_status = 0
        self.rtc_events = 0
        # RTC time (seconds since RTC_EPOCH) at emulated time zero
        self.rtc_base = int((start - RTC_EPOCH).total_seconds())
        self.rtc_generation = 0
        self.alarm = [0] * 4            # seconds, minutes, hours, days
        self.alarm_generation = 0
        self.eic_latched = 0            # lines that have interrupted
        self.eic_armed = 0              # lines triggered, which have yet to
        self.eic_due = {}               # line -> the event when it will have kept its level
        self.schedule_minute()

    def registers(self):
        return {}, {
            RTC_INT_CLR: self.on_rtc_clr,
            RTC_SPARE_SET: self.on_rtc_spare,
            ANA_INT_EN: lambda v: self.update(),
            **{EIC_BASE + off: lambda v: self.update() for off in (EIC_MASK, EIC_IEV, EIC_IE)},
            EIC_BASE + EIC_CLR: self.on_eic_clr,
            EIC_BASE + EIC_TRIG: self.on_eic_trigger,
            **{EIC_BASE + EIC_TIME + 4 * n: partial(self.on_eic_time, n) for n in range(EIC_LINES)},
            BLOCK_RESET: self.on_block_reset,
            RESET_CONTROL: self.on_reset_control,
            **{a: partial(self.on_rtc_set, i) for i, a in enumerate(RTC_SET)},
            **{a: partial(self.on_alarm_set, i) for i, a in enumerate(RTC_ALARM)},
            POWER_DOWN: self.on_power_down,
        }

    def analog_reads(self):
        return {
            RTC_INT_STS: lambda: self.rtc_status,
            **{a: partial(self.rtc_read, i) for i, a in enumerate(RTC_COUNT)},
            ANA_INT_STS: self.read_ana_int,
            EIC_BASE + EIC_RIS: lambda: self.eic_latched,
            EIC_BASE + EIC_MIS: self.eic_masked,
            EIC_BASE + EIC_DATA: lambda: self.m.eic_inputs() & self.reg(EIC_BASE + EIC_MASK),
            # what they read isn't known, and the firmware only sets more bits
            EIC_BASE + EIC_CLR: lambda: 0,
            EIC_BASE + EIC_TRIG: lambda: 0,
            RESET_CAUSE: lambda: self.reg(RESET_CAUSE),
        }

    def seconds_per_block(self):
        return 1 / (1000 * self.m.blocks_per_ms)

    def rtc_now(self):
        return self.rtc_base + int(self.m.nblocks * self.seconds_per_block())

    def rtc_read(self, index):
        return self.rtc_now() // UNIT_SECONDS[index] % UNIT_MODULO[index]

    def blocks_until(self, seconds):
        """Blocks until the RTC reads `seconds`."""
        return (seconds - self.rtc_base) * 1000 * self.m.blocks_per_ms - self.m.nblocks

    def schedule_minute(self):
        self.rtc_generation += 1
        gen = self.rtc_generation
        now = self.rtc_now()
        self.m.schedule(max(1, self.blocks_until(now - now % 60 + 60)),
                        lambda: self.minute_tick(gen))

    def minute_tick(self, gen):
        if gen != self.rtc_generation:
            return
        self.rtc_event(RTC_INT_MIN)
        self.schedule_minute()

    def on_rtc_set(self, index, value):
        now = self.rtc_now()
        field = now // UNIT_SECONDS[index] % UNIT_MODULO[index]
        self.rtc_base += ((value & 0xffff) - field) * UNIT_SECONDS[index]
        self.schedule_minute()
        self.schedule_alarm()
        bit = 1 << (8 + index)
        self.m.schedule(RTC_LATCH_BLOCKS, lambda: self.rtc_event(bit))

    def on_alarm_set(self, index, value):
        """Alarm registers latch like the time ones and acknowledge with bits
        12-15 (the driver waits for them, flash 0x16e12, then asserts)."""
        bit = 1 << (12 + index)
        self.m.schedule(RTC_LATCH_BLOCKS, lambda: self.rtc_event(bit))
        self.alarm[index] = value & 0xffff
        self.schedule_alarm()

    def shift(self, seconds):
        """Move the RTC by `seconds` (the emulator's own correction, not the
        firmware setting the time)."""
        if seconds:
            self.rtc_base += seconds
            self.schedule_minute()
            self.schedule_alarm()

    def clock(self):
        """The RTC's date and time now."""
        return RTC_EPOCH + datetime.timedelta(seconds=self.rtc_now())

    def alarm_seconds(self):
        return sum(v * u for v, u in zip(self.alarm, UNIT_SECONDS))

    def schedule_alarm(self):
        """The alarm fires when the counters reach the alarm registers; an
        alarm time already past never fires."""
        self.alarm_generation += 1
        gen = self.alarm_generation
        blocks = self.blocks_until(self.alarm_seconds())
        if blocks > 0:
            self.m.schedule(blocks, lambda: self.alarm_due(gen))

    def alarm_due(self, gen):
        if gen == self.alarm_generation:
            print(f"[block {self.m.nblocks}] rtc: alarm {RTC_EPOCH + datetime.timedelta(seconds=self.alarm_seconds())}")
            self.rtc_event(RTC_INT_ALARM)

    def rtc_event(self, bits):
        self.rtc_status |= bits
        self.rtc_events += 1
        self.update()

    def on_rtc_clr(self, value):
        self.rtc_status &= ~value
        self.update()

    def reg(self, addr):
        return self.m.regs.get(addr, 0)

    def on_rtc_spare(self, value):
        self.m.regs[RTC_SPARE] = value & 0xffff

    def kept(self, by_watchdog):
        """Registers that the next boot finds as they are: the RTC's spare
        word, and after a restart by the watchdog the marks, but for its own."""
        marks = [a for a in MARKS if a != MARK_WATCHDOG] if by_watchdog else []
        return {a: self.reg(a) for a in (RTC_SPARE, *marks)}

    def on_block_reset(self, value):
        """The blocks whose bit is set go back to what they were at power-on."""
        if value & RESET_WATCHDOG:
            self.m.watchdog.reset()
        if value & RESET_ADC:
            self.m.adi.reset_adc()
        if value & RESET_EIC:
            for off in (EIC_MASK, EIC_IEV, EIC_IE, *range(EIC_TIME, EIC_TIME + 4 * EIC_LINES, 4)):
                self.m.regs[EIC_BASE + off] = 0
            self.eic_latched = self.eic_armed = 0
            self.update()

    def on_reset_control(self, value):
        for bit, cause in RESET_CLEARS.items():
            if value & bit:
                self.m.regs[RESET_CAUSE] = self.reg(RESET_CAUSE) & ~cause

    def on_power_down(self, value):
        if value & POWER_ALL == POWER_ALL and self.m.adi.power_unlocked():
            self.m.power_off()

    def on_eic_clr(self, value):
        self.eic_latched &= ~value
        self.update()

    def on_eic_trigger(self, value):
        self.eic_armed |= value & 0xffff
        self.update()

    def on_eic_time(self, line, value):
        self.eic_stop_waiting(line)     # to start again with the new time
        self.update()

    def eic_stop_waiting(self, line):
        event = self.eic_due.pop(line, None)
        if event:
            self.m.cancel(event)

    def eic_look(self):
        """Start or stop the time that the triggered lines have to keep the
        level of their polarity."""
        waiting = self.eic_armed & ~(self.m.eic_inputs() ^ self.reg(EIC_BASE + EIC_IEV))
        for line in range(EIC_LINES):
            if not waiting >> line & 1:
                self.eic_stop_waiting(line)
            elif line not in self.eic_due:
                time = self.reg(EIC_BASE + EIC_TIME + 4 * line)
                ms = time & EIC_TIME_MS if time & EIC_TIME_ON else 0
                if ms:
                    self.eic_due[line] = self.m.schedule(ms * self.m.blocks_per_ms, partial(self.eic_kept, line))
                else:
                    self.eic_latch(line)

    def eic_kept(self, line):
        del self.eic_due[line]
        self.eic_latch(line)
        self.update()

    def eic_latch(self, line):
        self.eic_armed &= ~(1 << line)
        self.eic_latched |= 1 << line

    def eic_masked(self):
        return self.eic_latched & self.reg(EIC_BASE + EIC_IE)

    def rtc_pending(self):
        # update-done events always interrupt; ticks only when enabled
        return self.rtc_status & (RTC_SET_DONE | self.reg(RTC_INT_EN))

    def read_ana_int(self):
        return ((ANA_INT_RTC if self.rtc_pending() else 0) | (ANA_INT_EIC if self.eic_masked() else 0)
                ) & self.reg(ANA_INT_EN)

    def update(self):
        self.eic_look()
        self.m.intc.set_line(ANA_IRQ_LINE, self.read_ana_int())
