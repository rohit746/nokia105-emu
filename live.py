#!/usr/bin/env python3
"""Live window for the emulator: the LCD inside a drawing of the phone.
Clicks on the drawn keys and keyboard keys become phone key presses. While
the phone sleeps, emulated time follows the wall clock; while it is busy it
runs slower than real time. The boot runs ahead of the wall clock until
the home screen (or a key press), except while sound plays, and the RTC is
then set back to the real time (--slow-boot: boot at the phone's pace).

usage: .venv/bin/python -I live.py [--scale N] [--no-skin] [emu.py options]

Keys: arrows = navigate, Enter/space = select, [ and ] (or F1/F2) = left
and right soft keys, Backspace = right soft key, c = call (green),
Escape = end/power (red), 0-9 * # = keypad, h = plug/unplug a headset,
i = somebody calls the phone (with --cell), p = plug/unplug the charger, - and = = battery 0.1 V lower/higher,
s = screenshot, r = start/stop recording, t = show/hide what the kernel is
doing: a second window with its tasks, queues, timers and memory pools,
m = short messages, with --sim-card and --cell: a window with what the phone
sent and got, where you can send it one.

The screen dims and darkens with the phone's backlight, the key labels
glow while the keypad backlight is on, and the torch lights up on the top
edge (up twice on the home screen toggles it).

Holding the red key switches the phone off (Switch off!); holding it again
switches it back on, booting from the saved phone with its clock carried
on. Plugging the charger into a phone that is off starts it charging, as
on the phone (hold the red key then to switch it on). When the phone hangs and
its watchdog restarts it, it boots again by itself. If the emulator itself
stops, on an error say, holding the red key restarts the phone the same way. Each
time the phone boots again its output goes to out/boot2, out/boot3 and so on.

Screenshots (the screen at 3x, and the whole phone) and recordings (an
animated GIF of the screen) go to out/shots/.

Sound plays through ffplay (from ffmpeg) and is also saved to out/audio.wav.
Settings changed on the phone are kept in state/flash.bin between sessions:
saved 2 s after each change and when the window closes (close button,
Cmd+Q or Ctrl+C). --fresh starts again from the dump.
"""
import argparse
import datetime
import math
import signal
import sys
import threading
import time
import tkinter as tk
from pathlib import Path

from PIL import Image, ImageTk

sys.path.insert(0, str(Path(__file__).resolve().parent))
import callcontrol  # noqa: E402
import emu  # noqa: E402
import lcd  # noqa: E402
import lights  # noqa: E402
import skin  # noqa: E402
import sms  # noqa: E402

KEYS = {
    "Up": "up", "Down": "down", "Left": "left", "Right": "right",
    "Return": "select", "KP_Enter": "select", "space": "select",
    "bracketleft": "lsoft", "F1": "lsoft",
    "bracketright": "rsoft", "F2": "rsoft", "BackSpace": "rsoft",
    "c": "call", "Escape": "end",
    "asterisk": "*", "numbersign": "#",
    **{str(d): str(d) for d in range(10)},
    **{f"KP_{d}": str(d) for d in range(10)},
}
HELP = ("arrows  Enter=select  [ ]=soft keys  c=call  Esc=end  0-9 * #  h=headset  p=charger  "
        "-/= battery  i=incoming call  s=screenshot  r=record  t=tasks  m=messages")
BATTERY_KEYS = {"minus": -100, "KP_Subtract": -100, "equal": 100, "plus": 100, "KP_Add": 100}
# a key release this soon after its press is taken as autorepeat
REPEAT_MS = 40
# window height to leave for the title bar, the desktop's bars and the
# status lines when choosing a scale
ROOM = 120
# screenshots and recordings are scaled up by these, in whole pixels
SHOT_SCALE, GIF_SCALE = 3, 2
MAX_RECORDING_S = 120
LOOK_S = 0.5    # how often the window of tasks is brought up to date
# how bright the screen looks with the backlight off (a dark LCD still shows
# a faint image), at the lowest level and, scaled up to 1, at the highest
BACKLIGHT_OFF, BACKLIGHT_MIN = 0.08, 0.7


def brightness(level):
    if level is None:
        return BACKLIGHT_OFF
    return BACKLIGHT_MIN + (1 - BACKLIGHT_MIN) * min(level, lights.MAX_LEVEL) / lights.MAX_LEVEL


class Tasks:
    """The window that lists what the kernel is doing (threadx.py)."""

    def __init__(self, root, close):
        self.top = tk.Toplevel(root)
        self.top.title("Tasks of the phone")
        self.top.protocol("WM_DELETE_WINDOW", close)
        for key in ("<t>", "<Escape>"):
            self.top.bind(key, lambda _: close())
        bar = tk.Scrollbar(self.top)
        bar.pack(side="right", fill="y")
        self.text = tk.Text(self.top, font=("Menlo", 11), width=122, height=48, wrap="none",
                            yscrollcommand=bar.set, state="disabled")
        self.text.pack(side="left", fill="both", expand=True)
        bar.configure(command=self.text.yview)
        self.shown = None
        self.next_look = 0

    def refresh(self, machine):
        """Show the machine's last look at the kernel, and ask for the next."""
        look = machine.kernel
        if look is not None and look is not self.shown:
            self.shown = look
            at = self.text.yview()[0]
            self.text.configure(state="normal")
            self.text.replace("1.0", "end", look.text())
            self.text.configure(state="disabled")
            self.text.yview_moveto(at)
        if machine.stop_reason is None and time.monotonic() >= self.next_look:
            self.next_look = time.monotonic() + LOOK_S
            machine.request_look()


class Messages:
    """The window with the short messages of the made-up network (sms.py): what
    the phone sent and got, and a line to send it one."""

    def __init__(self, root, send, close, sender="+15550100101"):
        self.top = tk.Toplevel(root)
        self.top.title("Messages of the made-up network")
        self.top.protocol("WM_DELETE_WINDOW", close)
        self.top.bind("<Escape>", lambda _: close())
        self.send, self.shown = send, None
        self.list = tk.Text(self.top, font=("Menlo", 11), width=70, height=20, wrap="word", state="disabled")
        self.list.pack(fill="both", expand=True)
        line = tk.Frame(self.top)
        line.pack(fill="x")
        tk.Label(line, text="From").pack(side="left")
        self.sender, self.text = tk.Entry(line, width=14), tk.Entry(line)
        self.sender.insert(0, sender)
        self.sender.pack(side="left")
        self.text.pack(side="left", fill="x", expand=True)
        self.text.bind("<Return>", lambda _: self.submit())
        tk.Button(line, text="Send to the phone", command=self.submit).pack(side="right")
        self.problem = tk.Label(self.top, anchor="w", fg="red")
        self.problem.pack(fill="x")
        self.text.focus_set()

    def submit(self):
        sender, text = self.sender.get().strip(), self.text.get()
        if not text:
            return
        try:
            sms.check(sender, text)
        except ValueError as e:
            self.problem.configure(text=str(e))
            return
        self.problem.configure(text="")
        self.send(sender, text)
        self.text.delete(0, "end")

    def refresh(self, messages):
        lines = [f"{m.time:%H:%M}  {m.way()}, {m.state}\n    {m.text}\n" for m in list(messages)]
        if lines != self.shown:
            self.shown = lines
            self.list.configure(state="normal")
            self.list.replace("1.0", "end", "".join(lines))
            self.list.configure(state="disabled")
            self.list.see("end")


class Window:
    def __init__(self, machine, scale, skinned):
        self.m = machine
        self.root = tk.Tk()
        self.root.title("Nokia 105 (emulated)")
        self.root.configure(bg=skin.BG)
        if scale is None:
            tall = skin.H + 2 * skin.MARGIN if skinned else lcd.HEIGHT
            scale = max(1, min(3, (self.root.winfo_screenheight() - ROOM) / tall // 0.25 * 0.25))
        self.scale = scale
        self.phone = skin.Phone(self.scale) if skinned else None
        if self.phone:
            width, height = self.phone.size
            x, y, x1, y1 = self.phone.lcd_box
            self.lcd_size = (x1 - x, y1 - y)
        else:
            x = y = 0
            self.lcd_size = width, height = (round(lcd.WIDTH * self.scale), round(lcd.HEIGHT * self.scale))
        self.canvas = tk.Canvas(self.root, width=width, height=height, bg="black",
                                highlightthickness=0, borderwidth=0)
        self.canvas.pack()
        self.lit = {}
        if self.phone:
            # the phone with the keypad backlight off and on
            self.bodies = [ImageTk.PhotoImage(self.phone.image),
                           ImageTk.PhotoImage(self.phone.image_glowing)]
            self.body = self.canvas.create_image(0, 0, image=self.bodies[0], anchor="nw")
            at, img = self.phone.torch
            self.photos = [ImageTk.PhotoImage(img)]
            self.torch = self.canvas.create_image(*at, image=self.photos[0], anchor="nw", state="hidden")
            for name, (at, img) in self.phone.lit.items():
                self.photos.append(ImageTk.PhotoImage(img))
                self.lit[name] = self.canvas.create_image(*at, image=self.photos[-1], anchor="nw",
                                                          state="hidden")
            self.canvas.bind("<ButtonPress-1>", self.on_click)
            self.canvas.bind("<ButtonRelease-1>", self.on_unclick)
            self.canvas.bind("<Motion>", self.on_motion)
        self.screen = self.canvas.create_image(x, y, anchor="nw")
        bar = tk.Frame(self.root, bg=skin.BG)
        bar.pack(fill="x")
        self.status = tk.Label(bar, anchor="w", font=("Menlo", 11), bg=skin.BG)
        self.status.pack(side="left", fill="x", expand=True)
        self.record_button = tk.Button(bar, text="Record", command=self.toggle_recording,
                                       highlightbackground=skin.BG)
        self.record_button.pack(side="right")
        tk.Button(bar, text="Screenshot", command=self.screenshot,
                  highlightbackground=skin.BG).pack(side="right")
        tk.Label(self.root, text=HELP, anchor="w", justify="left", font=("Menlo", 10), fg="gray40",
                 bg=skin.BG, wraplength=width).pack(fill="x")
        self.held = set()
        self.pending_release = {}
        self.clicked = None
        self.shown = None
        self.lights = None
        self.lcd_image = None   # the screen as last drawn, at LCD size
        self.screen_image = None    # and as shown in the window
        self.recording = None   # [(wall time, screen)] while recording
        self.tasks = None       # the window that shows them, while it is open
        self.messages = None    # the window of messages, while it is open
        self.notice = None      # (text, until wall time) for the status line
        self.root.bind("<KeyPress>", self.on_press)
        self.root.bind("<KeyRelease>", self.on_release)
        # quitting by any route goes through close(), which saves the phone
        self.root.protocol("WM_DELETE_WINDOW", self.close)
        self.root.createcommand("tk::mac::Quit", self.close)      # Cmd+Q on macOS
        for sig in (signal.SIGINT, signal.SIGTERM):                # Ctrl+C, kill
            signal.signal(sig, lambda *_: self.root.after(0, self.close))
        self.closing = False
        self.off_since = None   # wall time the phone switched itself off or the emulator stopped
        self.thread = threading.Thread(target=machine.run, daemon=True)

    def on_press(self, event):
        if event.keysym == "h":
            self.m.inject("headset", not self.m.eic.headset)
            return
        if event.keysym == "p":
            if self.m.stop_reason == emu.POWERED_OFF:
                self.power_on(key=False, charger=True)
            else:
                self.m.inject("charger", not self.m.battery.plugged)
            return
        if event.keysym in BATTERY_KEYS:
            self.m.inject("battery", self.m.battery.mv + BATTERY_KEYS[event.keysym])
            return
        if event.keysym in ("s", "r"):
            (self.screenshot if event.keysym == "s" else self.toggle_recording)()
            return
        if event.keysym == "i":
            self.m.inject("ring", callcontrol.NUMBER)
            return
        if event.keysym in ("t", "m"):
            (self.toggle_tasks if event.keysym == "t" else self.toggle_messages)()
            return
        name = KEYS.get(event.keysym)
        if name is None:
            return
        cancel = self.pending_release.pop(name, None)
        if cancel is not None:          # autorepeat: the key never went up
            self.root.after_cancel(cancel)
            return
        self.press(name)

    def on_release(self, event):
        name = KEYS.get(event.keysym)
        if name in self.held:
            self.pending_release[name] = self.root.after(REPEAT_MS, self.release, name)

    def on_click(self, event):
        self.clicked = self.phone.key_at(event.x, event.y)
        if self.clicked:
            self.press(self.clicked)

    def on_unclick(self, event):
        if self.clicked:
            self.release(self.clicked)
            self.clicked = None

    def on_motion(self, event):
        self.canvas.configure(cursor="hand2" if self.phone.key_at(event.x, event.y) else "")

    def press(self, name):
        if name not in self.held:
            self.held.add(name)
            if self.m.stop_reason is not None and name == emu.keypad.POWER_KEY:
                self.power_on()
            else:
                self.m.inject("press", name)
            self.light(name, "normal")

    def power_on(self, key=True, charger=None):
        """Switch the phone on again. A new machine boots from the saved
        phone with its clock and battery carried on from the old one's,
        and the red key held for as long as it is held here: let go too
        soon and the firmware switches off again, as on the phone. Without
        the key but with the charger plugged in, it starts charging."""
        self.thread.join()          # the old machine saves the phone as it ends
        off_for = time.monotonic() - (self.off_since or time.monotonic())
        machine = self.m.successor(off_for, charger)
        if key:
            machine.keypad.press(emu.keypad.POWER_KEY)
        self.m, self.off_since = machine, None
        self.thread = threading.Thread(target=machine.run, daemon=True)
        self.thread.start()

    def release(self, name):
        self.pending_release.pop(name, None)
        if name in self.held:
            self.held.discard(name)
            self.m.inject("release", name)
            self.light(name, "hidden")

    def toggle_tasks(self):
        if self.tasks is None:
            self.tasks = Tasks(self.root, self.toggle_tasks)
        else:
            self.tasks.top.destroy()
            self.tasks = None

    def toggle_messages(self):
        if self.messages is not None:
            self.messages.top.destroy()
            self.messages = None
        elif self.m.centre is None:
            self.notice = ("no network: start with --sim-card --cell", time.monotonic() + 4)
        else:
            self.messages = Messages(self.root, self.send_message, self.toggle_messages)

    def send_message(self, sender, text):
        """A phone that is off gets it when it registers again."""
        if self.m.stop_reason is None:
            self.m.inject("message", (sender, text))
        else:
            self.m.centre.send(sender, text)

    def light(self, name, state):
        if name in self.lit:
            self.canvas.itemconfigure(self.lit[name], state=state)

    def refresh(self):
        backlight, keypad, torch = self.m.lights.state
        if self.phone and (keypad, torch) != self.lights:
            self.canvas.itemconfigure(self.body, image=self.bodies[keypad])
            self.canvas.itemconfigure(self.torch, state="normal" if torch else "hidden")
        self.lights = keypad, torch
        off = self.m.stop_reason == emu.POWERED_OFF
        if self.m.stop_reason is not None and self.off_since is None:
            self.off_since = time.monotonic()
        if off and self.m.battery.plugged and not self.closing:
            # switched off on the charger: the charger keeps it charging
            self.power_on(key=False)
            off = False
        elif self.m.restarted and not self.closing:
            self.power_on(key=False)        # by itself, as the phone does
        version = (self.m.lcdc.refreshes, self.m.panel.pixels, backlight, off)
        if version != self.shown:
            if self.shown is None or version[:2] != self.shown[:2]:
                self.lcd_image = Image.frombuffer("RGB", (lcd.WIDTH, lcd.HEIGHT), self.m.panel.fb.tobytes(),
                                                  "raw", "BGR;16", 0, 1)
                if self.recording is not None:
                    self.recording.append((time.monotonic(), self.lcd_image))
            self.shown = version
            img = self.lcd_image
            shade = 0 if off else brightness(backlight)
            if shade < 1:
                img = img.point(lambda v: round(v * shade))
            # whole pixels first, then averaged down to a fractional scale
            n = math.ceil(self.lcd_size[0] / lcd.WIDTH)
            img = img.resize((lcd.WIDTH * n, lcd.HEIGHT * n), Image.NEAREST)
            if img.size != self.lcd_size:
                img = img.resize(self.lcd_size, Image.BOX)
            self.screen_image = img
            self.photo = ImageTk.PhotoImage(img)
            self.canvas.itemconfigure(self.screen, image=self.photo)
        ms = self.m.nblocks // emu.BLOCKS_PER_MS
        if off:
            state = "switched off: hold the red key (Esc) to switch on, or plug the charger in (p)"
        elif self.m.stop_reason is not None:
            state = f"stopped ({self.m.stop_reason}): hold the red key (Esc) to restart"
        else:
            state = "booting" if self.m.lcdc.refreshes < 3 else "running"
        power = self.m.battery
        notes = [f"battery {power.mv / 1000:.2f} V" + (" charging" if power.charging else
                                                       " full" if power.full else
                                                       " charger in" if power.plugged else "")]
        if torch:
            notes.append("torch on")
        if self.recording:
            seconds = time.monotonic() - self.recording[0][0]
            if seconds >= MAX_RECORDING_S:
                self.toggle_recording()
            else:
                notes.append(f"recording {int(seconds) // 60}:{int(seconds) % 60:02d}")
        if self.notice and time.monotonic() < self.notice[1]:
            notes.append(self.notice[0])
        self.status.configure(text=f" {ms // 60000}:{ms // 1000 % 60:02d}.{ms // 100 % 10} emulated  "
                                   + "  ".join([state] + notes))
        if self.tasks is not None:
            self.tasks.refresh(self.m)
        if self.messages is not None:
            self.messages.refresh(self.m.centre.messages)
        if not self.closing:
            self.root.after(40, self.refresh)

    def shot_path(self, suffix):
        folder = self.m.base_out / "shots"
        folder.mkdir(parents=True, exist_ok=True)
        stem = datetime.datetime.now().strftime("%Y-%m-%d_%H-%M-%S")
        path, n = folder / (stem + suffix), 2
        while path.exists():
            path, n = folder / f"{stem}-{n}{suffix}", n + 1
        return path

    def saved(self, path):
        self.notice = (f"saved {path.name}", time.monotonic() + 4)
        print(f"saved {path}", flush=True)

    def screenshot(self):
        """The screen as the phone drew it, scaled up, and when the phone is
        drawn, the whole window's phone as it looks now."""
        if self.lcd_image is None:
            return
        path = self.shot_path(".png")
        self.lcd_image.resize((lcd.WIDTH * SHOT_SCALE, lcd.HEIGHT * SHOT_SCALE), Image.NEAREST).save(path)
        if self.phone:
            keypad, torch = self.lights
            img = (self.phone.image_glowing if keypad else self.phone.image).copy()
            for name in self.held:
                if name in self.phone.lit:
                    at, over = self.phone.lit[name]
                    img.paste(over, at, over)
            if torch:
                at, over = self.phone.torch
                img.paste(over, at, over)
            img.paste(self.screen_image, self.phone.lcd_box[:2])
            img.save(path.with_name(path.stem + "-phone.png"))
        self.saved(path)

    def toggle_recording(self):
        if self.recording is None:
            if self.lcd_image is not None:
                self.recording = [(time.monotonic(), self.lcd_image)]
                self.record_button.configure(text="Stop")
            return
        frames, self.recording = self.recording, None
        self.record_button.configure(text="Record")
        times = [t for t, _ in frames] + [time.monotonic()]
        durations = [max(20, round((b - a) * 1000)) for a, b in zip(times, times[1:])]
        size = (lcd.WIDTH * GIF_SCALE, lcd.HEIGHT * GIF_SCALE)
        images = [img.resize(size, Image.NEAREST) for _, img in frames]
        path = self.shot_path(".gif")
        images[0].save(path, save_all=True, append_images=images[1:], duration=durations, loop=0)
        self.saved(path)

    def close(self):
        if self.closing:
            return
        self.closing = True
        if self.recording is not None:
            self.toggle_recording()
        self.m.stop("window closed")
        self.m.input_ready.set()
        self.thread.join(timeout=10)
        self.root.destroy()

    def run(self):
        self.thread.start()
        self.refresh()
        self.root.mainloop()


def main():
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    p.add_argument("--scale", type=float, default=None,
                   help="window pixels per LCD pixel (default: the largest up to 3 that fits the screen)")
    p.add_argument("--no-skin", dest="skin", action="store_false",
                   help="show only the screen, without the phone around it")
    p.add_argument("--mute", action="store_true", help="don't play sound (it is still saved to out/audio.wav)")
    p.add_argument("--slow-boot", dest="fast_boot", action="store_false",
                   help="boot at the phone's own pace (about 7.5 s) instead of skipping its waits")
    p.add_argument("--fresh", action="store_true",
                   help="start from the dump, ignoring the saved phone state (it is replaced on exit)")
    # a live session has no block budget unless it is given one
    args = emu.parse_args(parser=p, max_blocks=1 << 62)
    # the live phone keeps its flash between sessions
    if args.state is None:
        args.state = emu.ROOT / "state" / "flash.bin"
    if args.fresh and args.state.exists():
        args.state.rename(args.state.with_name(args.state.name + ".old"))
    machine = emu.Machine(args)
    machine.realtime = True
    machine.fast_boot = args.fast_boot
    machine.vbc.live = not args.mute
    Window(machine, args.scale, args.skin).run()


if __name__ == "__main__":
    sys.exit(main())
