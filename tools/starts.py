"""Where the crawls of tools/crawl.py begin: what is stored on the phone, its card, its network and what is
plugged in, and what happens then. All of it is made up. tools/crawl.py keeps what it found from a start as long as
that and those before it stay as they are.
"""
import sys
from pathlib import Path
from typing import NamedTuple

ROOT = Path(__file__).resolve().parent.parent
sys.path[:0] = [str(ROOT), str(ROOT / "tools"), str(ROOT / "tests")]
import interface  # noqa: E402
import options  # noqa: E402
import records  # noqa: E402
import simcard  # noqa: E402
import sms  # noqa: E402
import user_records  # noqa: E402


class Start(NamedTuple):
    about: str
    options: tuple = ()
    items: dict = {}
    keys: str = ""              # as nv_items.keys has them, from the home screen on
    before: object = None       # gets the phone before it is switched on
    codes: bool = False         # dial the codes from its home screen too
    event: bool = False         # only what is new there: it doesn't go through the places known from before
    deepest: int = 25           # steps from the start


HOME = "1:400 2:400 3:400 4:400 s:22000 s:2500"      # the PIN, and it registers; the second select only wakes the screen
CARD = "--sim-card", "--cell"
TODAY = dict(year=2026, month=10, day=29)       # coverage.EXTRA_RTC
GO_TO = interface.SHORTCUT_COUNT
SOMEBODY = "+15550100101"
SCREENED, SCREENED_BOX = "5550106", 2       # a number of the made-up list of them, and where its messages are: docs/records.csv


def stored():
    """Made-up things of every kind that the phone keeps."""
    shows = user_records.SHOWS
    things = {item: fields for name, show in shows.items() if "message" not in name and name not in ("a draft",) for item, fields in show.items.items()}
    texts = [(p, records.READ) for p in user_records.came("Made-up one")] + \
        [(p, records.UNREAD) for p in user_records.came(user_records.HINDI, "5550103")] + \
        [(p, records.READ) for p in user_records.came("Call 5550106 or see www.example.com or write to a@example.com", "5550104")] + \
        [(p, records.READ) for p in user_records.came(user_records.LONG, reference=7)] + \
        [(p, records.SENT) for p in records.split("Made-up sent", address=user_records.SENT)] + \
        [(p, records.UNSENT) for p in records.split("Made-up draft")] + \
        [(p, records.READ) for p in user_records.came("Made-up screened", SCREENED)]
    things |= shows["the counts of messages"].items | shows["the SOS message"].items
    things |= {0xdaf: dict(order=[*range(GO_TO), GO_TO + 1]), 0xdb0: dict(shown=[1] * GO_TO)}
    things |= {0x2bc: dict(length=8, subscriber="9" + simcard.SUBSCRIBER.imsi), 0x2bd: dict(number=simcard.CARD_NUMBER)}     # else it forgets the calls
    things |= {0x2ed: dict(count=1, lists=[dict(members_count=2, name="Friends", members=[
        dict(number="5550108", name="Made-up Ben"), dict(number="5550105", name="Made-up Eve")])])}
    things[0xd31] = dict(alarms=[*user_records.ALARMS[:10], REMINDER])
    things |= {0xdb1: dict(value=1)}                        # words are completed from the dictionary while typing
    things |= {0x2e8: dict(boxes=[0] * (len(texts) - 1) + [SCREENED_BOX])}
    return things | user_records.places(0x2ee, [user_records.message(p, state) for p, state in texts])


class Comes(NamedTuple):
    """before of a Start: a short message comes that the network can't send otherwise."""
    text: object
    fields: dict            # of its records.Packet
    ms: int = 38_000

    def __call__(self, phone):
        centre, imsi = phone.centre, simcard.SUBSCRIBER.imsi

        def send():
            packet, = sms.incoming("", SOMEBODY, centre.clock(), 1)
            first = packet.first | records.HEADER * ("header" in self.fields)
            centre.waiting[imsi].append((packet._replace(text=self.text, first=first, **self.fields), lambda cause: None))
            centre.call(imsi)
        phone.schedule(self.ms * options.BLOCKS_PER_MS, send)


VCARD = b"BEGIN:VCARD\r\nVERSION:2.1\r\nN:Made-up\r\nTEL:5550109\r\nEND:VCARD\r\n"
PORTS, VCARD_PORT, EIGHT_BITS, AT_ONCE = 5, b"\x23\xf4\0\0", 4, 0x10       # 3GPP 23.040 9.2.3.24.4, 23.038 4
REMINDER = dict(user_records.ALARMS[10], first=TODAY, next=TODAY, last=TODAY)
SOON = dict(used=1, on=1, kind=records.RINGS, time=dict(hour=9, minute=1), next=TODAY)
BOUGHT = 0x2f7c             # docs/records.csv: doodle_state
GAMES = {0xd4b: dict(used=1, sound=1, scores=[321, 54, 7], bought=BOUGHT), 0xd4c: dict(used=1, sound=1, bought=BOUGHT),
         0xd4d: dict(used=1, sound=1, scores=[321], bought=BOUGHT), 0xd4e: dict(used=1, sound=1, unlocked=1)}
RINGING = {0xd31: dict(alarms=[SOON, *user_records.ALARMS[1:]])}

STARTS = {
    "bare": Start("no SIM card, nothing stored", codes=True),
    "card": Start("a SIM card in a network, nothing stored", CARD, keys=HOME, codes=True),
    "used": Start("a SIM card in a network, and something of every kind stored", CARD, stored(), HOME),
    "no coverage": Start("a SIM card without a network, and something of every kind stored", CARD[:1], stored() | {0x2d7: dict(on=1)}, HOME),
    "other look": Start("the main menu has its other look, which only an AT command for tests sets", CARD, {0xd55: dict(value=3)}, HOME),
    "headset": Start("a headset is plugged in", ("--headset",), stored()),
    "memory card": Start("an empty memory card in the slot", ("--memory-card",), stored()),
    "computer": Start("a computer is plugged in", ("--computer",)),
    "games": Start("the four games that have to be bought were bought", items=GAMES),
    "PIN": Start("the SIM card asks for its PIN", CARD, keys=".", event=True),
    "called": Start("somebody calls", (*CARD, "--ring", "38000"), stored(), HOME + " .:5000", event=True),
    "calling": Start("a call that the phone made", CARD, stored(), HOME + " 5:400 5:400 5:400 0:400 1:400 0:400 7:400 c:8000", event=True),
    "message": Start("a message comes", (*CARD, "--sms", f"38000:{SOMEBODY}:Made-up news"), stored(), HOME + " .:8000", event=True),
    "flash message": Start("a message comes that shows at once", CARD, stored(), HOME + " .:8000",
                           Comes("Made-up flash", dict(coding=AT_ONCE)), event=True),
    "contact card": Start("somebody's contact card comes", CARD, stored(), HOME + " .:8000",
                          Comes(VCARD, dict(coding=EIGHT_BITS, header=((PORTS, VCARD_PORT),))), event=True),
    "alarm": Start("an alarm rings", items=stored() | RINGING, keys=".:52000", event=True),
    "test code": Start("the code for tests with random keys was used, which fills the phone book", event=True,
                       keys="#:300 *:300 8:300 3:300 7:300 8:300 #:300 8:300 #:2500 s:70000"),
    "charging": Start("the charger is plugged in", ("--charger",), event=True),
    "low battery": Start("the battery is nearly flat", ("--battery-mv", "3500"), event=True),
}
