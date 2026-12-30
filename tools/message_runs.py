#!/usr/bin/env python3
"""What the unmodified firmware does with the short messages and the codes of the
made-up network, sms.py and ussd.py (docs/NETWORK.md): gets and sends messages, in
parts too, with a report on their delivery, and asks with a code, as *100#.

usage: .venv/bin/python -I tools/message_runs.py check             all of RUNS (make sms)
       .venv/bin/python -I tools/message_runs.py show [NAME ...]   what went by in them, step by step
           --screens DIR   save every screen of each run there: keep them here

The runs are like those of tools/cell_runs.py, with a phone that has nothing of its
owner. Besides what goes by and what it draws they check what the phone has in its storage.
"""
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path[:0] = [str(ROOT), str(ROOT / "tests"), str(ROOT / "tools")]
import cell_runs  # noqa: E402
import nvstore  # noqa: E402
import records  # noqa: E402
import simcard  # noqa: E402
import sms  # noqa: E402
import user_records  # noqa: E402
import ussd  # noqa: E402
from cell_runs import PIN, REGISTERS, Run  # noqa: E402
from user_records import message, places  # noqa: E402

FIRST, ROOM, REPORTS = 0x2ee, 500, 0x2d7                    # items: the messages, and whether reports are wanted
NETWORKS_TIME = 0x26f                                       # and whether a message keeps the time that the network gave it
SENT, AWAITED, REPORTED = 4, 5, 6                           # states of a message in them: docs/RECORDS.md
AWAKE = PIN + "7500 "                                      # the home screen, still lit, right after registering
WRITE = "s:1500 s:1500 s:1500 2:1500 3:1500 s:2000 s:2000 "     # Messages, Create message, "Ad", Options, Send
DRAFT = "s:1500 s:1500 dx3:900 s:2000 s:3000 s:2000 d:1000 s:2500 s:2000 s:2000 "   # Drafts, read, Edit, Send
SOMEBODY, NOBODY = "5x3:600 0:600 1:700 0:600 7:600 s:", "5x3:600 0:600 1:700 9:600 9:700 s:"
MYSELF = "1:600 5x3:600 0:600 1:700 0:600 0:700 1:600 0:600 0:700 s:"
OWN = simcard.OWN_NUMBER.lstrip("+")
SHORT, HINDI = "Made-up hello", "नमस्ते"
LONG = ("This made-up text has more letters than one message has room for, so it goes in parts, each with a header that says "
        "which it is. ") * 3 + "Made-up end."

ASKS = "phone CHANNEL REQUEST", "network IMMEDIATE ASSIGNMENT", "phone CM SERVICE REQUEST", "network CIPHERING MODE COMMAND", \
    "phone CIPHERING MODE COMPLETE"
ANSWERS = "network PAGING REQUEST TYPE 1", "phone CHANNEL REQUEST", "phone PAGING RESPONSE", "phone CIPHERING MODE COMPLETE"
FORWARDING = *ASKS, "phone REGISTER", "network RELEASE COMPLETE", "network CHANNEL RELEASE"
TO_PHONE = "network CP-DATA", "phone CP-ACK", "phone CP-DATA", "network CP-ACK"
FROM_PHONE = "phone CP-DATA", "network CP-ACK", "network CP-DATA", "phone CP-ACK"
END = "network CHANNEL RELEASE",


def code(digits, ms=4500):
    return " ".join(f"{digit}:400" for digit in digits) + f" c:{ms} "


def stored(phone):
    """[(state, Packet)] of the messages in the phone's storage; its places are used in no fixed order."""
    items, kind = nvstore.Storage(bytes(phone.flash)[:nvstore.FLASH_SIZE]).running.items(), records.of(FIRST)
    found = (kind.read(items[item]) for item in range(FIRST, FIRST + ROOM) if item in items)
    return [(its["state"], its["packet"]) for its in found if its["state"]]


def texts(phone, *states):
    """{(number, text)} of those in these states, the parts of a long one together."""
    return {(sms.number_of(parts[0].address), text)
            for text, parts in records.whole([packet for state, packet in stored(phone) if state in states])}


def has(got=(), sent=(), state=SENT, centre=None):
    """That the phone has these messages, (number, text), and the network says the same of them."""
    def done(phone):
        if texts(phone, records.READ, records.UNREAD) != set(got):
            return "its storage doesn't have what it was sent"
        if texts(phone, AWAITED, SENT, REPORTED) != set(sent):
            return f"its storage has {texts(phone, AWAITED, SENT, REPORTED)} as sent"
        if sent and max(its for its, _ in stored(phone) if its >= SENT) != state:
            return f"the message it sent is in the states {[its for its, _ in stored(phone)]}"
        said = {(m.number, m.text, m.from_phone, m.state) for m in phone.centre.messages}
        wanted = centre or {(*m, False, sms.DELIVERED) for m in got} | {(*m, True, sms.DELIVERED) for m in sent}
        return None if said == wanted else "the network has other messages than the phone"
    return done


def full_card(phone):
    """The phone puts on the SIM card what it has no room for."""
    data, size = phone.sim.card.files["3f00/7f10/6f3c"].data, 176
    data[:] = data[:size] * (len(data) // size)


def answered(phone):
    """The connections are over, and nothing waits."""
    return "something is left over" if phone.network.connections or any(phone.centre.waiting.values()) else None


def dated(year, then):
    """That the time in what came is of that year, and what else has to be so. The phone's clock is in 2023."""
    def done(phone):
        years = {packet.times[0][0] for state, packet in stored(phone) if state in (records.READ, records.UNREAD)}
        return then(phone) or (None if years == {user_records.digits(year)} else "the messages have another time")
    return done


def in_2026(phone):
    phone.centre.clock = lambda: sms.BEGINNING


def comes(ms, text, sender="+15550100101"):
    return "--sms", f"{ms}:{sender}:{text}"


REPORT = {REPORTS: dict(on=1)}
RUNS = {
    "it asks whether calls are forwarded, once": Run(
        PIN + "38000 s:2500", (*REGISTERS, *FORWARDING), lambda phone: answered(phone) or cell_runs.is_registered(phone),
        never=("network CM SERVICE REJECT", "network RELEASE COMPLETE " * 2)),
    "messages come": Run(
        PIN + "24000 s:2500 s:1500", (*REGISTERS, *FORWARDING, *ANSWERS, *TO_PHONE * 5, *END),
        dated(23, has(got=[("+15550100101", LONG), ("Made-up", HINDI), ("5550105", SHORT)])),
        ("4 messages received", "Made-up", "5550105", "Asha Made-Up"),
        before=in_2026, more=(*comes(18500, LONG), *comes(18600, HINDI, "Made-up"), *comes(18700, SHORT, "5550105"))),
    "it reads a message, and answers": Run(
        PIN + "12500 s:3000 d:900 s:3000 s:2000 dx2:900 s:2500 2:1500 3:1500 s:2000 s:2000 s:8000", 
        (*ANSWERS, *TO_PHONE, *END, *ASKS, *FROM_PHONE, *END),
        dated(26, has(got=[("5550105", SHORT)], sent=[("5550105", "Ad")])), ("5550105", SHORT, "Message sent"),
        before=in_2026, items={NETWORKS_TIME: dict(on=1)}, more=comes(18500, SHORT, "5550105")),
    "it sends a message, and gets a report": Run(
        AWAKE + WRITE + SOMEBODY + "8000", (*FORWARDING, *ASKS, *FROM_PHONE, *TO_PHONE, *END),
        has(sent=[("5550107", "Ad")], state=REPORTED), ("Message sent", "Delivered to: 5550107"), items=REPORT),
    "one that doesn't arrive": Run(
        AWAKE + WRITE + NOBODY + "8000", (*FORWARDING, *ASKS, *FROM_PHONE, *TO_PHONE, *END),
        has(sent=[(sms.NOBODY, "Ad")], state=REPORTED, centre={(sms.NOBODY, "Ad", True, sms.state_after(sms.NO_SUCH_NUMBER))}),
        ("Not sent to: 5550199",), items=REPORT),
    "a long one to its own number": Run(
        AWAKE + DRAFT + MYSELF + "26000",
        (*FORWARDING, *ASKS, *FROM_PHONE[:3], "phone CM SERVICE REQUEST", "network CM SERVICE ACCEPT", "phone CP-ACK", *FROM_PHONE[:3],
         "phone CM SERVICE REQUEST", "network CM SERVICE ACCEPT", "phone CP-ACK", *FROM_PHONE, *TO_PHONE * 4, *END),
        has(got=[(simcard.OWN_NUMBER, LONG)], sent=[(OWN, LONG)], state=AWAITED,
            centre={(OWN, LONG, True, sms.DELIVERED)}),
        ("Message sent", f"Delivered to: {OWN}"),
        items=REPORT | places(FIRST, [message(p, records.UNSENT) for p in records.split(LONG)]), more=("--max-blocks", "900000000")),
    "codes, and a question back": Run(
        AWAKE + code("*101#") + "s:1500 9:900 s:4500 s:1500 1:900 s:4500 e:1500 " + code("*102#"),
        (*FORWARDING, *ASKS, "phone REGISTER", "network FACILITY", "phone FACILITY", "network FACILITY", "phone FACILITY",
         "network RELEASE COMPLETE", *END, *ASKS, "phone REGISTER", "network RELEASE COMPLETE", *END),
        answered, ("Made-up menu 1 Balance 2 Own number", "There is only 1 or 2", ussd.BALANCE, HINDI)),
    "a code that there isn't, and a question without an answer": Run(
        AWAKE + code("*199#", 8000) + code("*101#") + "R:3000",
        (*FORWARDING, *ASKS, "phone REGISTER", "network RELEASE COMPLETE", *END, *ASKS, "phone REGISTER", "network FACILITY",
         "phone RELEASE COMPLETE", *END), answered, ("Request not completed", "Made-up menu")),
    "a message during a question": Run(
        AWAKE + code("*101#", 9500) + "s:1500 1:900 s:4500", (*FORWARDING, *ASKS, "phone REGISTER", "network FACILITY", *TO_PHONE * 2,
                                                        "phone FACILITY", "network RELEASE COMPLETE", *END),
        lambda phone: answered(phone) or has(got=[("5550105", SHORT), ("Made-up", HINDI)])(phone), (ussd.BALANCE,),
        more=(*comes(29000, SHORT, "5550105"), *comes(29100, HINDI, "Made-up"))),
    "no room for a message until one is deleted": Run(
        PIN + "17000 e:1500 s:1500 s:1500 d:1500 s:2500 s:2500 s:2500 s:2500 s:2500 s:9000",
        (*ANSWERS, *TO_PHONE, *END, *ASKS, *FROM_PHONE, *TO_PHONE, *END),
        lambda phone: answered(phone) or (None if {m.state for m in phone.centre.messages} == {sms.DELIVERED} and not phone.centre.full
                                          else "a message didn't get through"),
        ("No space for new messages",),
        items=places(FIRST, [message(sms.incoming(f"Made-up {n}", "5550105", sms.BEGINNING, 1)[0], records.READ) for n in range(ROOM)]),
        before=full_card, more=comes(18500, SHORT, "5550105")),
}


def run(name, flash, screens=None):
    return cell_runs.run(name, flash, screens, RUNS)


if __name__ == "__main__":
    cell_runs.main(RUNS, run, __doc__)
