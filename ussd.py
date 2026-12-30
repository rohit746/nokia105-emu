"""Supplementary services in the made-up network: what it answers when a phone
asks for the state of one, and codes such as *100# that a service of the network
answers with a text, or with a question back (USSD).

The messages are those of 3GPP TS 24.080, whose sections are named here, with the
procedures of 24.090 for USSD. In them go components of ASN.1 (3.6): an element
is a tag, a length and what is in it. The operations and errors are those of 3GPP TS 29.002.

  services = Services(network)
  services.answers["*123#"] = "A text"            what the network answers to a code
  services.answers["*124#"] = function            or a function that yields its questions, gets each answer, and
                                                  returns the last text
  services.status[0x21] = 0b0111                  the state of a service; one that isn't there isn't provisioned

It exists only in the emulator: a code goes nowhere else.
"""
import gsm
import records

RELEASE_COMPLETE, FACILITY, REGISTER = 0x2a, 0x3a, 0x3b                 # 3.4
FACILITY_ELEMENT = 0x1c                                                 # 3.5
INVOKE, RESULT, ERROR, REJECT = 0xa1, 0xa2, 0xa3, 0xa4                  # 3.6.2
INTEGER, OCTETS, SEQUENCE, STATUS, INVOKE_PROBLEM = 0x02, 0x04, 0x30, 0x80, 0x81
REGISTER_SS, ERASE_SS, ACTIVATE_SS, DEACTIVATE_SS, INTERROGATE_SS = range(10, 15)
PROCESS_REQUEST, REQUEST = 59, 60                                       # USSD from the phone, and from the network
FACILITY_NOT_SUPPORTED, UNEXPECTED_VALUE = 21, 36                       # errors
UNKNOWN_OPERATION = 1                                                   # 3.6.7
OTHER_SIDE = 0x80       # in the first byte: whoever didn't begin the transaction is sending (24.007 11.2.3.1.3)
NOT_PROVISIONED = 0                                                     # 23.011 2.1.2.1: the P, R, A and Q bits
LETTERS, UNICODE = 0x0f, 0x48                                           # codings of 23.038, clause 5
LONGEST = 160                                                           # bytes of a text: 29.002 17.7.4


def element(tag, *parts):
    data = b"".join(bytes([p]) if isinstance(p, int) else p for p in parts)
    size = bytes([len(data)]) if len(data) < 0x80 else bytes([0x81, len(data)])
    return bytes([tag]) + size + data


def elements(data):
    """[(tag, what is in it)] ValueError if it is cut off."""
    r, out = records.Reader(data), []
    while r.at < len(data):
        tag, size = r.byte(), r.byte()
        if size > 0x80:
            size = int.from_bytes(r.take(size & 0x7f), "big")
        out.append((tag, r.take(size)))
    return out


def text_bytes(text):
    """(coding, bytes) of a text: 23.038 6.1.2.3."""
    if records.needs_unicode(text):
        coding, data = UNICODE, text.encode("utf-16-be")
    else:
        codes = records.septets_of(text)
        if len(codes) % 8 == 7:
            codes.append(13)            # seven bits are left, which would read as an @
        coding, data = LETTERS, records.packed(codes)
    if len(data) > LONGEST:
        raise ValueError(f"a text has room for {LONGEST} bytes, and this one takes {len(data)}")
    return coding, data


def text_of(coding, data):
    if coding >> 6 == 1 and coding >> 2 & 3 == 2:
        return data.decode("utf-16-be", "replace")
    codes = records.unpacked(data, 8 * len(data) // 7)
    if codes and not len(codes) % 8 and codes[-1] == 13:
        codes.pop()
    return records.text_of(codes)


def text_argument(text):
    coding, data = text_bytes(text)
    return element(SEQUENCE, element(OCTETS, coding), element(OCTETS, data))


def text_in(argument):
    """The text of such an argument, or None."""
    for tag, data in argument:
        if tag == SEQUENCE:
            inside = [value for kind, value in elements(data) if kind == OCTETS]
            if len(inside) > 1 and inside[0]:
                return text_of(inside[0][0], inside[1])
    return None


def invoke(number, operation, argument):
    return element(INVOKE, element(INTEGER, number), element(INTEGER, operation), argument)


def result(number, operation, value):
    return element(RESULT, element(INTEGER, number), element(SEQUENCE, element(INTEGER, operation), value))


def error(number, code):
    return element(ERROR, element(INTEGER, number), element(INTEGER, code))


def reject(number, problem):
    return element(REJECT, element(INTEGER, number), element(INVOKE_PROBLEM, problem))


def components(message):
    """The components in a message of the phone: [(tag, its elements)]."""
    at = 2 if gsm.kind_of(message)[1] == FACILITY else 3        # only there it has no tag of its own: 2.3
    if len(message) < at + 1 or at == 3 and message[2] != FACILITY_ELEMENT:
        return []
    return [(tag, elements(data)) for tag, data in elements(message[at + 1:at + 1 + message[at]])]


# what the network answers

def menu():
    """It asks back, until it gets one of its numbers."""
    choice = yield "Made-up menu\n1 Balance\n2 Own number"
    while choice not in ("1", "2"):
        choice = yield "There is only 1 or 2"
    return {"1": BALANCE, "2": "This phone has the number +15550100100"}[choice]


BALANCE = "Made-up balance: 12.34"
ANSWERS = {"*100#": BALANCE, "*101#": menu, "*102#": "नमस्ते"}


class Dialogue:
    """One transaction of the phone's."""

    def __init__(self, number, questions):
        self.number, self.questions = number, questions     # of what the phone asked, and the function that goes on
        self.asked = 0                                      # the number of the network's last question


class Services:
    def __init__(self, network, answers=ANSWERS):
        self.answers, self.status = dict(answers), {}
        self.dialogues = {}                     # (connection, the first byte) -> Dialogue
        network.services[gsm.SERVICES] = self.received

    def received(self, connection, message):
        """A message of a phone. One transaction has one question of the phone (24.090 6.1)."""
        key, kind = (connection, message[0]), gsm.kind_of(message)[1]
        try:
            parts = components(message)
        except ValueError:
            parts = []
        if kind == RELEASE_COMPLETE:            # the user has had enough
            self.dialogues.pop(key, None)
            connection.done()
        elif kind == REGISTER:
            tag, inside = parts[0] if parts else (None, [])
            numbers = [data[-1] for its, data in inside if its == INTEGER and data]
            if tag == INVOKE and len(numbers) > 1:
                self._asked(key, *numbers[:2], inside)
            else:
                self._end(key)
        elif kind == FACILITY and key in self.dialogues:
            answer = next((text_in(elements(data)) for tag, inside in parts if tag == RESULT
                           for its, data in inside if its == SEQUENCE), None)
            if answer is None:                  # an error: the phone can't or won't
                self._end(key)
            else:
                self._go_on(key, answer)

    def _asked(self, key, number, operation, argument):
        if operation == PROCESS_REQUEST:
            answer = self.answers.get(text_in(argument))
            if callable(answer):
                self.dialogues[key] = Dialogue(number, answer())
                self._go_on(key, None)
            else:
                self._end(key, result(number, operation, text_argument(answer)) if answer else error(number, UNEXPECTED_VALUE))
        elif operation == INTERROGATE_SS:
            code = next((data[0] for tag, inside in argument if tag == SEQUENCE
                         for its, data in elements(inside) if its == OCTETS and data), None)
            self._end(key, result(number, operation, element(STATUS, self.status.get(code, NOT_PROVISIONED))))
        elif REGISTER_SS <= operation <= DEACTIVATE_SS:
            self._end(key, error(number, FACILITY_NOT_SUPPORTED))
        else:
            self._end(key, reject(number, UNKNOWN_OPERATION))

    def _go_on(self, key, answer):
        """The next question to the user, or the last text."""
        dialogue, (connection, head) = self.dialogues[key], key
        try:
            question = text_argument(dialogue.questions.send(answer))
        except StopIteration as end:
            self._end(key, result(dialogue.number, PROCESS_REQUEST, text_argument(end.value)))
            return
        dialogue.asked += 1
        part = invoke(dialogue.asked, REQUEST, question)
        connection.send(bytes([head ^ OTHER_SIDE, FACILITY, len(part)]) + part)

    def _end(self, key, part=b""):
        connection, head = key
        self.dialogues.pop(key, None)
        connection.send(bytes([head ^ OTHER_SIDE, RELEASE_COMPLETE]) + (bytes([FACILITY_ELEMENT, len(part)]) + part if part else b""))
        connection.done()
