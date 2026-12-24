"""Blocks whose purpose is unknown, or known but not emulated: they only
answer the ready/done bits the firmware waits for. There is none left."""


class Stubs:
    def __init__(self, machine):
        self.m = machine

    def registers(self):
        return {}, {}
