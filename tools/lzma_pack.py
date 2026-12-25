"""Makes the LZMA streams of the firmware, in Spreadtrum's variant, from what they decode to:
the same bytes as the firmware has. lzma_engine.decode() is the way back.

    stream = pack(data)                 # the kernel, or a page of user or rsrc
    stream = pack(data, DSP)            # the DSP's programs, inside the kernel

The variant writes every literal as a plain one. The maker's encoder still reckoned with
the cost of the usual kind, so the one in third_party/lzma does too: without that the
streams are right, but other ones. Everything else are the usual settings of an LZMA encoder.
"""
import ctypes
import struct
import sys
from pathlib import Path
from typing import NamedTuple

HEADER = struct.Struct("<BIQ")      # the numbers lc, lp and pb in one byte, the dictionary, the size
LC, LP, PB = 0, 0, 2

_LIB = Path(__file__).resolve().parent.parent / ("liblzma_pack.dylib" if sys.platform == "darwin" else "liblzma_pack.so")
if not _LIB.exists():
    raise SystemExit(f"{_LIB.name} not found: run `make` in {_LIB.parent} first")
_lib = ctypes.CDLL(str(_LIB))


class Settings(NamedTuple):
    dictionary: int     # how far back a match may be, in the stream's header
    fast: bool          # whether the encoder chose matches the quick way


FLASH = Settings(1 << 24, False)        # the kernel, and each page of user and rsrc
DSP = Settings(1 << 18, True)


def pack(data, settings=FLASH):
    """The stream, with its header of 13 bytes."""
    data = bytes(data)
    size = ctypes.c_size_t(len(data) + len(data) // 3 + 256)
    out = ctypes.create_string_buffer(size.value)
    result = _lib.lzma_pack(data, ctypes.c_size_t(len(data)), out, ctypes.byref(size),
                            settings.dictionary, LC, LP, PB, settings.fast)
    if result:
        raise ValueError(f"the encoder says {result}")
    return HEADER.pack((PB * 5 + LP) * 9 + LC, settings.dictionary, len(data)) + out.raw[:size.value]
