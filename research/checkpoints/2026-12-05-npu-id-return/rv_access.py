"""Decode ordinary RV32 word/halfword store destinations before an instruction executes."""


def store_at(word, register):
    if word & 3 == 0 and (word >> 13) & 7 == 6:  # C.SW: the displacement bits are not consecutive.
        offset = ((word >> 10) & 7) << 3 | ((word >> 6) & 1) << 2 | ((word >> 5) & 1) << 6
        return (register(8 + ((word >> 7) & 7)) + offset) & 0xffffffff, 4
    if word & 0x7f == 0x23 and ((word >> 12) & 7) in (1, 2):
        immediate = ((word >> 25) << 5) | ((word >> 7) & 31)
        signed = (immediate ^ 0x800) - 0x800
        return (register((word >> 15) & 31) + signed) & 0xffffffff, 1 << ((word >> 12) & 7)
    return None
