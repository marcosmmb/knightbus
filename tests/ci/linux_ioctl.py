"""Linux asm-generic ioctl encoding used by the x86_64/arm64 CI hosts."""
from enum import IntEnum

NUMBER_BITS = 8
TYPE_BITS = 8
SIZE_BITS = 14
TYPE_SHIFT = NUMBER_BITS
SIZE_SHIFT = TYPE_SHIFT + TYPE_BITS
DIRECTION_SHIFT = SIZE_SHIFT + SIZE_BITS


class Direction(IntEnum):
    NONE = 0
    WRITE = 1
    READ = 2
    READ_WRITE = WRITE | READ


def request(direction, kind, number, size=0):
    if not 0 <= size < (1 << SIZE_BITS):
        raise ValueError('ioctl size is out of range')
    return (int(direction) << DIRECTION_SHIFT | size << SIZE_SHIFT |
            ord(kind) << TYPE_SHIFT | number)
