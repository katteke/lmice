#!/usr/bin/env python3
"""Draws LinuxMice Passwords' icons (16, 32, 48, 128 px PNG) with the
standard library only: a key whose bow is a mouse's head, Evangelion orange on a
black plate with cut corners. Run it after changing the shape:

    python3 extensions/make-icons.py
"""
import math
import struct
import zlib
from pathlib import Path

ORANGE = (255, 122, 0)
BLACK = (5, 4, 3)
OUT = Path(__file__).resolve().parent / "linuxmice-passwords" / "icons"


def inside(x, y):
    """What covers the point (x, y) on a 128 x 128 canvas."""
    # The plate: a square with two cut corners, like the GUI's panels.
    if not (4 <= x <= 124 and 4 <= y <= 124) or (x + y < 30) or ((128 - x) + (128 - y) < 30):
        return None
    head = (46, 70, 25)  # the bow: the mouse's head
    ears = ((29, 48, 11), (63, 48, 11))
    hole = (46, 74, 9)  # the key's hole, where a mouse's nose would be
    shaft = (62, 64, 116, 78)
    teeth = ((92, 78, 100, 94), (106, 78, 114, 90))
    def circle(c, px=x, py=y):
        return math.hypot(px - c[0], py - c[1]) <= c[2]
    def box(b):
        return b[0] <= x <= b[2] and b[1] <= y <= b[3]
    if circle(hole):
        return BLACK
    if circle(head) or any(circle(e) for e in ears) or box(shaft) or any(box(t) for t in teeth):
        return ORANGE
    return BLACK


def render(size, samples=4):
    rows = []
    for py in range(size):
        row = bytearray([0])
        for px in range(size):
            acc = [0, 0, 0, 0]
            for sy in range(samples):
                for sx in range(samples):
                    x = (px + (sx + 0.5) / samples) * 128 / size
                    y = (py + (sy + 0.5) / samples) * 128 / size
                    color = inside(x, y)
                    if color:
                        acc[0] += color[0]; acc[1] += color[1]; acc[2] += color[2]; acc[3] += 255
            n = samples * samples
            alpha = acc[3] // n
            if alpha:
                row += bytes((acc[0] * 255 // acc[3], acc[1] * 255 // acc[3], acc[2] * 255 // acc[3], alpha))
            else:
                row += bytes(4)
        rows.append(bytes(row))
    return png(size, b"".join(rows))


def png(size, raw):
    def chunk(kind, data):
        return struct.pack(">I", len(data)) + kind + data + struct.pack(">I", zlib.crc32(kind + data) & 0xFFFFFFFF)
    header = struct.pack(">IIBBBBB", size, size, 8, 6, 0, 0, 0)
    return b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", header) + chunk(b"IDAT", zlib.compress(raw, 9)) + chunk(b"IEND", b"")


if __name__ == "__main__":
    OUT.mkdir(parents=True, exist_ok=True)
    for size in (16, 32, 48, 128):
        (OUT / f"{size}.png").write_bytes(render(size))
        print(OUT / f"{size}.png")
