#!/usr/bin/env python3
"""Generates crisp anti-aliased RGBA PNG icons for WireTable using only the Python standard library."""

import math
import os
import struct
import sys
import zlib


def clamp(v: float, lo: float, hi: float) -> float:
    return lo if v < lo else (hi if v > hi else v)


def render_icon_rgba(size: int) -> bytes:
    scale = size / 64.0
    rows = []
    for y in range(size):
        row = bytearray([0])  # PNG filter type 0 (None)
        fy = (y + 0.5) / scale
        for x in range(size):
            fx = (x + 0.5) / scale

            dx = abs(fx - 32.0) - 16.0
            dy = abs(fy - 32.0) - 16.0
            dist = math.hypot(max(dx, 0.0), max(dy, 0.0)) + min(max(dx, dy), 0.0) - 14.0

            if dist > 0.7:
                row.extend((0, 0, 0, 0))
                continue

            alpha = int(clamp((0.7 - dist) * scale, 0.0, 1.0) * 255.0)
            grad = clamp((fx + fy) / 128.0, 0.0, 1.0)
            r = 13.0 + grad * 12.0
            g = 22.0 + grad * 28.0
            b = 38.0 + grad * 46.0

            if dist > -2.0:
                r, g, b = 14.0, 165.0, 233.0

            nx = (fx - 32.0) / 22.0
            ny = (fy - 32.0) / 22.0

            in_bolt_top = (
                -0.78 <= ny <= 0.08
                and nx >= (-0.52 - (ny + 0.08) * 0.55)
                and nx <= (0.28 - (ny + 0.78) * 0.42)
            )
            in_bolt_bot = (
                -0.08 <= ny <= 0.78
                and nx >= (-0.28 + (0.78 - ny) * 0.42 - 0.35)
                and nx <= (0.52 - (ny + 0.08) * 0.55)
            )

            if in_bolt_top or in_bolt_bot:
                r = 56.0 + (1.0 - grad) * 180.0
                g = 195.0 + (1.0 - grad) * 55.0
                b = 250.0

            row.extend(
                (
                    int(clamp(r, 0.0, 255.0)),
                    int(clamp(g, 0.0, 255.0)),
                    int(clamp(b, 0.0, 255.0)),
                    alpha,
                )
            )
        rows.append(bytes(row))
    return b"".join(rows)


def png_chunk(chunk_type: bytes, data: bytes) -> bytes:
    crc = zlib.crc32(chunk_type + data) & 0xFFFFFFFF
    return struct.pack(">I", len(data)) + chunk_type + data + struct.pack(">I", crc)


def write_png(path: str, size: int) -> None:
    os.makedirs(os.path.dirname(path), exist_ok=True)
    raw = render_icon_rgba(size)
    ihdr = struct.pack(">IIBBBBB", size, size, 8, 6, 0, 0, 0)
    idat = zlib.compress(raw, level=9)
    png = (
        b"\x89PNG\r\n\x1a\n"
        + png_chunk(b"IHDR", ihdr)
        + png_chunk(b"IDAT", idat)
        + png_chunk(b"IEND", b"")
    )
    with open(path, "wb") as f:
        f.write(png)


def main() -> None:
    out_dir = sys.argv[1] if len(sys.argv) > 1 else "."
    for sz in (64, 128, 256):
        write_png(os.path.join(out_dir, f"wiretable-{sz}.png"), sz)


if __name__ == "__main__":
    main()
