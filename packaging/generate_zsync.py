#!/usr/bin/env python3
"""
Fallback zsync 0.6.2 index generator using only the Python standard library.
Used when `zsyncmake` is not installed on the build host so AppImage delta-update
metadata is always produced cleanly alongside the AppImage.
"""

import email.utils
import hashlib
import math
import os
import struct
import sys


def _rotl32(x: int, n: int) -> int:
    return ((x << n) | (x >> (32 - n))) & 0xFFFFFFFF


def md4_digest(data: bytes) -> bytes:
    """Pure RFC 1320 MD4 digest (16 bytes), independent of OpenSSL legacy provider settings."""
    orig_len_bits = (len(data) * 8) & 0xFFFFFFFFFFFFFFFF
    msg = bytearray(data)
    msg.append(0x80)
    while (len(msg) % 64) != 56:
        msg.append(0x00)
    msg.extend(struct.pack("<Q", orig_len_bits))

    a, b, c, d = 0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476

    for offset in range(0, len(msg), 64):
        x = struct.unpack_from("<16I", msg, offset)
        aa, bb, cc, dd = a, b, c, d

        # Round 1
        for i, s in (
            (0, 3), (1, 7), (2, 11), (3, 19),
            (4, 3), (5, 7), (6, 11), (7, 19),
            (8, 3), (9, 7), (10, 11), (11, 19),
            (12, 3), (13, 7), (14, 11), (15, 19),
        ):
            f = (b & c) | ((~b & 0xFFFFFFFF) & d)
            a = _rotl32((a + f + x[i]) & 0xFFFFFFFF, s)
            a, b, c, d = d, a, b, c

        # Round 2
        for i, s in (
            (0, 3), (4, 5), (8, 9), (12, 13),
            (1, 3), (5, 5), (9, 9), (13, 13),
            (2, 3), (6, 5), (10, 9), (14, 13),
            (3, 3), (7, 5), (11, 9), (15, 13),
        ):
            g = (b & c) | (b & d) | (c & d)
            a = _rotl32((a + g + x[i] + 0x5A827999) & 0xFFFFFFFF, s)
            a, b, c, d = d, a, b, c

        # Round 3
        for i, s in (
            (0, 3), (8, 9), (4, 11), (12, 15),
            (2, 3), (10, 9), (6, 11), (14, 15),
            (1, 3), (9, 9), (5, 11), (13, 15),
            (3, 3), (11, 9), (7, 11), (15, 15),
        ):
            h = b ^ c ^ d
            a = _rotl32((a + h + x[i] + 0x6ED9EBA1) & 0xFFFFFFFF, s)
            a, b, c, d = d, a, b, c

        a = (a + aa) & 0xFFFFFFFF
        b = (b + bb) & 0xFFFFFFFF
        c = (c + cc) & 0xFFFFFFFF
        d = (d + dd) & 0xFFFFFFFF

    return struct.pack("<4I", a, b, c, d)


def zsync_rsum06(block: bytes) -> bytes:
    """zsync 0.6 rolling checksum (a, b unsigned 16-bit big-endian)."""
    a = 0
    b = 0
    length = len(block)
    for i, byte in enumerate(block):
        a = (a + byte) & 0xFFFF
        b = (b + (length - i) * byte) & 0xFFFF
    return struct.pack(">HH", a, b)


def generate_zsync(target_file: str, output_zsync: str) -> None:
    blocksize = 2048
    st = os.stat(target_file)
    file_len = st.st_size
    filename = os.path.basename(target_file)
    mtime_str = email.utils.formatdate(st.st_mtime, usegmt=True)

    # Matching official zsyncmake sizing heuristics for uncompressed streams
    seq_matches = 2 if file_len > blocksize else 1
    num_blocks = max(1, (file_len + blocksize - 1) // blocksize)
    rsum_bits = math.log2(max(num_blocks, 1)) + math.log2(blocksize) - 8.6
    rsum_len = max(2, min(4, int(math.ceil(rsum_bits / 8.0))))
    csum_bits = math.log2(max(num_blocks, 1)) + 20.0
    csum_len = max(3, min(16, int(math.ceil(csum_bits / 8.0))))

    sha1 = hashlib.sha1()
    checksum_chunks = []

    with open(target_file, "rb") as f:
        while True:
            chunk = f.read(blocksize)
            if not chunk:
                break
            sha1.update(chunk)
            if len(chunk) < blocksize:
                chunk = chunk + b"\x00" * (blocksize - len(chunk))
            rsum_full = zsync_rsum06(chunk)
            # zsync stores the trailing `rsum_len` bytes of (a, b) and leading `csum_len` bytes of MD4
            checksum_chunks.append(rsum_full[4 - rsum_len :])
            checksum_chunks.append(md4_digest(chunk)[:csum_len])

    header = (
        f"zsync: 0.6.2\n"
        f"Filename: {filename}\n"
        f"MTime: {mtime_str}\n"
        f"Blocksize: {blocksize}\n"
        f"Length: {file_len}\n"
        f"Hash-Lengths: {seq_matches},{rsum_len},{csum_len}\n"
        f"URL: {filename}\n"
        f"SHA-1: {sha1.hexdigest()}\n"
        f"\n"
    ).encode("ascii")

    with open(output_zsync, "wb") as out:
        out.write(header)
        for part in checksum_chunks:
            out.write(part)


if __name__ == "__main__":
    if len(sys.argv) != 3:
        print(f"Usage: {sys.argv[0]} <input.AppImage> <output.AppImage.zsync>", file=sys.stderr)
        sys.exit(1)
    generate_zsync(sys.argv[1], sys.argv[2])
