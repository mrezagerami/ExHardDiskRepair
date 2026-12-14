#!/usr/bin/env python3
"""Strictly read-only check of Runs #13..#17 using L13 = 257,940,274 (0x0f5fdb32 as absolute LCN)."""

import struct

DEVICE = "/dev/sda3"
TEST_LCNS = [
    (13, 257940274),
    (14, 301612586),
    (15, 149237814),
    (16, 221781174),
    (17, 145598186),
]

with open(DEVICE, "rb") as f:
    for idx, lcn in TEST_LCNS:
        f.seek(lcn * 4096)
        raw = f.read(1024)
        magic = raw[:4]
        rec_num = struct.unpack_from("<I", raw, 44)[0]
        print(f"Run #{idx} @ LCN {lcn}: magic={magic!r}, rec_num={rec_num} (vcn={rec_num // 4})")
