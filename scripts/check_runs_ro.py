#!/usr/bin/env python3
"""Read-only check of $MFT $DATA and $BITMAP mapping pairs on /dev/mapper/sda3_overlay."""

import struct

DEV = "/dev/mapper/sda3_overlay"


def apply_usa_fixup(raw: bytes, bps: int) -> bytes:
    buf = bytearray(raw)
    usa_off, usa_cnt = struct.unpack_from("<HH", buf, 4)
    for i in range(1, usa_cnt):
        sec_end = i * bps - 2
        buf[sec_end : sec_end + 2] = buf[usa_off + i * 2 : usa_off + (i + 1) * 2]
    return bytes(buf)


def decode_runs(data: bytes):
    runs = []
    pos = 0
    cur_lcn = 0
    while pos < len(data):
        hdr = data[pos]
        if hdr == 0:
            break
        len_sz = hdr & 0x0F
        off_sz = (hdr >> 4) & 0x0F
        pos += 1
        if pos + len_sz + off_sz > len(data):
            print(f"  TRUNCATED RUN at pos {pos-1}: hdr=0x{hdr:02x}")
            break
        run_len = int.from_bytes(data[pos : pos + len_sz], "little", signed=False)
        pos += len_sz
        if off_sz == 0:
            runs.append((-1, run_len))
        else:
            delta = int.from_bytes(data[pos : pos + off_sz], "little", signed=True)
            pos += off_sz
            cur_lcn += delta
            runs.append((cur_lcn, run_len))
    return runs


def inspect_rec_runs(rec: bytes, label: str, max_lcn: int):
    print(f"\n=== {label} ===")
    off = struct.unpack_from("<H", rec, 20)[0]
    while off + 8 <= len(rec):
        atype, alen = struct.unpack_from("<II", rec, off)
        if atype == 0xFFFFFFFF or alen == 0:
            break
        non_res = rec[off + 8]
        if non_res:
            lvcn, hvcn = struct.unpack_from("<QQ", rec, off + 16)
            roff = struct.unpack_from("<H", rec, off + 32)[0]
            alloc_sz, real_sz, init_sz = struct.unpack_from("<QQQ", rec, off + 40)
            runs = decode_runs(rec[off + roff : off + alen])
            total_cl = sum(c for _, c in runs)
            expected_cl = hvcn - lvcn + 1
            bad = [(lcn, c) for lcn, c in runs if lcn != -1 and (lcn < 0 or lcn + c > max_lcn)]
            print(
                f"Attr 0x{atype:x}: VCN {lvcn}..{hvcn} (expected {expected_cl} cl, decoded {total_cl} cl, {len(runs)} runs)"
            )
            print(f"  sizes: alloc={alloc_sz}, real={real_sz}, init={init_sz}")
            if total_cl != expected_cl or bad:
                print(f"  *** MISMATCH/BAD! bad_runs={bad}")
            if len(runs) <= 20:
                print(f"  runs: {runs}")
            else:
                print(f"  first 5: {runs[:5]} ... last 5: {runs[-5:]}")
        off += alen


def main():
    with open(DEV, "rb") as f:
        bs = f.read(512)
        bps = struct.unpack_from("<H", bs, 11)[0]
        spc = bs[13]
        csz = bps * spc
        total_sectors = struct.unpack_from("<Q", bs, 40)[0]
        max_lcn = total_sectors // spc
        mft_lcn = struct.unpack_from("<Q", bs, 48)[0]
        rec_size = 1024
        mft_off = mft_lcn * csz
        print(f"Volume max_lcn = {max_lcn}")

        f.seek(mft_off)
        rec0 = apply_usa_fixup(f.read(rec_size), bps)
        inspect_rec_runs(rec0, "Record 0 (overlay)", max_lcn)

        f.seek(mft_off + 16 * rec_size)
        rec16 = apply_usa_fixup(f.read(rec_size), bps)
        inspect_rec_runs(rec16, "Record 16", max_lcn)


if __name__ == "__main__":
    main()
