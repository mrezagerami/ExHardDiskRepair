#!/usr/bin/env python3
"""Strictly read-only inspector for $MFT and $MFTMirr non-resident $ATTRIBUTE_LIST and extension records."""

import struct

DEVICE = "/dev/sda3"

ATTR_NAMES = {
    0x10: "$STANDARD_INFORMATION",
    0x20: "$ATTRIBUTE_LIST",
    0x30: "$FILE_NAME",
    0x40: "$OBJECT_ID",
    0x50: "$SECURITY_DESCRIPTOR",
    0x60: "$VOLUME_NAME",
    0x70: "$VOLUME_INFORMATION",
    0x80: "$DATA",
    0x90: "$INDEX_ROOT",
    0xA0: "$INDEX_ALLOCATION",
    0xB0: "$BITMAP",
    0xC0: "$REPARSE_POINT",
}


def apply_usa_fixup(raw: bytes, bps: int) -> tuple[bytes, bool]:
    buf = bytearray(raw)
    if buf[:4] != b"FILE":
        return bytes(buf), False
    usa_off, usa_cnt = struct.unpack_from("<HH", buf, 4)
    if usa_cnt < 1 or usa_off + usa_cnt * 2 > len(buf):
        return bytes(buf), False
    usn = buf[usa_off : usa_off + 2]
    ok = True
    for i in range(1, usa_cnt):
        sec_end = i * bps - 2
        if sec_end + 2 > len(buf):
            break
        if buf[sec_end : sec_end + 2] != usn:
            ok = False
        buf[sec_end : sec_end + 2] = buf[usa_off + i * 2 : usa_off + (i + 1) * 2]
    return bytes(buf), ok


def decode_data_runs(data: bytes) -> list[tuple[int, int]]:
    """Return list of (lcn, length_in_clusters). lcn == -1 means sparse."""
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


def find_attr(rec: bytes, target_type: int):
    first_attr = struct.unpack_from("<H", rec, 20)[0]
    off = first_attr
    while off + 8 <= len(rec):
        attr_type, attr_len = struct.unpack_from("<II", rec, off)
        if attr_type == 0xFFFFFFFF or attr_len == 0 or off + attr_len > len(rec):
            break
        if attr_type == target_type:
            return rec[off : off + attr_len]
        off += attr_len
    return None


def mft_record_offset(runs: list[tuple[int, int]], rec_num: int, rec_size: int, cluster_size: int) -> int | None:
    byte_off = rec_num * rec_size
    cur_byte = 0
    for lcn, clen in runs:
        run_bytes = clen * cluster_size
        if cur_byte <= byte_off < cur_byte + run_bytes:
            if lcn < 0:
                return None
            return lcn * cluster_size + (byte_off - cur_byte)
        cur_byte += run_bytes
    return None


def dump_record_summary(f, offset: int, rec_size: int, bps: int, label: str):
    f.seek(offset)
    raw = f.read(rec_size)
    magic = raw[:4]
    print(f"\n--- {label} (disk offset 0x{offset:x}) ---")
    print(f"Magic: {magic!r}")
    if magic != b"FILE":
        print(f"First 32 bytes: {raw[:32].hex()}")
        return
    rec, usa_ok = apply_usa_fixup(raw, bps)
    first_attr = struct.unpack_from("<H", rec, 20)[0]
    flags = struct.unpack_from("<H", rec, 22)[0]
    base_ref = struct.unpack_from("<Q", rec, 32)[0] & 0xFFFFFFFFFFFF
    rec_num = struct.unpack_from("<I", rec, 44)[0]
    print(f"USA OK: {usa_ok} | Flags: 0x{flags:04x} | BaseRef: {base_ref} | RecNum: {rec_num}")
    off = first_attr
    while off + 8 <= len(rec):
        attr_type, attr_len = struct.unpack_from("<II", rec, off)
        if attr_type == 0xFFFFFFFF:
            print(f"  END_MARKER")
            break
        if attr_len == 0 or off + attr_len > len(rec):
            print(f"  CORRUPT attr at 0x{off:x}: type=0x{attr_type:x}, len={attr_len}")
            break
        non_res = rec[off + 8]
        tname = ATTR_NAMES.get(attr_type, f"0x{attr_type:x}")
        if non_res == 0:
            val_len = struct.unpack_from("<I", rec, off + 16)[0]
            print(f"  {tname} (len={attr_len}): resident, val_len={val_len}")
        else:
            svcn, lvcn = struct.unpack_from("<QQ", rec, off + 16)
            rsize = struct.unpack_from("<Q", rec, off + 48)[0] if attr_len >= 56 else 0
            print(f"  {tname} (len={attr_len}): NON-RESIDENT VCN {svcn}..{lvcn}, real_size={rsize}")
        off += attr_len


def inspect_attr_list(f, rec: bytes, cluster_size: int, label: str) -> set[int]:
    print(f"\n=== {label} $ATTRIBUTE_LIST ===")
    al = find_attr(rec, 0x20)
    if not al:
        print("No $ATTRIBUTE_LIST found.")
        return set()
    non_res = al[8]
    if non_res == 0:
        val_len, val_off = struct.unpack_from("<IH", al, 16)
        al_data = al[val_off : val_off + val_len]
    else:
        runs_off = struct.unpack_from("<H", al, 32)[0]
        real_size = struct.unpack_from("<Q", al, 48)[0]
        runs = decode_data_runs(al[runs_off:])
        print(f"Non-resident runs (LCN, clusters): {runs} | real_size={real_size}")
        buf = bytearray()
        for lcn, clen in runs:
            if lcn < 0:
                buf.extend(b"\x00" * (clen * cluster_size))
            else:
                f.seek(lcn * cluster_size)
                buf.extend(f.read(clen * cluster_size))
        al_data = bytes(buf[:real_size])

    ext_refs = set()
    off = 0
    while off + 26 <= len(al_data):
        e_type, e_len = struct.unpack_from("<IH", al_data, off)
        if e_len < 26 or off + e_len > len(al_data):
            print(f"  CORRUPT entry at +0x{off:x}: type=0x{e_type:x}, len={e_len}")
            break
        e_vcn = struct.unpack_from("<Q", al_data, off + 8)[0]
        e_ref = struct.unpack_from("<Q", al_data, off + 16)[0] & 0xFFFFFFFFFFFF
        e_seq = (struct.unpack_from("<Q", al_data, off + 16)[0] >> 48) & 0xFFFF
        e_id = struct.unpack_from("<H", al_data, off + 24)[0]
        e_name = ATTR_NAMES.get(e_type, f"0x{e_type:x}")
        print(f"  - {e_name:24s} start_vcn={e_vcn:<10d} mft_rec={e_ref} (seq={e_seq}) attr_id={e_id}")
        if e_ref != 0:
            ext_refs.add(e_ref)
        off += e_len
    return ext_refs


def main():
    with open(DEVICE, "rb") as f:
        bs = f.read(512)
        bps = struct.unpack_from("<H", bs, 11)[0]
        spc = bs[13]
        cluster_size = bps * spc
        mft_lcn = struct.unpack_from("<Q", bs, 48)[0]
        mftmirr_lcn = struct.unpack_from("<Q", bs, 56)[0]
        cpr = struct.unpack_from("<b", bs, 64)[0]
        rec_size = (2 ** (-cpr)) if cpr < 0 else (cpr * cluster_size)

        f.seek(mft_lcn * cluster_size)
        mft0_raw = f.read(rec_size)
        f.seek(mftmirr_lcn * cluster_size)
        mirr0_raw = f.read(rec_size)

        mft0, _ = apply_usa_fixup(mft0_raw, bps)
        mirr0, _ = apply_usa_fixup(mirr0_raw, bps)

        # Decode $MFT $DATA runs from $MFTMirr Record 0
        mirr_data = find_attr(mirr0, 0x80)
        runs_off = struct.unpack_from("<H", mirr_data, 32)[0]
        mft_runs = decode_data_runs(mirr_data[runs_off:])
        print(f"$MFTMirr Record 0 $DATA has {len(mft_runs)} fragments (first 5: {mft_runs[:5]})")

        ext1 = inspect_attr_list(f, mft0, cluster_size, "$MFT Record 0")
        ext2 = inspect_attr_list(f, mirr0, cluster_size, "$MFTMirr Record 0")

        all_ext = sorted(ext1 | ext2)
        print(f"\n=== Inspecting Referenced Extension Records: {all_ext} ===")
        for ref in all_ext:
            off = mft_record_offset(mft_runs, ref, rec_size, cluster_size)
            if off is None:
                print(f"MFT Record {ref}: NOT MAPPED in $MFTMirr $DATA runs!")
            else:
                dump_record_summary(f, off, rec_size, bps, f"MFT Record {ref}")


if __name__ == "__main__":
    main()
