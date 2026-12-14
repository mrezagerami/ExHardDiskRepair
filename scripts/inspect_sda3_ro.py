#!/usr/bin/env python3
"""Strictly read-only NTFS Boot Sector, $MFT, and $MFTMirr inspector."""

import struct
import sys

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


def parse_mft_record(raw: bytes, bps: int, label: str):
    magic = raw[:4]
    print(f"\n--- {label} ---")
    print(f"Magic: {magic!r}")
    if magic != b"FILE":
        print(f"First 32 bytes: {raw[:32].hex()}")
        return None
    rec, usa_ok = apply_usa_fixup(raw, bps)
    first_attr = struct.unpack_from("<H", rec, 20)[0]
    flags = struct.unpack_from("<H", rec, 22)[0]
    used_size, alloc_size = struct.unpack_from("<II", rec, 24)
    base_ref = struct.unpack_from("<Q", rec, 32)[0]
    rec_num = struct.unpack_from("<I", rec, 44)[0] if len(rec) >= 48 else -1
    print(
        f"USA fixup OK: {usa_ok} | Flags: 0x{flags:04x} | Used/Alloc: {used_size}/{alloc_size} "
        f"| BaseRef: {base_ref & 0xFFFFFFFFFFFF} | RecNum: {rec_num}"
    )

    off = first_attr
    ext_refs = set()
    while off + 8 <= len(rec):
        attr_type, attr_len = struct.unpack_from("<II", rec, off)
        if attr_type == 0xFFFFFFFF:
            print(f"  [0x{off:03x}] END_MARKER (0xFFFFFFFF)")
            break
        if attr_len == 0 or off + attr_len > len(rec):
            print(f"  [0x{off:03x}] CORRUPT attr header: type=0x{attr_type:x}, len={attr_len}")
            break
        non_res = rec[off + 8]
        name_len = rec[off + 9]
        name_off = struct.unpack_from("<H", rec, off + 10)[0]
        attr_name = ""
        if name_len > 0 and off + name_off + name_len * 2 <= off + attr_len:
            attr_name = rec[off + name_off : off + name_off + name_len * 2].decode("utf-16le", errors="replace")
        type_str = ATTR_NAMES.get(attr_type, f"0x{attr_type:x}")
        if non_res == 0:
            val_len, val_off = struct.unpack_from("<IH", rec, off + 16)
            extra = f"resident, val_len={val_len}"
            if attr_type == 0x30 and val_len >= 66:
                fn_len = rec[off + val_off + 64]
                fn_bytes = rec[off + val_off + 66 : off + val_off + 66 + fn_len * 2]
                fn = fn_bytes.decode("utf-16le", errors="replace")
                extra += f", name={fn!r}"
        else:
            start_vcn, last_vcn = struct.unpack_from("<QQ", rec, off + 16)
            real_size = struct.unpack_from("<Q", rec, off + 48)[0] if attr_len >= 56 else 0
            extra = f"NON-RESIDENT, VCN {start_vcn}..{last_vcn}, real_size={real_size}"
        print(f"  [0x{off:03x}] {type_str} {attr_name!r} (len={attr_len}): {extra}")

        # Parse resident $ATTRIBUTE_LIST
        if attr_type == 0x20 and non_res == 0:
            val_len, val_off = struct.unpack_from("<IH", rec, off + 16)
            al_off = off + val_off
            al_end = al_off + val_len
            print("    $ATTRIBUTE_LIST entries:")
            while al_off + 26 <= al_end:
                e_type, e_len = struct.unpack_from("<IH", rec, al_off)
                if e_len < 26 or al_off + e_len > al_end:
                    print(f"      CORRUPT entry at +0x{al_off - (off + val_off):x}")
                    break
                e_vcn = struct.unpack_from("<Q", rec, al_off + 8)[0]
                e_ref = struct.unpack_from("<Q", rec, al_off + 16)[0] & 0xFFFFFFFFFFFF
                e_name = ATTR_NAMES.get(e_type, f"0x{e_type:x}")
                print(f"      - {e_name}: start_vcn={e_vcn}, mft_record={e_ref}")
                if e_ref != 0:
                    ext_refs.add(e_ref)
                al_off += e_len

        off += attr_len
    return ext_refs


def main():
    with open(DEVICE, "rb") as f:
        bs = f.read(512)
        oem = bs[3:11]
        bps = struct.unpack_from("<H", bs, 11)[0]
        spc = bs[13]
        total_sectors = struct.unpack_from("<Q", bs, 40)[0]
        mft_lcn = struct.unpack_from("<Q", bs, 48)[0]
        mftmirr_lcn = struct.unpack_from("<Q", bs, 56)[0]
        cpr = struct.unpack_from("<b", bs, 64)[0]
        rec_size = (2 ** (-cpr)) if cpr < 0 else (cpr * bps * spc)
        cluster_size = bps * spc
        mft_off = mft_lcn * cluster_size
        mftmirr_off = mftmirr_lcn * cluster_size

        print("=== NTFS BOOT SECTOR (READ-ONLY) ===")
        print(f"OEM: {oem!r} | Bytes/Sector: {bps} | Sectors/Cluster: {spc} (Cluster: {cluster_size} B)")
        print(f"Total sectors: {total_sectors} ({total_sectors * bps / (1024**3):.2f} GiB)")
        print(f"$MFT LCN: {mft_lcn} (offset 0x{mft_off:x}) | $MFTMirr LCN: {mftmirr_lcn} (offset 0x{mftmirr_off:x})")
        print(f"MFT Record Size: {rec_size} bytes")

        f.seek(mft_off)
        mft_first4 = f.read(rec_size * 4)
        f.seek(mftmirr_off)
        mirr_first4 = f.read(rec_size * 4)

        print("\n=== $MFT vs $MFTMirr (first 4 records) ===")
        for i in range(4):
            a = mft_first4[i * rec_size : (i + 1) * rec_size]
            b = mirr_first4[i * rec_size : (i + 1) * rec_size]
            print(f"Record {i}: identical={a == b} | $MFT magic={a[:4]!r} | $MFTMirr magic={b[:4]!r}")

        ext_refs = parse_mft_record(mft_first4[:rec_size], bps, "$MFT Record 0")
        if mft_first4[:rec_size] != mirr_first4[:rec_size]:
            parse_mft_record(mirr_first4[:rec_size], bps, "$MFTMirr Record 0")

        # Inspect any referenced extension records if contiguous from mft_off
        if ext_refs:
            print("\n=== Referenced Extension Records (assuming contiguous start of MFT) ===")
            for ref in sorted(ext_refs):
                f.seek(mft_off + ref * rec_size)
                raw = f.read(rec_size)
                parse_mft_record(raw, bps, f"MFT Record {ref} (extension)")

        # Check Root Directory (Record 5) and sample records 32..36
        f.seek(mft_off + 5 * rec_size)
        parse_mft_record(f.read(rec_size), bps, "MFT Record 5 (Root Directory '.')")

        valid_samples = 0
        for rec_id in range(32, 64):
            f.seek(mft_off + rec_id * rec_size)
            raw = f.read(rec_size)
            if raw[:4] == b"FILE":
                valid_samples += 1
        print(f"\n=== Quick MFT Health Sample (Records 32..63) ===")
        print(f"Valid 'FILE' records found: {valid_samples}/32")


if __name__ == "__main__":
    main()
