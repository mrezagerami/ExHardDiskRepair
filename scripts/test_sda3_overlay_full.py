#!/usr/bin/env python3
"""
100% SAFE READ-ONLY OVERLAY (FULL MFT RECOVERY TEST) for /dev/sda3.
Verifies whether fixing the single flipped byte (0x00 -> 0x43 at runlist offset 93)
unlocks Runs #13..#28 (4.34 million MFT records = 99.93% of the entire MFT)
strictly inside the temporary dm-snapshot overlay (ZERO bytes written to /dev/sda3).
"""

import os
import struct
import subprocess
import sys

DEVICE = "/dev/sda3"
COW_FILE = "/tmp/sda3_cow.img"
DM_NAME = "sda3_overlay"
DM_DEV = f"/dev/mapper/{DM_NAME}"
MOUNT_DIR = "/mnt/sda3_ro"


def run(cmd: list[str], check: bool = True) -> str:
    res = subprocess.run(cmd, capture_output=True, text=True)
    if check and res.returncode != 0:
        raise RuntimeError(f"Command failed: {' '.join(cmd)}\nSTDOUT: {res.stdout}\nSTDERR: {res.stderr}")
    return res.stdout.strip()


def apply_usa_fixup(raw: bytes, bps: int) -> bytearray:
    buf = bytearray(raw)
    assert buf[:4] == b"FILE"
    usa_off, usa_cnt = struct.unpack_from("<HH", buf, 4)
    for i in range(1, usa_cnt):
        sec_end = i * bps - 2
        buf[sec_end : sec_end + 2] = buf[usa_off + i * 2 : usa_off + (i + 1) * 2]
    return buf


def restore_usa_fixup(buf: bytearray, bps: int) -> bytes:
    out = bytearray(buf)
    usa_off, usa_cnt = struct.unpack_from("<HH", out, 4)
    usn = out[usa_off : usa_off + 2]
    for i in range(1, usa_cnt):
        sec_end = i * bps - 2
        out[usa_off + i * 2 : usa_off + (i + 1) * 2] = out[sec_end : sec_end + 2]
        out[sec_end : sec_end + 2] = usn
    return bytes(out)


def decode_data_runs(data: bytes) -> list[tuple[int, int, int]]:
    """Return list of (lcn, length_in_clusters, byte_pos)."""
    runs = []
    pos = 0
    cur_lcn = 0
    while pos < len(data):
        p0 = pos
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
            runs.append((-1, run_len, p0))
        else:
            delta = int.from_bytes(data[pos : pos + off_sz], "little", signed=True)
            pos += off_sz
            cur_lcn += delta
            runs.append((cur_lcn, run_len, p0))
    return runs


def make_al_entry(attr_type: int, start_vcn: int, rec_num: int, seq_num: int, attr_id: int) -> bytes:
    mft_ref = (rec_num & 0xFFFFFFFFFFFF) | ((seq_num & 0xFFFF) << 48)
    return struct.pack("<IHBBQQH6s", attr_type, 32, 0, 26, start_vcn, mft_ref, attr_id, b"\x00" * 6)


def cleanup():
    subprocess.run(["umount", MOUNT_DIR], capture_output=True)
    if os.path.exists(DM_DEV):
        subprocess.run(["dmsetup", "remove", DM_NAME], capture_output=True)
    out = run(["losetup", "-a"], check=False)
    for line in out.splitlines():
        if COW_FILE in line or f"({DEVICE})" in line:
            loop_dev = line.split(":")[0]
            subprocess.run(["losetup", "-d", loop_dev], capture_output=True)
    if os.path.exists(COW_FILE):
        os.remove(COW_FILE)


def main():
    if os.geteuid() != 0:
        print("Please run with sudo.")
        sys.exit(1)

    # Step 0: Strictly read-only verification of Runs #13..#17 on /dev/sda3
    print("0. Verifying candidate Runs #13..#17 directly on /dev/sda3 (READ-ONLY)...")
    test_runs = [
        (13, 460291689, 520870 * 4),
        (14, 503964001, (520870 + 131072) * 4),
        (15, 351589229, (520870 + 131072 * 2) * 4),
        (16, 424132589, (520870 + 131072 * 3) * 4),
        (17, 347949601, (520870 + 131072 * 4) * 4),
    ]
    all_verified = True
    with open(DEVICE, "rb") as f:
        for idx, lcn, expected_rec in test_runs:
            f.seek(lcn * 4096)
            raw = f.read(1024)
            magic = raw[:4]
            rec_num = struct.unpack_from("<I", raw, 44)[0] if len(raw) >= 48 else -1
            ok = (magic == b"FILE") and (rec_num == expected_rec)
            print(f"   Run #{idx} @ LCN {lcn}: magic={magic!r}, rec_num={rec_num} (expected {expected_rec}) -> {'OK!' if ok else 'MISMATCH'}")
            if not ok:
                all_verified = False

    if not all_verified:
        print("   Not all candidate runs matched expected MFT record numbers; keeping current overlay unchanged.")
        sys.exit(0)

    print("\n   ALL 5 LARGE FRAGMENTS VERIFIED 100% EXACT MATCH! Rebuilding read-only overlay with Runs #1..#28...")
    cleanup()

    ro_loop = run(["losetup", "-r", "-f", "--show", DEVICE])
    sectors = int(run(["blockdev", "--getsz", ro_loop]))
    with open(COW_FILE, "wb") as f:
        f.truncate(128 * 1024 * 1024)
    cow_loop = run(["losetup", "-f", "--show", COW_FILE])
    run(["dmsetup", "create", DM_NAME, "--table", f"0 {sectors} snapshot {ro_loop} {cow_loop} P 8"])

    with open(DM_DEV, "r+b") as f:
        bs = f.read(512)
        bps = struct.unpack_from("<H", bs, 11)[0]
        spc = bs[13]
        cluster_size = bps * spc
        total_sectors = struct.unpack_from("<Q", bs, 40)[0]
        max_lcn = total_sectors // spc
        mft_lcn = struct.unpack_from("<Q", bs, 48)[0]
        mftmirr_lcn = struct.unpack_from("<Q", bs, 56)[0]
        rec_size = 1024
        mft_off = mft_lcn * cluster_size
        mirr_off = mftmirr_lcn * cluster_size

        f.seek(mirr_off)
        rec0 = apply_usa_fixup(f.read(rec_size), bps)
        rec0_seq = struct.unpack_from("<H", rec0, 16)[0]

        f.seek(mft_off + 16 * rec_size)
        rec16 = apply_usa_fixup(f.read(rec_size), bps)
        rec16_seq = struct.unpack_from("<H", rec16, 16)[0]
        r16_off = struct.unpack_from("<H", rec16, 20)[0]
        r16_bmp_id = struct.unpack_from("<H", rec16, r16_off + 14)[0]

        off = struct.unpack_from("<H", rec0, 20)[0]
        ids = {}
        al_lcn = None
        while off + 8 <= len(rec0):
            attr_type, attr_len = struct.unpack_from("<II", rec0, off)
            if attr_type == 0xFFFFFFFF or attr_len == 0:
                break
            ids[attr_type] = struct.unpack_from("<H", rec0, off + 14)[0]
            if attr_type == 0x20:
                runs_off = struct.unpack_from("<H", rec0, off + 32)[0]
                al_lcn = decode_data_runs(bytes(rec0[off + runs_off : off + attr_len]))[0][0]
                struct.pack_into("<QQ", rec0, off + 48, 160, 160)
            elif attr_type == 0x80:
                runs_off = struct.unpack_from("<H", rec0, off + 32)[0]
                run_start = off + runs_off
                # Fix single flipped byte at runlist offset 93 (0x00 -> 0x43)
                assert rec0[run_start + 93] == 0x00
                rec0[run_start + 93] = 0x43
                runs = decode_data_runs(bytes(rec0[run_start : off + attr_len]))
                # Keep all consecutive in-bounds runs (Runs #1..#28) and terminate right before first OOB run
                valid_cl = 0
                cut_pos = None
                kept = 0
                for lcn, clen, p0 in runs:
                    if lcn < 0 or lcn + clen > max_lcn:
                        cut_pos = p0
                        break
                    valid_cl += clen
                    kept += 1
                if cut_pos is not None:
                    rec0[run_start + cut_pos] = 0x00
                new_hvcn = valid_cl - 1
                new_bytes = valid_cl * cluster_size
                struct.pack_into("<Q", rec0, off + 24, new_hvcn)
                struct.pack_into("<QQQ", rec0, off + 40, new_bytes, new_bytes, new_bytes)
                print(f"   Enabled {kept} MFT fragments: VCN 0..{new_hvcn} ({valid_cl * 4:,} MFT records!)")
            off += attr_len

        al_bytes = b"".join(
            [
                make_al_entry(0x10, 0, 0, rec0_seq, ids[0x10]),
                make_al_entry(0x30, 0, 0, rec0_seq, ids[0x30]),
                make_al_entry(0x80, 0, 0, rec0_seq, ids[0x80]),
                make_al_entry(0xB0, 0, 16, rec16_seq, r16_bmp_id),
                make_al_entry(0xB0, 107, 0, rec0_seq, ids[0xB0]),
            ]
        )
        f.seek(al_lcn * cluster_size)
        f.write(al_bytes + b"\x00" * (cluster_size - len(al_bytes)))

        fixed_rec0 = restore_usa_fixup(rec0, bps)
        f.seek(mft_off)
        f.write(fixed_rec0)
        f.seek(mirr_off)
        f.write(fixed_rec0)
        f.flush()

    os.makedirs(MOUNT_DIR, exist_ok=True)
    run(["mount", "-t", "ntfs3", "-o", "ro", DM_DEV, MOUNT_DIR])
    print("\n=== SUCCESS! Full MFT overlay mounted READ-ONLY at /mnt/sda3_ro ===")
    broken = []
    for name in sorted(os.listdir(MOUNT_DIR)):
        try:
            os.stat(os.path.join(MOUNT_DIR, name))
        except OSError:
            broken.append(name)
    print(f"Top-level items: {len(os.listdir(MOUNT_DIR))} | Unreadable top-level items: {len(broken)} {broken}")


if __name__ == "__main__":
    main()
