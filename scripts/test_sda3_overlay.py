#!/usr/bin/env python3
"""
100% SAFE READ-ONLY OVERLAY TEST for /dev/sda3.
Attaches /dev/sda3 via a kernel-enforced READ-ONLY loop device (`losetup -r`),
layers a temporary dm-snapshot COW file in /tmp/sda3_cow.img on top,
tests repairing $MFT Record 0 + $ATTRIBUTE_LIST strictly inside the overlay,
and mounts the overlay READ-ONLY at /mnt/sda3_ro so you can inspect & back up files.

ZERO bytes are written to /dev/sda3.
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
    assert buf[:4] == b"FILE", f"Unexpected magic: {buf[:4]!r}"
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


def decode_data_runs(data: bytes) -> list[tuple[int, int]]:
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


def make_al_entry(attr_type: int, start_vcn: int, rec_num: int, seq_num: int, attr_id: int) -> bytes:
    mft_ref = (rec_num & 0xFFFFFFFFFFFF) | ((seq_num & 0xFFFF) << 48)
    return struct.pack("<IHBBQQH6s", attr_type, 32, 0, 26, start_vcn, mft_ref, attr_id, b"\x00" * 6)


def cleanup():
    subprocess.run(["umount", MOUNT_DIR], capture_output=True)
    if os.path.exists(DM_DEV):
        subprocess.run(["dmsetup", "remove", DM_NAME], capture_output=True)
    # Detach any loop devices backed by COW_FILE or DEVICE (read-only)
    out = run(["losetup", "-a"], check=False)
    for line in out.splitlines():
        if COW_FILE in line or f"({DEVICE})" in line:
            loop_dev = line.split(":")[0]
            subprocess.run(["losetup", "-d", loop_dev], capture_output=True)
    if os.path.exists(COW_FILE):
        os.remove(COW_FILE)


def main():
    if len(sys.argv) > 1 and sys.argv[1] == "--cleanup":
        cleanup()
        print("Overlay cleaned up successfully.")
        return

    if os.geteuid() != 0:
        print("Please run with sudo.")
        sys.exit(1)

    cleanup()

    print("1. Creating kernel-enforced READ-ONLY loop over /dev/sda3...")
    ro_loop = run(["losetup", "-r", "-f", "--show", DEVICE])
    sectors = int(run(["blockdev", "--getsz", ro_loop]))
    print(f"   Origin (READ-ONLY): {ro_loop} ({sectors} sectors)")

    print(f"2. Creating temporary COW file {COW_FILE} (128 MiB sparse)...")
    with open(COW_FILE, "wb") as f:
        f.truncate(128 * 1024 * 1024)
    cow_loop = run(["losetup", "-f", "--show", COW_FILE])
    print(f"   COW device: {cow_loop}")

    print(f"3. Creating dm-snapshot overlay {DM_DEV}...")
    table = f"0 {sectors} snapshot {ro_loop} {cow_loop} P 8"
    run(["dmsetup", "create", DM_NAME, "--table", table])

    print("4. Patching $MFT Record 0 & $ATTRIBUTE_LIST inside the overlay ONLY...")
    with open(DM_DEV, "r+b") as f:
        bs = f.read(512)
        bps = struct.unpack_from("<H", bs, 11)[0]
        spc = bs[13]
        cluster_size = bps * spc
        mft_lcn = struct.unpack_from("<Q", bs, 48)[0]
        mftmirr_lcn = struct.unpack_from("<Q", bs, 56)[0]
        cpr = struct.unpack_from("<b", bs, 64)[0]
        rec_size = (2 ** (-cpr)) if cpr < 0 else (cpr * cluster_size)

        mft_off = mft_lcn * cluster_size
        mirr_off = mftmirr_lcn * cluster_size

        # Read $MFTMirr Record 0 (which still has $FILE_NAME and $DATA!)
        f.seek(mirr_off)
        mirr0_raw = f.read(rec_size)
        rec0 = apply_usa_fixup(mirr0_raw, bps)
        rec0_seq = struct.unpack_from("<H", rec0, 16)[0]

        # Read Record 16 to get its exact sequence number and $BITMAP attr_id
        f.seek(mft_off + 16 * rec_size)
        rec16 = apply_usa_fixup(f.read(rec_size), bps)
        rec16_seq = struct.unpack_from("<H", rec16, 16)[0]
        r16_off = struct.unpack_from("<H", rec16, 20)[0]
        r16_bmp_id = struct.unpack_from("<H", rec16, r16_off + 14)[0]

        # Walk attributes in rec0 to get attr_ids, clamp $DATA and $ATTRIBUTE_LIST sizes
        off = struct.unpack_from("<H", rec0, 20)[0]
        ids = {}
        al_lcn = None
        while off + 8 <= len(rec0):
            attr_type, attr_len = struct.unpack_from("<II", rec0, off)
            if attr_type == 0xFFFFFFFF or attr_len == 0:
                break
            attr_id = struct.unpack_from("<H", rec0, off + 14)[0]
            ids[attr_type] = attr_id
            if attr_type == 0x20:  # $ATTRIBUTE_LIST (non-resident)
                runs_off = struct.unpack_from("<H", rec0, off + 32)[0]
                runs = decode_data_runs(rec0[off + runs_off : off + attr_len])
                al_lcn = runs[0][0]
                # Set data_size and initialized_size to 160 (5 entries * 32 bytes)
                struct.pack_into("<QQ", rec0, off + 48, 160, 160)
            elif attr_type == 0x80:  # $DATA (non-resident)
                runs_off = struct.unpack_from("<H", rec0, off + 32)[0]
                raw_runs = bytes(rec0[off + runs_off : off + attr_len])
                data_runs = decode_data_runs(raw_runs)
                decoded_cl = sum(c for _, c in data_runs)
                orig_hvcn = struct.unpack_from("<Q", rec0, off + 24)[0]
                print(f"   $DATA orig highest_vcn={orig_hvcn}, decoded_clusters={decoded_cl} ({len(data_runs)} runs)")
                print(f"   $DATA raw_runs hex ({len(raw_runs)} B): {raw_runs.hex()}")
                new_hvcn = decoded_cl - 1
                clamped_bytes = decoded_cl * cluster_size
                struct.pack_into("<Q", rec0, off + 24, new_hvcn)
                struct.pack_into("<QQQ", rec0, off + 40, clamped_bytes, clamped_bytes, clamped_bytes)
                print(f"   Clamped $MFT $DATA to VCN 0..{new_hvcn} ({clamped_bytes} bytes)")
            off += attr_len

        assert al_lcn is not None, "Could not find $ATTRIBUTE_LIST LCN"

        # Build clean 160-byte $ATTRIBUTE_LIST (sorted by attribute type, then start_vcn)
        al_bytes = b"".join(
            [
                make_al_entry(0x10, 0, 0, rec0_seq, ids[0x10]),
                make_al_entry(0x30, 0, 0, rec0_seq, ids[0x30]),
                make_al_entry(0x80, 0, 0, rec0_seq, ids[0x80]),
                make_al_entry(0xB0, 0, 16, rec16_seq, r16_bmp_id),
                make_al_entry(0xB0, 107, 0, rec0_seq, ids[0xB0]),
            ]
        )
        assert len(al_bytes) == 160

        # Write clean $ATTRIBUTE_LIST cluster (padded with zeros to cluster_size)
        f.seek(al_lcn * cluster_size)
        f.write(al_bytes + b"\x00" * (cluster_size - len(al_bytes)))

        # Write fixed Record 0 to both $MFT and $MFTMirr inside overlay
        fixed_rec0 = restore_usa_fixup(rec0, bps)
        f.seek(mft_off)
        f.write(fixed_rec0)
        f.seek(mirr_off)
        f.write(fixed_rec0)
        f.flush()

    print("5. Testing READ-ONLY mount of the overlay at /mnt/sda3_ro...")
    os.makedirs(MOUNT_DIR, exist_ok=True)
    res = subprocess.run(["mount", "-t", "ntfs-3g", "-o", "ro", DM_DEV, MOUNT_DIR], capture_output=True, text=True)
    if res.returncode != 0:
        print("   ntfs-3g mount failed:", res.stderr.strip())
        print("   Trying ntfs3 read-only...")
        res2 = subprocess.run(["mount", "-t", "ntfs3", "-o", "ro", DM_DEV, MOUNT_DIR], capture_output=True, text=True)
        if res2.returncode != 0:
            print("   ntfs3 mount failed:", res2.stderr.strip())
            sys.exit(1)

    print("\n=== SUCCESS! Mounted READ-ONLY at /mnt/sda3_ro (0 bytes written to /dev/sda3!) ===")
    entries = sorted(os.listdir(MOUNT_DIR))
    print(f"Top-level items ({len(entries)}):")
    for name in entries[:40]:
        print("  -", name)
    if len(entries) > 40:
        print(f"  ... and {len(entries) - 40} more")


if __name__ == "__main__":
    main()
