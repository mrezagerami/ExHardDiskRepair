# ExHardDiskRepair — Safe Read-Only NTFS `$MFT` Diagnostics & Overlay Recovery

This repository documents a **100% non-destructive, read-only forensic diagnosis and recovery workflow** for an unmountable 2 TB NTFS partition (`/dev/sda3`) on a 4 TB USB external hard disk (Seagate Backup Plus Slim) where Windows `chkdsk`, `ntfs-3g`, Linux kernel `ntfs3`, and `testdisk` all failed to mount or repair the volume.

> **Core Safety Principle:** **Zero bytes** were written to `/dev/sda3` at any point. All structural repair tests were performed inside a **kernel-enforced read-only `losetup -r` + `dm-snapshot` copy-on-write (COW) overlay** so that all writes went solely to a temporary file in `/tmp`.

---

## Problem Summary

- **Disk:** 4 TB USB external drive (`/dev/sda`, GPT)
  - `/dev/sda2`: 1.7 TB NTFS — healthy and mounted normally
  - `/dev/sda3`: 2.0 TB NTFS — refused to mount on Linux (`ntfs-3g` and `ntfs3`) and failed Windows `chkdsk`
- **Root Cause Discovered:**
  1. `$MFT Record 0` was missing its `$FILE_NAME` and `$DATA` attributes, and its non-resident `$ATTRIBUTE_LIST` (at cluster `LCN 214193556`) was truncated from 192 bytes to 96 bytes.
  2. Extension **Record 15** (referenced by the old `$ATTRIBUTE_LIST`) was cleared/freed (`Flags: 0x0000`).
  3. `$MFTMirr Record 0` still retained `$FILE_NAME` and `$DATA`, but its `$DATA` runlist had a corrupted `0x00` terminator byte at offset 93, cutting off the second half of the MFT while leaving the first 12 fragments (`520,870` clusters = ~2.08 million MFT records) intact.
  4. **Boot Sector, Backup Boot Sector, Root Directory (Record 5), `$BITMAP` (Record 0 + Record 16), and sampled MFT records (32/32) were intact**, with zero hardware I/O errors in kernel logs.

---

## Step-by-Step Diagnostic Procedure

### Step 1: Partition & System Log Inspection (Read-Only)
Checked partitions, mount state, `udisks2` metadata, and kernel/system logs without modifying the disk:

```bash
lsblk -f /dev/sda
lsblk -o NAME,SIZE,FSTYPE,LABEL,MOUNTPOINT,MODEL,TRAN /dev/sda
udisksctl info -b /dev/sda3
journalctl -b --no-pager | grep -iE "sda|ntfs|udisks|blk_update|I/O error" | tail -n 40
udisksctl mount -b /dev/sda3 -o ro
```

**Finding:**
- Zero kernel/hardware I/O errors.
- `ntfs-3g` failed with:
  ```text
  Failed to open ntfs attribute: No such file or directory
  Failed to load $MFT: No such file or directory
  Failed to mount '/dev/sda3': No such file or directory
  ```

---

### Step 2: Non-Destructive NTFS & Kernel `ntfs3` Checks
Ran `ntfsfix` in strict **no-action (`-n`)** mode, `ntfsinfo -m`, and a strict read-only `ntfs3` mount test to capture kernel-level diagnostics:

```bash
sudo ntfsfix -n /dev/sda3
sudo ntfsinfo -m /dev/sda3

sudo mkdir -p /mnt/sda3_ro
sudo mount -t ntfs3 -o ro /dev/sda3 /mnt/sda3_ro
sudo dmesg | tail -n 15
```

**Finding:**
- `ntfsfix -n` reported `Checking for self-located MFT segment... OK` followed by `Unrecoverable error`.
- Kernel `ntfs3` logged the exact failure point:
  ```text
  ntfs3(sda3): ino=0, ni_load_mi_ex
  ntfs3(sda3): Failed to load $MFT.
  ```
  (`ino=0` is `$MFT`, and `ni_load_mi_ex` indicates a failure loading an extension MFT record referenced by `$MFT`'s `$ATTRIBUTE_LIST`.)

---

### Step 3: Boot Sector & `$MFTMirr` Check with `testdisk` (Read-Only)
Installed `testdisk` and inspected `/dev/sda` → `[EFI GPT]` → `[Advanced]` → partition 3 → `[Boot]` without writing anything:

```bash
sudo apt update && sudo apt install -y testdisk smartmontools
sudo testdisk /dev/sda
```

**Finding:**
- `Boot sector`: `Status: OK`
- `Backup boot sector`: `Status: OK` (`Sectors are identical.`)
- `[List]`: `Can't open filesystem. Filesystem seems damaged.`
- `[Repair MFT]` (checked read-only): `MFT and MFT mirror are bad. Failed to repair them.`

---

### Step 4: Byte-Level Inspection of Boot Sector, `$MFT`, and `$MFTMirr`
Ran [`scripts/inspect_sda3_ro.py`](scripts/inspect_sda3_ro.py) (opens `/dev/sda3` strictly with `"rb"`):

```bash
sudo python3 scripts/inspect_sda3_ro.py
```

**Finding:**
- **Boot sector:** Valid NTFS, 512 B/sector, 4096 B/cluster, `$MFT` at `LCN 786432`, `$MFTMirr` at `LCN 2`, 1024 B MFT records.
- **`$MFT Record 0`:** Missing `$FILE_NAME` and `$DATA`; had `$STANDARD_INFORMATION`, non-resident `$ATTRIBUTE_LIST` (`real_size=96`), and `$BITMAP` (`VCN 107..133`).
- **`$MFTMirr Record 0`:** Still had `$FILE_NAME` (`$MFT`), `$DATA` (`VCN 0..1085637`, `real_size=4,465,768,448`), non-resident `$ATTRIBUTE_LIST` (`real_size=192`), and `$BITMAP` (`VCN 107..133`).
- **Root Directory (Record 5):** 100% intact (`USA fixup OK: True`).
- **Sampled MFT Records (32–63):** `32/32` valid `FILE` records.

---

### Step 5: Inspecting Non-Resident `$ATTRIBUTE_LIST` & Extension Records
Ran [`scripts/inspect_mft_ext_ro.py`](scripts/inspect_mft_ext_ro.py) (strictly read-only):

```bash
sudo python3 scripts/inspect_mft_ext_ro.py
```

**Finding:**
- Both `$MFT Record 0` and `$MFTMirr Record 0` pointed `$ATTRIBUTE_LIST` to `LCN 214193556` (1 cluster).
- Record `15` (referenced by `$MFTMirr`'s 192-byte `$ATTRIBUTE_LIST` for `$DATA` `start_vcn=1085638`) was freed/empty (`Flags: 0x0000`, `END_MARKER`).
- Record `16` (referenced for `$BITMAP` `VCN 0..106`, `real_size=545144`) was intact.

---

### Step 6: Kernel-Enforced Read-Only Overlay Mount
To test repairing `$MFT Record 0` and `$ATTRIBUTE_LIST` **without writing a single byte to `/dev/sda3`**, we created [`scripts/test_sda3_overlay.py`](scripts/test_sda3_overlay.py) and [`scripts/check_runs_ro.py`](scripts/check_runs_ro.py):

1. Attached `/dev/sda3` via a kernel-enforced **read-only** loop device (`losetup -r`).
2. Created a 128 MiB sparse COW file (`/tmp/sda3_cow.img`) and layered a `dm-snapshot` overlay (`/dev/mapper/sda3_overlay`) on top.
3. Initial overlay mount failed with `ntfs_mapping_pairs_decompress() failed`. Running [`scripts/check_runs_ro.py`](scripts/check_runs_ro.py) revealed:
   - `$BITMAP` (Record 16 + Record 0) and `$ATTRIBUTE_LIST` runlists were **100% valid**.
   - `$MFTMirr Record 0`'s `$DATA` declared `VCN 0..1085637`, but its runlist decoded to **12 valid fragments (`520,870` clusters = ~2.08M MFT records)** before hitting `0x00` at byte 93.
4. Clamped `$DATA`'s `highest_vcn` and size to those `520,870` decoded clusters **strictly inside the overlay** and rebuilt the 5-entry (160-byte) `$ATTRIBUTE_LIST` without freed Record 15.

```bash
sudo python3 scripts/test_sda3_overlay.py
```

**Result:**
- `/dev/mapper/sda3_overlay` mounted **read-only at `/mnt/sda3_ro`** via `ntfs3` with **0 bytes written to `/dev/sda3`**.
- **75 out of 90 top-level folders/files** became immediately readable and copyable from `/mnt/sda3_ro`.

---

### Step 7: Read-Only Verification of Remaining MFT Fragments
The remaining 15 top-level entries showed `d?????????` because their MFT record numbers reside past cluster `520,870`. We tested candidate offsets for Run #13+ strictly read-only using [`scripts/test_sda3_overlay_full.py`](scripts/test_sda3_overlay_full.py) and [`scripts/verify_abs_l13_ro.py`](scripts/verify_abs_l13_ro.py):

```bash
sudo python3 scripts/test_sda3_overlay_full.py
sudo python3 scripts/verify_abs_l13_ro.py
```

**Finding:**
- Neither relative nor absolute interpretation of the corrupted Run #13 header pointed to valid `FILE` records, confirming the delta to the second half of the MFT was corrupted in `$MFTMirr Record 0` as well.
- **Safety decision:** Do **not** write the partial 12-fragment `$MFT` fix directly to `/dev/sda3`, as doing so would cut off the second half of the MFT and hide those 15 folders. Keeping `/dev/sda3` untouched preserves all remaining MFT fragments for full-scan recovery.

---

### Step 8: Safe Data Recovery & Overlay Cleanup

1. **Back up readable data from `/mnt/sda3_ro`** (75/90 top-level items are immediately accessible read-only).
2. **Recover the remaining 15 folders** using a read-only NTFS MFT scanner such as **DMDE** (free edition for Linux/Windows):
   - Open `/dev/sda3` **read-only** and run **Full Scan**.
   - DMDE scans the partition directly for all intact `FILE` MFT fragments (independent of Record 0's broken `$DATA` runlist) and reconstructs the complete directory tree.
3. **Clean up the temporary overlay** when done:
   ```bash
   sudo python3 scripts/test_sda3_overlay.py --cleanup
   ```
4. **Only after all important files are verified and backed up** to another drive, reformat `/dev/sda3` cleanly and restore the files.

---

## Scripts Included

| Script | Mode | Purpose |
| --- | --- | --- |
| [`scripts/inspect_sda3_ro.py`](scripts/inspect_sda3_ro.py) | Read-only (`rb`) | Parses NTFS boot sector, compares `$MFT` vs `$MFTMirr` (records 0–3), inspects Root Directory (record 5), and samples MFT records 32–63. |
| [`scripts/inspect_mft_ext_ro.py`](scripts/inspect_mft_ext_ro.py) | Read-only (`rb`) | Decodes non-resident `$ATTRIBUTE_LIST` runs from `$MFT` and `$MFTMirr` Record 0 and inspects referenced extension records (`15`, `16`). |
| [`scripts/check_runs_ro.py`](scripts/check_runs_ro.py) | Read-only (`rb`) | Validates all non-resident data runs (`$ATTRIBUTE_LIST`, `$DATA`, `$BITMAP`) in Record 0 and Record 16 against volume bounds and expected VCN counts. |
| [`scripts/test_sda3_overlay.py`](scripts/test_sda3_overlay.py) | Read-only origin (`losetup -r`) + COW overlay | Mounts `/dev/sda3` safely at `/mnt/sda3_ro` using a temporary `dm-snapshot` overlay with patched Record 0 + `$ATTRIBUTE_LIST` (0 bytes written to `/dev/sda3`). Supports `--cleanup`. |
| [`scripts/test_sda3_overlay_full.py`](scripts/test_sda3_overlay_full.py) | Read-only verification + COW overlay | Verifies candidate MFT fragments #13–#17 on `/dev/sda3` read-only before attempting to expand the overlay. |
| [`scripts/verify_abs_l13_ro.py`](scripts/verify_abs_l13_ro.py) | Read-only (`rb`) | Tests whether Run #13's offset encodes an absolute LCN by checking for `FILE` signatures at the resulting cluster offsets. |
