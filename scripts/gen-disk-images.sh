#!/usr/bin/env bash
# Generate standard POSIX USTAR InitRD, journaled ext4 (JBD2), and CRC32C Btrfs disk images for VexelOS M3a.
set -euo pipefail

OUT_DIR="${1:-build/images}"
mkdir -p "${OUT_DIR}"

WORK_DIR="$(mktemp -d /tmp/vexel-imgs.XXXXXX)"
cleanup() {
    rm -rf "${WORK_DIR}"
}
trap cleanup EXIT

# ----------------------------------------------------------------------------
# 1. POSIX USTAR InitRD (/boot/initrd.tar)
# ----------------------------------------------------------------------------
INITRD_ROOT="${WORK_DIR}/initrd"
mkdir -p "${INITRD_ROOT}/etc" "${INITRD_ROOT}/bin" "${INITRD_ROOT}/proc" "${INITRD_ROOT}/mnt/ext4" "${INITRD_ROOT}/mnt/btrfs"

cat >"${INITRD_ROOT}/README.txt" <<'EOF'
VexelOS M3a - Storage, VFS, Page Cache, /proc, ext4 (JBD2) & Btrfs Inspector
============================================================================
Mount Layout:
  /           -> POSIX USTAR InitRD (read-only)
  /proc       -> Dynamic Linux-style kernel telemetry (/proc/meminfo, buddyinfo,
                 slabinfo, schedstat, mounts, cacheinfo)
  /mnt/ext4   -> Standard Linux ext4 (RW, extent tree, JBD2 journal)
  /mnt/btrfs  -> Native Linux Btrfs (RO, CRC32C B-Tree & extent inspector)

Try: ls /, cat /proc/cacheinfo, ls /mnt/ext4, btrfs info, btrfs inspect /README.txt
EOF

echo "vexel-os" >"${INITRD_ROOT}/etc/hostname"
cat >"${INITRD_ROOT}/etc/motd" <<'EOF'
Welcome to VexelOS v0.4.0-m3a (26OS_HDK / Team T2026102699913644)
EOF
cat >"${INITRD_ROOT}/bin/README.txt" <<'EOF'
Reserved for M3b Ring 3 ELF64 userland binaries.
EOF

tar --format=ustar --sort=name --owner=0 --group=0 --numeric-owner \
    --mtime='2026-12-08 00:00:00Z' \
    -C "${INITRD_ROOT}" -cf "${OUT_DIR}/initrd.tar" .

# ----------------------------------------------------------------------------
# 2. Standard Linux ext4 image with JBD2 Journal (/boot/ext4.img, 8 MiB)
# ----------------------------------------------------------------------------
EXT4_ROOT="${WORK_DIR}/ext4_root"
mkdir -p "${EXT4_ROOT}/docs" "${EXT4_ROOT}/var"

cat >"${EXT4_ROOT}/welcome.txt" <<'EOF'
Hello from VexelOS standard Linux ext4 filesystem!
Created by mkfs.ext4 (4 KiB blocks, extent tree, JBD2 journal in inode 8).
EOF

cat >"${EXT4_ROOT}/docs/m3a-ext4.txt" <<'EOF'
VexelOS ext4 driver supports:
- Page-cached Superblock, BGDT, Inode Table, Block/Inode Bitmaps
- Extent Tree (EXT4_EXTENTS_FL, magic 0xF30A, depth 0 leaf & depth >= 1 index)
- Linear directory operations: create, mkdir, read_at, write_at, truncate, unlink
- JBD2 journal (inode 8) transaction commit and crash-recovery replay on mount
EOF

python3 - "${EXT4_ROOT}/docs/extent-test.txt" <<'PY'
import sys
with open(sys.argv[1], "w", encoding="ascii") as f:
    for i in range(300):
        f.write(f"VEXEL-EXT4-BLOCK-LINE-{i:04d}: 0123456789abcdef0123456789abcdef\n")
PY

EXT4_IMG="${OUT_DIR}/ext4.img"
rm -f "${EXT4_IMG}"
truncate -s 8M "${EXT4_IMG}"
mkfs.ext4 -q -F \
    -b 4096 -I 256 \
    -O extent,has_journal,filetype,sparse_super,^metadata_csum,^64bit,^dir_index,^orphan_file,^flex_bg \
    -E lazy_itable_init=0,lazy_journal_init=0 \
    -L VEXEL_EXT4 \
    -d "${EXT4_ROOT}" \
    "${EXT4_IMG}"

e2fsck -fn "${EXT4_IMG}"

# ----------------------------------------------------------------------------
# 3. Native Real Linux Btrfs image (/boot/btrfs.img, 16 MiB --mixed CRC32C)
# ----------------------------------------------------------------------------
BTRFS_ROOT="${WORK_DIR}/btrfs_root"
mkdir -p "${BTRFS_ROOT}/docs" "${BTRFS_ROOT}/snapshots/v1" "${BTRFS_ROOT}/snapshots/v2" "${BTRFS_ROOT}/samples"

cat >"${BTRFS_ROOT}/README.txt" <<'EOF'
VexelOS Native Btrfs Read-Only Inspector Volume
Superblock & B-Tree nodes verified via scalar Castagnoli CRC32C.
EOF

cat >"${BTRFS_ROOT}/docs/btrfs-arch.txt" <<'EOF'
Btrfs on-disk structures parsed natively by VexelOS:
1. Superblock @ 0x10000 (_BHRfS_M) + CRC32C verification
2. sys_chunk_array + Chunk Tree (logical -> physical translation)
3. Root Tree (FS_TREE & subvolume/snapshot ROOT_ITEM / ROOT_REF enumeration)
4. FS Tree B-Tree traversal (internal + leaf CRC32C verified)
5. INODE_ITEM, DIR_INDEX/DIR_ITEM, inline & regular EXTENT_DATA
EOF

python3 - "${BTRFS_ROOT}/docs/large-extent.txt" <<'PY'
import sys
with open(sys.argv[1], "w", encoding="ascii") as f:
    for i in range(200):
        f.write(f"VEXEL-BTRFS-REG-EXTENT-{i:04d}: CoW-BTree-CRC32C-Verified-Payload\n")
PY

cat >"${BTRFS_ROOT}/snapshots/v1/manifest.txt" <<'EOF'
snapshot=v1
release=VexelOS-M3a
checksum=crc32c
EOF

cat >"${BTRFS_ROOT}/snapshots/v2/manifest.txt" <<'EOF'
snapshot=v2
release=VexelOS-M3a
checksum=crc32c
status=verified
EOF

# Populate enough sample files so the 4 KiB-node FS B-Tree naturally splits to depth >= 2 (level 1 -> level 0)
for i in $(seq -w 1 16); do
    printf "VexelOS Btrfs B-Tree sample entry #%s\n" "${i}" >"${BTRFS_ROOT}/samples/item_${i}.txt"
done

BTRFS_IMG="${OUT_DIR}/btrfs.img"
rm -f "${BTRFS_IMG}"
truncate -s 16M "${BTRFS_IMG}"
mkfs.btrfs -q -f \
    --mixed \
    --nodesize 4096 \
    --sectorsize 4096 \
    --checksum crc32c \
    -L VEXEL_BTRFS \
    --rootdir "${BTRFS_ROOT}" \
    "${BTRFS_IMG}"

btrfs check --readonly "${BTRFS_IMG}"

echo "==> [gen-disk-images] Generated and verified:"
ls -lh "${OUT_DIR}/initrd.tar" "${OUT_DIR}/ext4.img" "${OUT_DIR}/btrfs.img"
