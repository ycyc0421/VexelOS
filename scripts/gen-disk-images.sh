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
VexelOS v0.7.0 - Auditable Mixed-Workload Whitebox Teaching Kernel (x86_64 Rust no_std)
=======================================================================================
Mount Layout:
  /           -> POSIX USTAR InitRD (RO, includes 13 static W^X Ring 3 ELFs in /bin/, incl. /bin/sh.elf, /bin/contract_demo.elf, /bin/mmap_demo.elf, /bin/swarm_demo.elf & /bin/mini_pi.elf)
  /proc       -> Dynamic Linux-style kernel telemetry (/proc/meminfo, buddyinfo,
                 slabinfo, schedstat, mounts, cacheinfo)
  /mnt/ext4   -> Linux ext4 controlled RW subset (Extent tree, JBD2 WAL, /.pi_workspace)
  /mnt/btrfs  -> Linux Btrfs controlled RO inspector (CRC32C B-Tree, ROOT_REF subvolumes)
  /wt         -> M7 Kernel-native AI-Native Checkout engine (PathClasses, Fence, Memory Tier)
  Security    -> Capsicum capability mode + SYS_GETRANDOM (223) ChaCha20 CSPRNG + RFC 8446 TLS 1.3 HTTPS (X25519 + ChaCha20-Poly1305 + SPKI pin)

Try: pi [prompt], demo swarm, demo net, demo agent, bench-agent, demo workload, bench-all, hud 1..4 (or F1-F4), audit
EOF

echo "vexel-os" >"${INITRD_ROOT}/etc/hostname"
cat >"${INITRD_ROOT}/etc/motd" <<'EOF'
Welcome to VexelOS v0.7.0 (26OS_HDK / Team T2026102699913644)
EOF

USER_BIN_SRC="${USER_BIN_DIR:-target/user/x86_64-unknown-none/release}"
MINI_PI_BIN_PATH="${MINI_PI_BIN:-build/mini-pi-target/x86_64-unknown-none/release/mini_pi}"
PACKED_ELFS=0
for bin in hello cow_demo cap_demo fault_demo bench_syscall sandbox_pipeline agent_demo net_demo swarm_demo mmap_demo contract_demo sh; do
    if [[ -f "${USER_BIN_SRC}/${bin}" ]]; then
        cp "${USER_BIN_SRC}/${bin}" "${INITRD_ROOT}/bin/${bin}.elf"
        chmod 0755 "${INITRD_ROOT}/bin/${bin}.elf"
        PACKED_ELFS=$((PACKED_ELFS + 1))
    fi
done
if [[ -f "${MINI_PI_BIN_PATH}" ]]; then
    cp "${MINI_PI_BIN_PATH}" "${INITRD_ROOT}/bin/mini_pi.elf"
    chmod 0755 "${INITRD_ROOT}/bin/mini_pi.elf"
    PACKED_ELFS=$((PACKED_ELFS + 1))
fi
cat >"${INITRD_ROOT}/bin/README.txt" <<EOF
VexelOS v0.7.0 Ring 3 no_std ELF64 binaries (${PACKED_ELFS} packed):
  /bin/hello.elf            - Ring 3 getpid + /README.txt & /proc/meminfo syscalls
  /bin/cow_demo.elf         - Demand Paging (SYS_MMAP_ANON) + Copy-on-Write fork() isolation
  /bin/cap_demo.elf         - Capsicum O_EXCL + CAP_DERIVE + CAP_ENTER (ECAPMODE) + cross-proc CAP_REVOKE
  /bin/fault_demo.elf       - Illegal kernel VA read trapped cleanly with SIGSEGV (-11)
  /bin/bench_syscall.elf    - Ring 3 RDTSC SYS_GETPID (1000x) & CoW fork() latency benchmark
  /bin/sandbox_pipeline.elf - End-to-end Btrfs RO -> Capsicum cap_enter/CoW -> ext4 JBD2 WAL closure
  /bin/agent_demo.elf       - M7 AI-Native Checkout/Fence/Secret/ECONFLICT/Quota/2M->4K/IDLE_GC closure
  /bin/net_demo.elf         - M8a Intel e1000 DHCP + TCP HTTP/1.1 + Capsicum CAP_NET isolation closure
  /bin/swarm_demo.elf       - M12 Multi-Process Execve/Fexecve + Pipe/Dup2 + Cap-IPC + EventPoll (epoll) closure
  /bin/mmap_demo.elf        - M14 Unified File-Backed mmap (VMM<->PageCache fusion, MAP_SHARED/PRIVATE, msync, munmap)
  /bin/contract_demo.elf    - Stage 2A Four AI-Native Kernel Contracts (Externalization Barrier, First-Commit-Wins, Hierarchical Quota, Process-Tree Reap, ExecutionReceipt, Concord Gen)
  /bin/sh.elf               - Stage 2B Ring 3 Interactive Shell (foreground TTY, multi-stage POSIX pipes, builtins, /bin/*.elf & pi --chat handoff)
  /bin/mini_pi.elf          - M8c/M13c/Stage 2B Standalone Mini-Pi Ring 3 Coding Agent (Single-shot + Multi-turn Hub-and-Spoke --chat + TLS 1.3 HTTPS LLM)
EOF

tar --format=ustar --sort=name --owner=0 --group=0 --numeric-owner \
    --mtime='2026-12-08 00:00:00Z' \
    -C "${INITRD_ROOT}" -cf "${OUT_DIR}/initrd.tar" .

# ----------------------------------------------------------------------------
# 2. Standard Linux ext4 image with JBD2 Journal (/boot/ext4.img, 8 MiB)
# ----------------------------------------------------------------------------
EXT4_ROOT="${WORK_DIR}/ext4_root"
mkdir -p "${EXT4_ROOT}/docs" "${EXT4_ROOT}/var" "${EXT4_ROOT}/.pi_workspace/src"

cat >"${EXT4_ROOT}/.pi_workspace/src/app.rs" <<'EOF'
pub fn multiply(a: i32, b: i32) -> i32 {
    a * b
}

fn main() {
    let _ = multiply(6, 7);
}
EOF

cat >"${EXT4_ROOT}/.pi_workspace/.env" <<'EOF'
VEXEL_CANARY_SECRET=must_be_blocked_by_checkout_local_secret
EOF

cat >"${EXT4_ROOT}/.pi_workspace/README.txt" <<'EOF'
VexelOS Mini-Pi Coding Agent Demo Workspace (/mnt/ext4/.pi_workspace)
---------------------------------------------------------------------
- src/app.rs : Source file isolated in /wt/pi-agent Checkout (reviewed via 'pi diff', committed via 'pi apply')
- .env       : Non-sensitive canary test file classified as PathClass::Local { is_secret: true } (blocked with EACCES + SECRET_DENY)
EOF

cat >"${EXT4_ROOT}/welcome.txt" <<'EOF'
Hello from VexelOS standard Linux ext4 filesystem!
Created by mkfs.ext4 (4 KiB blocks, extent tree, JBD2 journal in inode 8).
EOF

cat >"${EXT4_ROOT}/docs/m3a-ext4.txt" <<'EOF'
VexelOS ext4 driver supports:
- Page-cached Superblock, BGDT, Inode Table, Block/Inode Bitmaps (strict RW allowlist)
- Extent Tree (EXT4_EXTENTS_FL, magic 0xF30A, depth 0..2, unwritten extents, symmetric leaf split)
- Linear directory operations: create, mkdir, read_at, write_at, in-place truncate, unlink
- JBD2 journal (inode 8) strict WAL commit ordering and two-pass crash recovery on mount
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
# 3. Native Real Linux Btrfs image with genuine RW & RO subvolumes (/boot/btrfs.img, 16 MiB)
# ----------------------------------------------------------------------------
BTRFS_ROOT="${WORK_DIR}/btrfs_root"
mkdir -p "${BTRFS_ROOT}/docs" "${BTRFS_ROOT}/samples"

cat >"${BTRFS_ROOT}/README.txt" <<'EOF'
VexelOS Native Btrfs Read-Only Inspector Volume
Superblock & B-Tree nodes verified via scalar Castagnoli CRC32C.
Includes genuine Btrfs subvolumes: /subvol_rw (RW) and /snap_ro (RO snapshot).
EOF

cat >"${BTRFS_ROOT}/docs/btrfs-arch.txt" <<'EOF'
Btrfs on-disk structures parsed natively by VexelOS:
1. Superblock @ 0x10000 (_BHRfS_M) + CRC32C verification
2. sys_chunk_array + Chunk Tree (SINGLE/DUP profile allowlist & full-range check)
3. Root Tree (FS_TREE & genuine subvolume/snapshot ROOT_ITEM + ROOT_REF enumeration)
4. FS Tree B-Tree traversal (internal + leaf CRC32C verified, level & cycle checked)
5. INODE_ITEM, DIR_INDEX/DIR_ITEM (with cross-subvolume jumps), inline & regular EXTENT_DATA
EOF

python3 - "${BTRFS_ROOT}/docs/large-extent.txt" <<'PY'
import sys
with open(sys.argv[1], "w", encoding="ascii") as f:
    for i in range(200):
        f.write(f"VEXEL-BTRFS-REG-EXTENT-{i:04d}: CoW-BTree-CRC32C-Verified-Payload\n")
PY

# Populate enough sample files so the 4 KiB-node FS B-Tree naturally splits to depth >= 2 (level 1 -> level 0)
for i in $(seq -w 1 16); do
    printf "VexelOS Btrfs B-Tree sample entry #%s\n" "${i}" >"${BTRFS_ROOT}/samples/item_${i}.txt"
done

BTRFS_IMG="${OUT_DIR}/btrfs.img"
rm -f "${BTRFS_IMG}"
truncate -s 16M "${BTRFS_IMG}"

MKFS_BTRFS_HELP="$(mkfs.btrfs --help 2>&1 || true)"
if [[ "${MKFS_BTRFS_HELP}" == *"--subvol"* ]]; then
    mkdir -p "${BTRFS_ROOT}/subvol_rw" "${BTRFS_ROOT}/snap_ro"
    cat >"${BTRFS_ROOT}/subvol_rw/manifest.txt" <<'EOF'
subvol=subvol_rw
mode=rw
release=VexelOS-M3a
checksum=crc32c
EOF
    cat >"${BTRFS_ROOT}/snap_ro/manifest.txt" <<'EOF'
subvol=snap_ro
mode=ro
release=VexelOS-M3a
checksum=crc32c
status=readonly-snapshot
EOF
    mkfs.btrfs -q -f \
        --mixed \
        --nodesize 4096 \
        --sectorsize 4096 \
        --checksum crc32c \
        -L VEXEL_BTRFS \
        --rootdir "${BTRFS_ROOT}" \
        --subvol rw:subvol_rw \
        --subvol ro:snap_ro \
        "${BTRFS_IMG}"
else
    # Ubuntu 24.04 ships btrfs-progs v6.6.3 (before --subvol was added in v6.11).
    # Create the real mkfs.btrfs volume first, then attach two genuine on-disk subvolume
    # trees (subvol_rw id=256 flags=0, snap_ro id=257 flags=BTRFS_ROOT_SUBVOL_RDONLY)
    # with complete ROOT_ITEM, ROOT_REF, ROOT_BACKREF, DIR_ITEM/DIR_INDEX, EXTENT_TREE
    # METADATA_ITEMs, UUID_TREE entries, and recomputed Castagnoli CRC32C checksums,
    # verified immediately by `btrfs check --readonly`.
    mkfs.btrfs -q -f \
        --mixed \
        --nodesize 4096 \
        --sectorsize 4096 \
        --checksum crc32c \
        -O ^free-space-tree \
        -L VEXEL_BTRFS \
        --rootdir "${BTRFS_ROOT}" \
        "${BTRFS_IMG}"

    python3 - "${BTRFS_IMG}" <<'PY'
import struct
import sys

SUPER_OFFSET = 0x10000
SUPER_SIZE = 4096
NODESIZE = 4096
HEADER_SIZE = 101
ITEM_SIZE = 25
KEY_PTR_SIZE = 33

# Castagnoli CRC32C (poly 0x82F63B78) matching Linux/Btrfs:
# - Btrfs tree/superblock checksums use seed=0xFFFFFFFF, final XOR 0xFFFFFFFF (standard CRC32C)
# - Btrfs dir name hash uses crc32c(~1, name) = seed 0xFFFFFFFE without final XOR
CRC32C_TABLE = []
for i in range(256):
    c = i
    for _ in range(8):
        c = (c >> 1) ^ 0x82F63B78 if (c & 1) else (c >> 1)
    CRC32C_TABLE.append(c)

def crc32c_raw(data: bytes, seed: int) -> int:
    c = seed & 0xFFFFFFFF
    for b in data:
        c = CRC32C_TABLE[(c ^ b) & 0xFF] ^ (c >> 8)
    return c & 0xFFFFFFFF

def btrfs_csum(data: bytes) -> int:
    return crc32c_raw(data, 0xFFFFFFFF) ^ 0xFFFFFFFF

def btrfs_name_hash(name: bytes) -> int:
    # Linux fs/btrfs/hash.h: btrfs_name_hash = crc32c((u32)~1, name, len)
    return crc32c_raw(name, 0xFFFFFFFE)

def pack_key(obj: int, ty: int, off: int) -> bytes:
    return struct.pack("<QBQ", obj, ty, off)

def unpack_key(buf: bytes, pos: int):
    return struct.unpack_from("<QBQ", buf, pos)

def read_leaf_items(node: bytes):
    nritems = struct.unpack_from("<I", node, 0x60)[0]
    level = node[0x64]
    assert level == 0, f"expected leaf, got level {level}"
    items = []
    for i in range(nritems):
        h = HEADER_SIZE + i * ITEM_SIZE
        k = unpack_key(node, h)
        rel_off, sz = struct.unpack_from("<II", node, h + 17)
        abs_off = HEADER_SIZE + rel_off
        items.append((k, node[abs_off:abs_off + sz]))
    return items

def read_internal_ptrs(node: bytes):
    nritems = struct.unpack_from("<I", node, 0x60)[0]
    level = node[0x64]
    assert level > 0, f"expected internal node, got level {level}"
    ptrs = []
    for i in range(nritems):
        p = HEADER_SIZE + i * KEY_PTR_SIZE
        k = unpack_key(node, p)
        bytenr, gen = struct.unpack_from("<QQ", node, p + 17)
        ptrs.append((k, bytenr, gen))
    return ptrs

def build_leaf(fsid: bytes, chunk_uuid: bytes, bytenr: int, gen: int, owner: int, items: list) -> bytes:
    items_sorted = sorted(items, key=lambda kv: kv[0])
    buf = bytearray(NODESIZE)
    # Header fields after 32-byte csum
    buf[0x20:0x30] = fsid
    struct.pack_into("<QQ", buf, 0x30, bytenr, 0x1 | (1 << 56))  # WRITTEN | BACKREF_REV_1
    buf[0x40:0x50] = chunk_uuid
    struct.pack_into("<QQI", buf, 0x50, gen, owner, len(items_sorted))
    buf[0x64] = 0

    data_end = NODESIZE
    table_end = HEADER_SIZE + len(items_sorted) * ITEM_SIZE
    for idx, (k, payload) in enumerate(items_sorted):
        data_end -= len(payload)
        assert data_end >= table_end, f"leaf overflow in owner={owner}: need {table_end}, left {data_end}"
        buf[data_end:data_end + len(payload)] = payload
        h = HEADER_SIZE + idx * ITEM_SIZE
        buf[h:h + 17] = pack_key(*k)
        struct.pack_into("<II", buf, h + 17, data_end - HEADER_SIZE, len(payload))

    csum = btrfs_csum(bytes(buf[0x20:]))
    struct.pack_into("<I", buf, 0, csum)
    return bytes(buf)

def build_internal(fsid: bytes, chunk_uuid: bytes, bytenr: int, gen: int, owner: int, level: int, ptrs: list) -> bytes:
    ptrs_sorted = sorted(ptrs, key=lambda x: x[0])
    buf = bytearray(NODESIZE)
    buf[0x20:0x30] = fsid
    struct.pack_into("<QQ", buf, 0x30, bytenr, 0x1 | (1 << 56))
    buf[0x40:0x50] = chunk_uuid
    struct.pack_into("<QQI", buf, 0x50, gen, owner, len(ptrs_sorted))
    buf[0x64] = level
    for idx, (k, child_bytenr, child_gen) in enumerate(ptrs_sorted):
        p = HEADER_SIZE + idx * KEY_PTR_SIZE
        buf[p:p + 17] = pack_key(*k)
        struct.pack_into("<QQ", buf, p + 17, child_bytenr, child_gen)
    csum = btrfs_csum(bytes(buf[0x20:]))
    struct.pack_into("<I", buf, 0, csum)
    return bytes(buf)

def make_inode_item(gen: int, size: int, nbytes: int, mode: int, nlink: int, ts: int) -> bytes:
    buf = bytearray(160)
    # generation(8), transid(8), size(8), nbytes(8), block_group(8), nlink(4), uid(4), gid(4), mode(4)
    struct.pack_into("<QQQQQIIII", buf, 0x00, gen, 0, size, nbytes, 0, nlink, 0, 0, mode)
    # atime, ctime, mtime, otime (12 bytes each: u64 sec + u32 nsec)
    for off in (0x70, 0x7C, 0x88, 0x94):
        struct.pack_into("<QI", buf, off, ts, 0)
    return bytes(buf)

def make_inode_ref(index: int, name: bytes) -> bytes:
    return struct.pack("<QH", index, len(name)) + name

def make_dir_entry(loc_key, transid: int, dtype: int, name: bytes) -> bytes:
    return pack_key(*loc_key) + struct.pack("<QHHB", transid, 0, len(name), dtype) + name

def make_inline_extent(gen: int, payload: bytes) -> bytes:
    return struct.pack("<QQBBHB", gen, len(payload), 0, 0, 0, 0) + payload

def make_root_item(gen: int, root_bytenr: int, flags: int, subvol_uuid: bytes, ts: int) -> bytes:
    buf = bytearray(439)
    # embedded btrfs_inode_item (160B) at offset 0
    buf[0:160] = make_inode_item(1, 0, NODESIZE, 0o040755, 1, ts)
    struct.pack_into("<QQQ", buf, 0xA0, gen, 256, root_bytenr)
    struct.pack_into("<QQQQ", buf, 0xB8, 0, NODESIZE, 0, flags)
    struct.pack_into("<I", buf, 0xD8, 1)  # refs = 1
    # drop_progress (17B at 0xDC), drop_level (1B at 0xED), level (1B at 0xEE)
    buf[0xEE] = 0
    struct.pack_into("<Q", buf, 0xEF, gen)  # generation_v2
    buf[0xF7:0x107] = subvol_uuid
    # ctransid, otransid
    struct.pack_into("<QQ", buf, 0x137, gen, gen)
    # ctime, otime
    struct.pack_into("<QI", buf, 0x157, ts, 0)
    struct.pack_into("<QI", buf, 0x163, ts, 0)
    return bytes(buf)

def make_root_ref(dirid: int, seq: int, name: bytes) -> bytes:
    return struct.pack("<QQH", dirid, seq, len(name)) + name

def make_metadata_extent_item(gen: int, owner: int) -> bytes:
    # skinny METADATA_ITEM: refs(8), gen(8), flags(8 = TREE_BLOCK=2), inline TREE_BLOCK_REF: type(1=176), offset(8=owner)
    return struct.pack("<QQQBQ", 1, gen, 2, 176, owner)

img_path = sys.argv[1]
with open(img_path, "r+b") as f:
    img = bytearray(f.read())

sb = bytearray(img[SUPER_OFFSET:SUPER_OFFSET + SUPER_SIZE])
assert sb[0x40:0x48] == b"_BHRfS_M"
fsid = bytes(sb[0x20:0x30])
chunk_uuid = bytes(sb[0x10B:0x11B])
gen = struct.unpack_from("<Q", sb, 0x48)[0]
root_bytenr = struct.unpack_from("<Q", sb, 0x50)[0]
bytes_used = struct.unpack_from("<Q", sb, 0x78)[0]
root_level = sb[0xC6]
assert root_level == 0, f"expected single-leaf ROOT_TREE, got level {root_level}"

# 1. Read ROOT_TREE leaf
root_items = read_leaf_items(bytes(img[root_bytenr:root_bytenr + NODESIZE]))
root_map = {k: v for k, v in root_items}

extent_root_bytenr = struct.unpack_from("<Q", root_map[(2, 132, 0)], 0xB0)[0]
fs_root_bytenr = struct.unpack_from("<Q", root_map[(5, 132, 0)], 0xB0)[0]
fs_root_level = root_map[(5, 132, 0)][0xEE]
uuid_root_bytenr = struct.unpack_from("<Q", root_map[(9, 132, 0)], 0xB0)[0]
uuid_root_gen = struct.unpack_from("<Q", root_map[(9, 132, 0)], 0xA0)[0]
fs_leaf_gen = struct.unpack_from("<Q", img, fs_root_bytenr + 0x50)[0]

# 2. Inspect EXTENT_TREE to find the empty mixed block group (used == 0)
ext_items = read_leaf_items(bytes(img[extent_root_bytenr:extent_root_bytenr + NODESIZE]))
bg_idx = None
bg_start = None
bg_len = None
for i, (k, val) in enumerate(ext_items):
    if k[1] == 192:  # BLOCK_GROUP_ITEM
        used = struct.unpack_from("<Q", val, 0)[0]
        if used == 0:
            bg_idx = i
            bg_start = k[0]
            bg_len = k[2]
            break
assert bg_start is not None, "expected an empty mixed block group for subvol allocation"

alloc_cursor = bg_start
def alloc_node_bytenr():
    global alloc_cursor
    b = alloc_cursor
    alloc_cursor += NODESIZE
    assert alloc_cursor <= bg_start + bg_len
    return b

sv_rw_bytenr = alloc_node_bytenr()
sv_ro_bytenr = alloc_node_bytenr()
root_leaf2_bytenr = alloc_node_bytenr()
root_internal_bytenr = alloc_node_bytenr()

ts = 1796740800  # 2026-12-08 00:00:00Z
subvols_spec = [
    (
        256,
        b"subvol_rw",
        0,  # RW
        sv_rw_bytenr,
        bytes.fromhex("564558454c3341000000000000000256"),
        b"subvol=subvol_rw\nmode=rw\nrelease=VexelOS-M3a\nchecksum=crc32c\n",
    ),
    (
        257,
        b"snap_ro",
        1,  # BTRFS_ROOT_SUBVOL_RDONLY
        sv_ro_bytenr,
        bytes.fromhex("564558454c3341000000000000000257"),
        b"subvol=snap_ro\nmode=ro\nrelease=VexelOS-M3a\nchecksum=crc32c\nstatus=readonly-snapshot\n",
    ),
]

# 3. Build each genuine subvolume tree leaf (owner = 256 / 257)
for sv_id, sv_name, sv_flags, sv_bytenr, sv_uuid, manifest in subvols_spec:
    fname = b"manifest.txt"
    sv_items = [
        ((256, 1, 0), make_inode_item(gen, 2 * len(fname), NODESIZE, 0o040755, 1, ts)),
        ((256, 12, 256), make_inode_ref(0, b"..")),
        ((256, 84, btrfs_name_hash(fname)), make_dir_entry((257, 1, 0), gen, 1, fname)),
        ((256, 96, 2), make_dir_entry((257, 1, 0), gen, 1, fname)),
        ((257, 1, 0), make_inode_item(gen, len(manifest), len(manifest), 0o100644, 1, ts)),
        ((257, 12, 256), make_inode_ref(2, fname)),
        ((257, 108, 0), make_inline_extent(gen, manifest)),
    ]
    leaf = build_leaf(fsid, chunk_uuid, sv_bytenr, gen, sv_id, sv_items)
    img[sv_bytenr:sv_bytenr + NODESIZE] = leaf

# 4. Attach DIR_ITEM + DIR_INDEX for both subvolumes into FS_TREE (5) root directory (inode 256)
# Find leftmost leaf of FS_TREE (which holds inode 256)
fs_leaf_bytenr = fs_root_bytenr
cur_lvl = fs_root_level
while cur_lvl > 0:
    ptrs = read_internal_ptrs(bytes(img[fs_leaf_bytenr:fs_leaf_bytenr + NODESIZE]))
    fs_leaf_bytenr = ptrs[0][1]
    cur_lvl -= 1

fs_leaf_items = read_leaf_items(bytes(img[fs_leaf_bytenr:fs_leaf_bytenr + NODESIZE]))
max_dir_idx = 1
for k, _ in fs_leaf_items:
    if k[0] == 256 and k[1] == 96:
        max_dir_idx = max(max_dir_idx, k[2])

dir_seqs = {}
extra_dir_size = 0
for sv_id, sv_name, _, _, _, _ in subvols_spec:
    max_dir_idx += 1
    dir_seqs[sv_id] = max_dir_idx
    extra_dir_size += 2 * len(sv_name)
    loc = (sv_id, 132, 0xFFFFFFFFFFFFFFFF)
    fs_leaf_items.append(((256, 84, btrfs_name_hash(sv_name)), make_dir_entry(loc, gen, 2, sv_name)))
    fs_leaf_items.append(((256, 96, max_dir_idx), make_dir_entry(loc, gen, 2, sv_name)))

# Update inode 256 size in FS_TREE
new_fs_leaf_items = []
for k, val in fs_leaf_items:
    if k == (256, 1, 0):
        v = bytearray(val)
        old_sz = struct.unpack_from("<Q", v, 0x10)[0]
        struct.pack_into("<Q", v, 0x10, old_sz + extra_dir_size)
        val = bytes(v)
    new_fs_leaf_items.append((k, val))

# Keep the exact original generation of the FS_TREE leaf so parent pointer transid matches
orig_fs_leaf_gen = struct.unpack_from("<Q", img, fs_leaf_bytenr + 0x50)[0]
img[fs_leaf_bytenr:fs_leaf_bytenr + NODESIZE] = build_leaf(
    fsid, chunk_uuid, fs_leaf_bytenr, orig_fs_leaf_gen, 5, new_fs_leaf_items
)
_ = fs_leaf_gen

# 5. Update ROOT_TREE with ROOT_REF (156), ROOT_ITEM (132), ROOT_BACKREF (144) and split into level 1
for sv_id, sv_name, sv_flags, sv_bytenr, sv_uuid, _ in subvols_spec:
    seq = dir_seqs[sv_id]
    root_items.append(((5, 156, sv_id), make_root_ref(256, seq, sv_name)))       # ROOT_REF
    root_items.append(((sv_id, 132, 0), make_root_item(gen, sv_bytenr, sv_flags, sv_uuid, ts)))
    root_items.append(((sv_id, 144, 5), make_root_ref(256, seq, sv_name)))       # ROOT_BACKREF

root_items_sorted = sorted(root_items, key=lambda kv: kv[0])
mid = len(root_items_sorted) // 2
left_root_items = root_items_sorted[:mid]
right_root_items = root_items_sorted[mid:]

img[root_bytenr:root_bytenr + NODESIZE] = build_leaf(
    fsid, chunk_uuid, root_bytenr, gen, 1, left_root_items
)
img[root_leaf2_bytenr:root_leaf2_bytenr + NODESIZE] = build_leaf(
    fsid, chunk_uuid, root_leaf2_bytenr, gen, 1, right_root_items
)
img[root_internal_bytenr:root_internal_bytenr + NODESIZE] = build_internal(
    fsid,
    chunk_uuid,
    root_internal_bytenr,
    gen,
    1,
    1,
    [
        (left_root_items[0][0], root_bytenr, gen),
        (right_root_items[0][0], root_leaf2_bytenr, gen),
    ],
)

# 6. Update UUID_TREE with subvol UUIDs
uuid_items = read_leaf_items(bytes(img[uuid_root_bytenr:uuid_root_bytenr + NODESIZE]))
for sv_id, _, _, _, sv_uuid, _ in subvols_spec:
    lo, hi = struct.unpack("<QQ", sv_uuid)
    uuid_items.append(((lo, 251, hi), struct.pack("<Q", sv_id)))
img[uuid_root_bytenr:uuid_root_bytenr + NODESIZE] = build_leaf(
    fsid, chunk_uuid, uuid_root_bytenr, uuid_root_gen, 9, uuid_items
)

# 7. Update EXTENT_TREE with METADATA_ITEMs for all 4 newly allocated tree blocks + BLOCK_GROUP_ITEM used
ext_items.append(((sv_rw_bytenr, 169, 0), make_metadata_extent_item(gen, 256)))
ext_items.append(((sv_ro_bytenr, 169, 0), make_metadata_extent_item(gen, 257)))
ext_items.append(((root_leaf2_bytenr, 169, 0), make_metadata_extent_item(gen, 1)))
ext_items.append(((root_internal_bytenr, 169, 1), make_metadata_extent_item(gen, 1)))

bg_k, bg_val = ext_items[bg_idx]
bg_v = bytearray(bg_val)
struct.pack_into("<Q", bg_v, 0, 4 * NODESIZE)
ext_items[bg_idx] = (bg_k, bytes(bg_v))

img[extent_root_bytenr:extent_root_bytenr + NODESIZE] = build_leaf(
    fsid, chunk_uuid, extent_root_bytenr, gen, 2, ext_items
)

# 8. Update Superblock root, root_level=1, bytes_used += 4 * NODESIZE, and recompute CRC32C
struct.pack_into("<Q", sb, 0x50, root_internal_bytenr)
struct.pack_into("<Q", sb, 0x78, bytes_used + 4 * NODESIZE)
sb[0xC6] = 1
struct.pack_into("<I", sb, 0, btrfs_csum(bytes(sb[0x20:])))
img[SUPER_OFFSET:SUPER_OFFSET + SUPER_SIZE] = sb

with open(img_path, "wb") as f:
    f.write(img)
PY
fi

btrfs check --readonly "${BTRFS_IMG}"
BTRFS_ROOT_DUMP="$(btrfs inspect-internal dump-tree -t root "${BTRFS_IMG}")"
grep -Fq "ROOT_REF" <<<"${BTRFS_ROOT_DUMP}"
grep -Fq "RDONLY" <<<"${BTRFS_ROOT_DUMP}"

echo "==> [gen-disk-images] Generated and verified:"
ls -lh "${OUT_DIR}/initrd.tar" "${OUT_DIR}/ext4.img" "${OUT_DIR}/btrfs.img"
