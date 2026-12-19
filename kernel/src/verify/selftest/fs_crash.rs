//! M3a 存储/VFS/PageCache/ext4/Btrfs、M11 AHCI DMA + e1000 IRQ 与 M14 文件映射/掉电故障注入自检。

use alloc::format;

use crate::kprintln;
use crate::mm::buddy;
use crate::mm::slub;
use crate::sched;

// ============================================================================
// M3a 存储、统一 VFS、页缓存（LRU/Clock）、/proc、ext4 (JBD2) 与 Btrfs 自检套件
// 严格门控于 `#[cfg(feature = "qemu-test")]`，生产启动绝不修改任意真实磁盘或断言测试样本文件
// ============================================================================

/// M3a-1. 验证统一 VFS 挂载表、逐分量目录校验、`resolve_from` 隔离根、USTAR InitRD、流式 4K 读与全部 6 个 `/proc` 文件。
#[cfg(feature = "qemu-test")]
pub fn test_vfs_initrd_and_procfs() {
    use crate::fs::initrd::InitrdFs;
    use crate::fs::vfs;

    // 1. 路径规范化与逐分量中间目录校验
    assert_eq!(vfs::normalize_path("/proc/../etc/./hostname").unwrap(), "/etc/hostname");
    assert_eq!(vfs::normalize_path("///mnt//ext4/../btrfs/").unwrap(), "/mnt/btrfs");
    assert_eq!(
        vfs::stat("/etc/hostname/../README.txt"),
        Err(vfs::VfsError::NotDir),
        "crossing regular file via '..' must fail with NotDir"
    );
    assert_eq!(
        vfs::stat("/no_such_dir/../README.txt"),
        Err(vfs::VfsError::NotFound),
        "crossing nonexistent dir via '..' must fail with NotFound"
    );
    assert_eq!(
        vfs::unlink("/mnt/ext4/."),
        Err(vfs::VfsError::InvalidPath),
        "unlink '.' must be rejected"
    );
    assert_eq!(
        vfs::unlink("/mnt/ext4/.."),
        Err(vfs::VfsError::InvalidPath),
        "unlink '..' must be rejected"
    );
    // 显式受限根解析（M3b 隔离命名空间就绪）
    let confined = vfs::resolve_from("/etc", "/../../hostname").expect("confined resolve_from");
    assert_eq!(confined.abs_path, "/etc/hostname");

    // 2. InitRD USTAR 安全校验（拒绝非法八进制与 `..` 路径穿越）
    let mut bad_tar = alloc::vec![0u8; 1024];
    bad_tar[0..10].copy_from_slice(b"../evil.tx");
    bad_tar[100..108].copy_from_slice(b"0000644\0");
    bad_tar[124..136].copy_from_slice(b"00000000000\0");
    bad_tar[156] = b'0';
    bad_tar[257..263].copy_from_slice(b"ustar\0");
    let mut csum = 0u64;
    for (i, &b) in bad_tar[..512].iter().enumerate() {
        csum += if (148..156).contains(&i) { b' ' as u64 } else { b as u64 };
    }
    let csum_str = format!("{:06o}\0 ", csum);
    bad_tar[148..156].copy_from_slice(&csum_str.as_bytes()[..8]);
    let leaked_bad: &'static [u8] = alloc::boxed::Box::leak(bad_tar.into_boxed_slice());
    assert!(
        InitrdFs::from_tar(leaked_bad).is_err(),
        "InitRD parser must reject '..' path traversal"
    );

    // 3. InitRD USTAR 正常文件与 /bin/ 占位校验
    let readme = vfs::read_to_vec("/README.txt").expect("read /README.txt from InitRD");
    let readme_str = core::str::from_utf8(&readme).expect("InitRD README UTF-8");
    assert!(readme_str.contains("VexelOS v0.7.0"), "unexpected InitRD README content");

    let host = vfs::read_to_vec("/proc/../etc/./hostname").expect("read /etc/hostname via normalized path");
    assert_eq!(core::str::from_utf8(&host).unwrap().trim(), "vexel-os");

    let bin_meta = vfs::stat("/bin").expect("stat /bin");
    assert_eq!(bin_meta.file_type, vfs::FileType::Dir);

    // 4. /proc 全部 6 个动态内核遥测文件校验
    let proc_files = [
        ("/proc/meminfo", "MemTotal:"),
        ("/proc/buddyinfo", "Node 0, zone"),
        ("/proc/slabinfo", "slabinfo - version"),
        ("/proc/schedstat", "policy "),
        ("/proc/mounts", "/mnt/ext4"),
        ("/proc/cacheinfo", "Policy:"),
    ];
    for &(path, needle) in &proc_files {
        let data = vfs::read_to_vec(path).unwrap_or_else(|e| panic!("read {} failed: {}", path, e));
        let text = core::str::from_utf8(&data).expect("procfs UTF-8");
        assert!(
            text.contains(needle),
            "{} missing expected token '{}'",
            path,
            needle
        );
    }

    let root_entries = vfs::readdir("/").expect("readdir /");
    assert!(root_entries.iter().any(|e| e.name == "proc"));
    assert!(root_entries.iter().any(|e| e.name == "mnt"));

    // 5. 校验 statfs 与固定 4 KiB 流式分块读（匹配 Shell 流式 cat）
    let sfs_root = vfs::statfs("/").expect("statfs /");
    assert_eq!(sfs_root.fs_type, "initrd");
    let mut chunk_buf = alloc::vec![0u8; 4096];
    let mut off = 0u64;
    let mut chunks = 0usize;
    let mut total_streamed = 0usize;
    loop {
        let n = vfs::read_at("/mnt/ext4/docs/extent-test.txt", off, &mut chunk_buf)
            .expect("streaming read_at extent-test.txt");
        if n == 0 {
            break;
        }
        chunks += 1;
        total_streamed += n;
        off += n as u64;
    }
    let exp_meta = vfs::stat("/mnt/ext4/docs/extent-test.txt").expect("stat extent-test.txt");
    assert_eq!(total_streamed as u64, exp_meta.size);
    assert!(chunks >= 4, "streaming cat must iterate multiple 4 KiB chunks");

    kprintln!(
        "\x1b[32m[PASS]\x1b[0m VFS + InitRD + /proc: USTAR root ({} entries), confined resolve, streaming cat ({}x4K={}B) & 6 /proc files verified",
        root_entries.len(),
        chunks,
        total_streamed
    );
}

/// M3a-2. 验证 Buddy 页帧后备的页缓存 LRU vs Clock 热切换、淘汰与零页帧泄漏。
#[cfg(feature = "qemu-test")]
pub fn test_page_cache_lru_clock() {
    use crate::fs::page_cache::{self, CachePolicy};

    let buddy_before = buddy::stats().free_frames;
    let res = page_cache::benchmark_lru_vs_clock().expect("page cache benchmark");
    assert!(res.lru_hits > 0 && res.clock_hits > 0, "Page cache must record hits");
    assert!(
        res.lru_evictions > 0 && res.clock_evictions > 0,
        "Page cache benchmark must exercise evictions"
    );

    // 校验热切换接口
    let orig = page_cache::current_policy();
    page_cache::set_policy(CachePolicy::Clock);
    assert_eq!(page_cache::current_policy(), CachePolicy::Clock);
    page_cache::set_policy(CachePolicy::Lru);
    assert_eq!(page_cache::current_policy(), CachePolicy::Lru);
    page_cache::set_policy(orig);

    let buddy_after = buddy::stats().free_frames;
    assert!(
        buddy_after >= buddy_before,
        "Page cache benchmark leaked Buddy frames (before={}, after={})",
        buddy_before,
        buddy_after
    );

    kprintln!(
        "\x1b[32m[PASS]\x1b[0m Page Cache (LRU vs Clock): cap={}p, LRU hits={}/{}, Clock hits={}/{}, evicts={}/{}",
        res.cache_pages,
        res.lru_hits,
        res.total_ops,
        res.clock_hits,
        res.total_ops,
        res.lru_evictions,
        res.clock_evictions
    );
}

/// M3a-3. 验证标准 `ext4` 读写、未写入区间、满叶内部空洞分裂、原地截断、偏移边界与 JBD2 WAL/崩溃恢复。
#[cfg(feature = "qemu-test")]
pub fn test_ext4_rw_extents_and_jbd2() {
    use crate::fs;
    use crate::fs::vfs;

    let ext4 = fs::mounted_ext4().expect("ext4 must be mounted at /mnt/ext4");

    // 1. 读取 mkfs.ext4 预置单块与多块文件
    let welcome = vfs::read_to_vec("/mnt/ext4/welcome.txt").expect("read ext4 welcome.txt");
    assert!(
        core::str::from_utf8(&welcome)
            .unwrap()
            .contains("VexelOS standard Linux ext4")
    );
    let big = vfs::read_to_vec("/mnt/ext4/docs/extent-test.txt").expect("read ext4 extent-test.txt");
    assert!(big.len() > 16 * 1024, "extent-test.txt must span multiple 4 KiB blocks");
    assert!(core::str::from_utf8(&big).unwrap().contains("VEXEL-EXT4-BLOCK-LINE-0299"));

    // 2. 创建目录与文件、验证写入/读回、越界偏移拒绝、原地截断与删除
    let base = "/mnt/ext4/m3a_smoke";
    if vfs::stat(base).is_err() {
        vfs::mkdir(base, 0o755).expect("mkdir /mnt/ext4/m3a_smoke");
    }

    let note_path = "/mnt/ext4/m3a_smoke/verified.txt";
    let payload = b"VexelOS M3a ext4 RW + Extent Tree + JBD2 verified payload!\n";
    vfs::write_all(note_path, payload).expect("write verified.txt");
    let back = vfs::read_to_vec(note_path).expect("read back verified.txt");
    assert_eq!(back.as_slice(), payload, "ext4 readback mismatch");

    // 拒绝超出 u32::MAX 逻辑块的可表示写偏移
    assert_eq!(
        vfs::write_at(note_path, ((u32::MAX as u64) + 1) * 4096, b"OOB"),
        Err(vfs::VfsError::Unsupported),
        "ext4 must reject unrepresentable write offset > u32::MAX blocks"
    );

    // 临时文件原地截断（多块缩减验证空闲块真实归还）与空目录删除测试
    let tmp_dir = "/mnt/ext4/m3a_smoke/tmp_dir";
    let tmp_file = "/mnt/ext4/m3a_smoke/tmp_dir/ephemeral.txt";
    if vfs::stat(tmp_dir).is_err() {
        vfs::mkdir(tmp_dir, 0o755).expect("mkdir tmp_dir");
    }
    let multi_payload = alloc::vec![0x5Au8; 20 * 1024]; // 5 blocks
    vfs::write_all(tmp_file, &multi_payload).expect("write multi-block tmp_file");
    let free_before_trunc = vfs::statfs("/mnt/ext4").expect("statfs ext4").free_blocks;
    vfs::truncate(tmp_file, 6000).expect("in-place truncate tmp_file to 6000B (2 blocks)");
    let free_after_trunc = vfs::statfs("/mnt/ext4").expect("statfs ext4").free_blocks;
    assert_eq!(
        free_after_trunc,
        free_before_trunc + 3,
        "in-place truncate must free exactly 3 trailing blocks"
    );
    let trunc_back = vfs::read_to_vec(tmp_file).expect("read truncated tmp_file");
    assert_eq!(trunc_back.len(), 6000);
    assert!(trunc_back.iter().all(|&b| b == 0x5A));
    assert_eq!(vfs::unlink(tmp_dir), Err(vfs::VfsError::NotEmpty));
    vfs::unlink(tmp_file).expect("unlink tmp_file");
    vfs::unlink(tmp_dir).expect("rmdir tmp_dir");

    // 3. 交替写入两个文件各 6 个 4 KiB 块触发 depth 0 -> depth 1 树分裂
    let frag_a = "/mnt/ext4/m3a_smoke/extent_depth1_a.bin";
    let frag_b = "/mnt/ext4/m3a_smoke/extent_depth1_b.bin";
    let _ = vfs::unlink(frag_a);
    let _ = vfs::unlink(frag_b);
    vfs::create(frag_a, 0o644).expect("create frag_a");
    vfs::create(frag_b, 0o644).expect("create frag_b");

    let mut blk_a = alloc::vec![0u8; 4096];
    let mut blk_b = alloc::vec![0u8; 4096];
    for idx in 0u64..6 {
        blk_a.fill(0xA0u8.wrapping_add(idx as u8));
        blk_b.fill(0xB0u8.wrapping_add(idx as u8));
        vfs::write_at(frag_a, idx * 4096, &blk_a).expect("write interleaved frag_a");
        vfs::write_at(frag_b, idx * 4096, &blk_b).expect("write interleaved frag_b");
    }
    let read_a = vfs::read_to_vec(frag_a).expect("read back frag_a");
    let read_b = vfs::read_to_vec(frag_b).expect("read back frag_b");
    assert_eq!(read_a.len(), 6 * 4096);
    assert_eq!(read_b.len(), 6 * 4096);
    for idx in 0usize..6 {
        assert_eq!(read_a[idx * 4096], 0xA0u8.wrapping_add(idx as u8));
        assert_eq!(read_a[idx * 4096 + 4095], 0xA0u8.wrapping_add(idx as u8));
        assert_eq!(read_b[idx * 4096], 0xB0u8.wrapping_add(idx as u8));
        assert_eq!(read_b[idx * 4096 + 4095], 0xB0u8.wrapping_add(idx as u8));
    }

    // 4. 未写入区间（ee_len > 32768）零读 + 局部写转已初始化校验（绝不泄露旧磁盘 0xCC 毒字节）
    let unw_path = "/mnt/ext4/m3a_smoke/unwritten.bin";
    let _ = vfs::unlink(unw_path);
    vfs::create(unw_path, 0o644).expect("create unwritten.bin");
    ext4.debug_attach_unwritten_extent("m3a_smoke/unwritten.bin", 0, 3, 0xCC)
        .expect("attach 3-block unwritten extent");
    let mut ubuf = alloc::vec![0xFFu8; 3 * 4096];
    let n_unw = vfs::read_at(unw_path, 0, &mut ubuf).expect("read unwritten extent");
    assert_eq!(n_unw, 3 * 4096);
    assert!(
        ubuf.iter().all(|&b| b == 0),
        "unwritten extent read leaked stale non-zero disk bytes!"
    );
    let marker = b"VEXEL-UNWRITTEN-CONVERTED";
    vfs::write_at(unw_path, 4096 + 128, marker).expect("partial write into unwritten extent");
    let n_after = vfs::read_at(unw_path, 0, &mut ubuf).expect("read converted unwritten extent");
    assert_eq!(n_after, 3 * 4096);
    assert!(ubuf[..4096 + 128].iter().all(|&b| b == 0), "prefix around partial write must stay zero");
    assert_eq!(&ubuf[4096 + 128..4096 + 128 + marker.len()], marker);
    assert!(
        ubuf[4096 + 128 + marker.len()..].iter().all(|&b| b == 0),
        "suffix around partial write & trailing unwritten block must stay zero"
    );

    // 5. 满叶（340 条）内部逻辑空洞对称分裂测试：稀疏写入偶数逻辑块 0,2,...,678 填满单个外部叶子，
    //    随后在内部空洞 lblk=171 写入触发对称分裂，校验分裂前后全部 341 块精确可读！
    let split_path = "/mnt/ext4/m3a_smoke/interior_split.bin";
    let _ = vfs::unlink(split_path);
    vfs::create(split_path, 0o644).expect("create interior_split.bin");
    let mut sig_buf = alloc::vec![0u8; 4096];
    for i in 0u32..340 {
        let lblk = i * 2;
        let tag = 0x5150_0000_0000_0000u64 | (lblk as u64);
        sig_buf[..8].copy_from_slice(&tag.to_le_bytes());
        vfs::write_at(split_path, (lblk as u64) * 4096, &sig_buf[..8])
            .expect("populate 340-entry extent leaf");
    }
    // 写入内部逻辑空洞 171 -> 强制 340 项满叶对称分裂为两颗键域不交的叶子
    let mid_lblk: u32 = 171;
    let mid_tag = 0x5150_0000_0000_0000u64 | (mid_lblk as u64);
    vfs::write_at(split_path, (mid_lblk as u64) * 4096, &mid_tag.to_le_bytes())
        .expect("interior hole write triggering full-leaf split");

    let mut check8 = [0u8; 8];
    for i in 0u32..340 {
        let lblk = i * 2;
        let expected = 0x5150_0000_0000_0000u64 | (lblk as u64);
        let n = vfs::read_at(split_path, (lblk as u64) * 4096, &mut check8)
            .expect("read split leaf block");
        assert_eq!(n, 8);
        assert_eq!(
            u64::from_le_bytes(check8),
            expected,
            "interior full-leaf split lost or corrupted logical block {}",
            lblk
        );
    }
    let n_mid = vfs::read_at(split_path, (mid_lblk as u64) * 4096, &mut check8)
        .expect("read interior hole block 171");
    assert_eq!(n_mid, 8);
    assert_eq!(u64::from_le_bytes(check8), mid_tag);
    let n_hole = vfs::read_at(split_path, 173u64 * 4096, &mut check8)
        .expect("read untouched hole 173");
    assert_eq!(n_hole, 8);
    assert_eq!(check8, [0u8; 8]);

    // 刷盘同步（含严格 JBD2 WAL 提交），供 QEMU 退出后 e2fsck -fn 零错误检验
    vfs::sync_all().expect("vfs::sync_all");

    kprintln!(
        "\x1b[32m[PASS]\x1b[0m ext4 RW + Extent Tree: create/mkdir/write/in-place-truncate/unlink + unwritten-zero + 340->341 interior leaf split ok"
    );

    // 6. JBD2 崩溃恢复测试（隔离叠加层：已提交重放 vs 未提交撕裂回滚）
    let jrep = ext4.run_journal_recovery_demo().expect("JBD2 recovery demo");
    assert_eq!(jrep.replayed_txns, 1, "expected 1 committed JBD2 txn replayed");
    assert_eq!(jrep.replayed_blocks, 1, "expected 1 committed JBD2 block replayed");
    assert_eq!(jrep.ignored_uncommitted, 1, "expected 1 torn JBD2 txn ignored");
    assert!(jrep.committed_data_verified, "committed JBD2 data must match after replay");
    assert!(jrep.torn_data_rolled_back, "uncommitted JBD2 data must stay rolled back");
    assert!(jrep.journal_clean_after, "JBD2 journal s_start must be 0 after recovery");

    kprintln!(
        "\x1b[32m[PASS]\x1b[0m ext4 JBD2 Recovery: replayed={} txn ({} blk), torn_ignored={}, clean=true",
        jrep.replayed_txns,
        jrep.replayed_blocks,
        jrep.ignored_uncommitted
    );

    // 7. 验证 RAII Ext4TxGuard 早退零 wal_pinned 泄漏、free_block 清脏与 Checkpoint I/O 失败冻结只读
    crate::fs::ext4::verify_tx_guard_and_checkpoint_safety(&ext4)
        .expect("ext4 TxGuard & Checkpoint fail-safe verification failed");
    kprintln!(
        "\x1b[32m[PASS]\x1b[0m ext4 TxGuard & Checkpoint Safety: abort_unpin=0, free_block_clean=ok, ckp_fail_ro=true"
    );
}

/// M3a-4. 验证原生只读 Linux `Btrfs` 超级块、多级 B-Tree CRC32C、真实 `ROOT_REF` 子卷（RW/RO 标志解码）与只读保护。
#[cfg(feature = "qemu-test")]
pub fn test_btrfs_crc32c_and_btree() {
    use crate::fs;
    use crate::fs::vfs;

    let btrfs = fs::mounted_btrfs().expect("btrfs must be mounted at /mnt/btrfs");
    let info = btrfs.volume_info();
    assert!(info.sb_crc_ok, "Btrfs superblock CRC32C must verify");
    assert!(info.chunk_count >= 1, "Btrfs chunk mappings must be non-empty");

    // 1. 验证真实子卷枚举（严格排除全部内部元数据树，含 DATA_RELOC_TREE，并如实解码 RW 与 RDONLY 标志）
    let subvols = btrfs.subvols();
    assert_eq!(
        subvols.len(),
        3,
        "expected exactly 3 genuine subvolumes (FS_TREE + subvol_rw + snap_ro)"
    );
    assert!(
        subvols
            .iter()
            .all(|s| s.tree_id == 5 || (256..=(u64::MAX - 255)).contains(&s.tree_id)),
        "btrfs subvols() must exclude internal metadata trees"
    );
    let sv_rw = subvols
        .iter()
        .find(|s| s.name == "subvol_rw")
        .expect("genuine ROOT_REF subvolume 'subvol_rw' missing");
    assert!(sv_rw.has_root_ref && !sv_rw.read_only, "subvol_rw must have ROOT_REF and flags=RW");
    let sv_ro = subvols
        .iter()
        .find(|s| s.name == "snap_ro")
        .expect("genuine ROOT_REF subvolume 'snap_ro' missing");
    assert!(sv_ro.has_root_ref && sv_ro.read_only, "snap_ro must have ROOT_REF and flags=RDONLY");

    // 2. 跨真实子卷边界读取并深度剖析
    let rw_manifest = vfs::read_to_vec("/mnt/btrfs/subvol_rw/manifest.txt")
        .expect("read btrfs subvol_rw/manifest.txt");
    assert!(core::str::from_utf8(&rw_manifest).unwrap().contains("subvol=subvol_rw"));
    let ro_manifest = vfs::read_to_vec("/mnt/btrfs/snap_ro/manifest.txt")
        .expect("read btrfs snap_ro/manifest.txt");
    assert!(core::str::from_utf8(&ro_manifest).unwrap().contains("subvol=snap_ro"));
    let rep_sv = btrfs
        .inspect_path("snap_ro/manifest.txt")
        .expect("inspect btrfs snap_ro/manifest.txt");
    assert_eq!(rep_sv.tree_id, sv_ro.tree_id);
    assert!(rep_sv.visited_nodes.iter().all(|n| n.crc_ok));

    // 3. 内联 Extent 文件读取与结构检查
    let readme = vfs::read_to_vec("/mnt/btrfs/README.txt").expect("read btrfs README.txt");
    assert!(
        core::str::from_utf8(&readme)
            .unwrap()
            .contains("VexelOS Native Btrfs")
    );
    let rep_inline = btrfs.inspect_path("README.txt").expect("inspect btrfs README.txt");
    assert!(rep_inline.visited_nodes.iter().all(|n| n.crc_ok));
    assert!(!rep_inline.extents.is_empty());

    // 4. 常规多块 Extent 文件读取与多级 B-Tree 轨迹校验
    let large = vfs::read_to_vec("/mnt/btrfs/docs/large-extent.txt")
        .expect("read btrfs docs/large-extent.txt");
    assert!(large.len() > 10 * 1024, "btrfs large-extent.txt must span multiple blocks");
    assert!(
        core::str::from_utf8(&large)
            .unwrap()
            .contains("VEXEL-BTRFS-REG-EXTENT-0199")
    );
    let rep_reg = btrfs
        .inspect_path("docs/large-extent.txt")
        .expect("inspect btrfs docs/large-extent.txt");
    assert!(
        rep_reg.extents.iter().any(|e| !e.inline && !e.sparse && e.physical > 0),
        "expected regular physical extent mapping on large-extent.txt"
    );
    assert!(
        rep_reg.visited_nodes.iter().all(|n| n.crc_ok),
        "all visited B-Tree nodes must pass CRC32C"
    );

    // 5. 验证深层样本目录与只读保护
    let s16 = vfs::read_to_vec("/mnt/btrfs/samples/item_16.txt").expect("read btrfs item_16.txt");
    assert!(core::str::from_utf8(&s16).unwrap().contains("#16"));
    assert_eq!(
        vfs::create("/mnt/btrfs/forbidden.txt", 0o644),
        Err(vfs::VfsError::ReadOnly)
    );

    let after = btrfs.volume_info();
    let root_ref_cnt = subvols.iter().filter(|s| s.has_root_ref).count();
    kprintln!(
        "\x1b[32m[PASS]\x1b[0m Btrfs CRC32C + B-Tree: sb_crc={:#010x} OK, depth={}, nodes_verified={}, chunks={}, subvols={} (root_refs={}, rw+ro verified)",
        after.sb_crc32c,
        rep_reg.btree_depth,
        after.verified_nodes,
        after.chunk_count,
        after.subvol_count,
        root_ref_cnt
    );
}

/// 仅限 `qemu-test`：在多任务 TID 1 中执行 M3a 存储与文件系统全栈自检套件。
#[cfg(feature = "qemu-test")]
pub fn run_all_m3a_selftests(_strict_smoke: bool) {
    kprintln!("\x1b[1;36m--- VexelOS M3a Storage, VFS, Page Cache, ext4 & Btrfs Self-Tests ---\x1b[0m");
    test_vfs_initrd_and_procfs();
    test_page_cache_lru_clock();
    test_ext4_rw_extents_and_jbd2();
    test_btrfs_crc32c_and_btree();
}


/// M11 真实 DMA 与硬件中断驱动 I/O 自检（PCI AHCI SATA DMA + Intel `e1000` MSI/IOAPIC IRQ + 零泄漏校验）。
#[cfg(feature = "qemu-test")]
#[inline(never)]
pub fn test_m11_ahci_dma_and_e1000_irq() {
    use crate::arch::apic;
    use crate::drivers::{ahci, block, e1000};
    use crate::fs;

    sched::reap_exited();
    buddy::drain_deferred_refcount_releases();
    let b_before = buddy::stats();
    let s_before = slub::snapshot();

    let storage = match fs::ext4_source_kind() {
        "limine-ramdisk" => "ramdisk",
        other => other,
    };

    // 1. 当探测到 AHCI SATA DMA 磁盘时，断言真实 DMA 读写、硬件中断触发与顺序读取 ext4 超级块魔数 (0xEF53)
    if ahci::is_present() {
        assert!(ahci::disk_count() > 0, "M11 AHCI present must have >= 1 SATA disk");
        assert!(
            ahci::dma_reads() > 0,
            "M11 AHCI dma_reads must be > 0 (got {})",
            ahci::dma_reads()
        );
        assert!(
            ahci::dma_writes() > 0,
            "M11 AHCI dma_writes must be > 0 (got {})",
            ahci::dma_writes()
        );
        if apic::is_enabled() {
            assert!(
                ahci::irq_count() > 0,
                "M11 AHCI hardware interrupts must have fired (got 0, mode={})",
                ahci::irq_mode_label()
            );
        }

        // 顺序 32 KiB DMA 读取完整性验证：前 64 扇区包含 ext4 超级块（偏移 1024 + 56 = 0xEF53）
        let (_dev_id, dev, kind) =
            block::primary_ext4_device().expect("M11 primary ext4 block device must exist");
        assert_eq!(
            kind, "ahci-dma",
            "M11 primary ext4 backend must be ahci-dma when AHCI disks are present"
        );
        let irqs_before = ahci::irq_count();
        let mut buf = alloc::vec![0u8; 32 * 1024];
        dev.read_sectors(0, &mut buf)
            .expect("M11 AHCI sequential 32 KiB DMA read must succeed");
        let magic = u16::from_le_bytes([buf[1024 + 56], buf[1024 + 57]]);
        assert_eq!(
            magic, 0xEF53,
            "M11 AHCI 32 KiB DMA read ext4 superblock magic mismatch: {:#06x}",
            magic
        );
        drop(buf);
        if apic::is_enabled() && ahci::irq_enabled() {
            let irqs_delta = ahci::irq_count().saturating_sub(irqs_before);
            assert!(
                irqs_delta > 0,
                "M11 AHCI 32 KiB DMA read must fire >= 1 hardware IRQ (got {})",
                irqs_delta
            );
        }
    }

    // 2. 当存在 Intel e1000 网卡且 APIC 启用时，断言真实硬件 IRQ 计数 > 0（驱动 DHCP/ping/net_demo/mini_pi 唤醒）
    if e1000::is_present() && apic::is_enabled() {
        assert!(
            e1000::irq_count() > 0,
            "M11 e1000 hardware IRQ count must be > 0 after network traffic (mode={})",
            e1000::irq_mode_label()
        );
    }

    // 3. 零泄漏校验
    sched::reap_exited();
    buddy::drain_deferred_refcount_releases();
    let b_after = buddy::stats();
    let s_after = slub::snapshot();
    let buddy_leaked = ((b_before.free_frames as isize) - (b_after.free_frames as isize))
        - ((b_after.slab_frames as isize) - (b_before.slab_frames as isize));
    let slub_leaked =
        (s_after.total_active_objects as isize) - (s_before.total_active_objects as isize);
    let slub_large_leaked =
        (s_after.large_active_pages as isize) - (s_before.large_active_pages as isize);
    assert_eq!(buddy_leaked, 0, "M11 selftest leaked Buddy frames ({})", buddy_leaked);
    assert_eq!(slub_leaked, 0, "M11 selftest leaked SLUB objects ({})", slub_leaked);
    assert_eq!(
        slub_large_leaked, 0,
        "M11 selftest leaked SLUB large pages ({})",
        slub_large_leaked
    );

    kprintln!(
        "\x1b[32m[PASS]\x1b[0m M11 DMA & Hardware IRQ I/O: storage={} ahci_disks={} ahci_irq={}({}) e1000_irq={}({}) zero_leak=ok",
        storage,
        ahci::disk_count(),
        ahci::irq_count(),
        ahci::irq_mode_label(),
        e1000::irq_count(),
        e1000::irq_mode_label(),
    );
}


/// M14 端到端闭环自检：
/// 1. 校验 `SYS_MMAP_FILE` (`MAP_SHARED`) 物理帧逐位同一性 (`walk_va_in == page_cache::query_block_frame_pa`)；
/// 2. 校验活跃 `mmap` Inode 拒绝 `unlink` 与 `truncate`/`O_TRUNC` (`VfsError::Busy` / `EBUSY`)，解映射后立即放行；
/// 3. 运行 Ring 3 `/bin/mmap_demo.elf`（`cap_mode` + `W^X` + Capsicum + `MAP_PRIVATE` CoW + `fork()` `MAP_SHARED` + `msync` + `munmap`），
///    并在 `page_cache::discard_block` 丢弃页缓存后直接从磁盘重读验证 `SYS_MSYNC(MS_SYNC)` 持久化落盘；
/// 4. 校验 `uaccess` 对未触碰 `FileShared` VMA 自动调页并标脏 `PageCache` 块，验证 `mmap_pinned == 0` 与 `active_mmap_inodes == 0`；
/// 5. 运行 `Ext4Fs::run_crash_consistency_bench()` 验证块层整块掉电 + 4K 跨扇区撕裂写零损坏、JBD2 重放与回滚计数及零泄漏。
#[cfg(feature = "qemu-test")]
#[inline(never)]
pub fn test_m14_file_mmap_and_crash_inject() {
    use crate::drivers::block;
    use crate::fs::{self, page_cache, vfs};
    use crate::user::{self, cap};

    let ext4 = fs::mounted_ext4().expect("M14 selftest requires mounted /mnt/ext4");
    assert_eq!(
        page_cache::mmap_pinned_pages(),
        0,
        "M14 pre-check: unexpected non-zero mmap_pinned_pages"
    );
    assert_eq!(
        ext4.active_mmap_inodes_count(),
        0,
        "M14 pre-check: unexpected non-zero active_mmap_inodes"
    );

    sched::reap_exited();
    buddy::drain_deferred_refcount_releases();
    let b_before = buddy::stats();
    let s_before = slub::snapshot();
    let pc_before = page_cache::stats().cached_pages;
    let rd_before = block::ramdisk_overlay_frames();
    let cap_before = cap::active_node_count();
    let exit_before = user::debug_exit_table_counts();

    // 1. 物理帧逐位同一性 + EBUSY 保护（unlink / truncate）+ uaccess 标脏传播
    let matched_pa = m14_step1_phys_fusion_and_ebusy(&ext4);

    // 2. 运行 Ring 3 /bin/mmap_demo.elf 并校验 SYS_MSYNC(MS_SYNC) 跨 page_cache::discard_block 持久落盘
    let (_, demo_rc) =
        user::run_elf_and_wait("/bin/mmap_demo.elf").expect("M14 run /bin/mmap_demo.elf");
    assert_eq!(
        demo_rc, 0,
        "M14 /bin/mmap_demo.elf exited with non-zero status {}",
        demo_rc
    );
    assert_eq!(
        page_cache::mmap_pinned_pages(),
        0,
        "M14 mmap_pinned_pages leaked after /bin/mmap_demo.elf"
    );
    assert_eq!(
        ext4.active_mmap_inodes_count(),
        0,
        "M14 active_mmap_inodes leaked after /bin/mmap_demo.elf"
    );

    let demo_path = "/mnt/ext4/mmap_test.bin";
    let demo_meta = vfs::stat(demo_path).expect("M14 stat /mnt/ext4/mmap_test.bin");
    let (demo_ino, demo_dev_id, _, _) = ext4
        .open_mmap_info("mmap_test.bin", demo_meta.ino)
        .expect("M14 open_mmap_info mmap_test.bin");
    let demo_pblk = ext4
        .resolve_mmap_block(demo_ino, 0, false)
        .expect("M14 resolve mmap_test.bin block")
        .expect("M14 mmap_test.bin block must exist");
    // 强制从 PageCache 丢弃该物理块，验证 msync(MS_SYNC) 已真实写回底层块设备扇区！
    page_cache::discard_block(demo_dev_id, demo_pblk);
    let mut disk_buf = [0u8; 24];
    let dn = vfs::read_at(demo_path, 0, &mut disk_buf).expect("M14 post-discard disk read");
    assert_eq!(dn, 24);
    assert_eq!(
        &disk_buf, b"SHARED-CHILD-STAMP-M14!!",
        "M14 SYS_MSYNC(MS_SYNC) writeback did not survive page_cache::discard_block!"
    );
    vfs::unlink(demo_path).expect("M14 cleanup /mnt/ext4/mmap_test.bin");


    // 2.5 M14 Audit Regressions (delegated to mmap_audit submodule)
    super::mmap_audit::run_m14_audit_regressions(&ext4);
    super::mmap_audit::run_slice_a_stage2_regressions(&ext4);

    // 3. 运行确定性块层掉电 & 4K 跨扇区撕裂写故障注入基准（严格零页缓存/零 Buddy/零 SLUB 泄漏）
    let pc_before_crash = page_cache::stats().cached_pages;
    let rd_before_crash = block::ramdisk_overlay_frames();
    let report = ext4
        .run_crash_consistency_bench()
        .expect("M14 ext4 run_crash_consistency_bench failed");
    let pc_after_crash = page_cache::stats().cached_pages;
    let rd_after_crash = block::ramdisk_overlay_frames();
    assert_eq!(report.corruptions, 0, "M14 bench-crash detected corruptions!");
    assert!(
        report.crash_points >= 20,
        "M14 bench-crash crash_points={} < 20",
        report.crash_points
    );
    assert!(
        report.whole_block_cuts >= 10,
        "M14 bench-crash whole_block_cuts={} < 10",
        report.whole_block_cuts
    );
    assert!(
        report.torn_4k_sector_cuts >= 8,
        "M14 bench-crash torn_4k_sector_cuts={} < 8",
        report.torn_4k_sector_cuts
    );
    assert!(
        report.state_s0 >= 1 && report.state_s1 >= 1 && report.state_s2 >= 1,
        "M14 bench-crash missing S0/S1/S2 coverage ({}/{}/{})",
        report.state_s0,
        report.state_s1,
        report.state_s2
    );
    assert!(
        report.jbd2_replays >= 1,
        "M14 bench-crash expected jbd2_replays >= 1"
    );
    assert!(
        report.torn_rollbacks >= 1,
        "M14 bench-crash expected torn_rollbacks >= 1"
    );
    assert_eq!(
        pc_after_crash, pc_before_crash,
        "M14 bench-crash leaked PageCache entries ({} -> {})",
        pc_before_crash, pc_after_crash
    );
    assert_eq!(
        rd_after_crash, rd_before_crash,
        "M14 bench-crash leaked RamDisk overlay frames ({} -> {})",
        rd_before_crash, rd_after_crash
    );

    // 4. 全项严格零泄漏审计
    sched::reap_exited();
    buddy::drain_deferred_refcount_releases();
    let b_after = buddy::stats();
    let s_after = slub::snapshot();
    let pc_after = page_cache::stats().cached_pages;
    let rd_after = block::ramdisk_overlay_frames();
    let cap_after = cap::active_node_count();
    let exit_after = user::debug_exit_table_counts();

    let buddy_leaked = ((b_before.free_frames as isize) - (b_after.free_frames as isize))
        - ((b_after.slab_frames as isize) - (b_before.slab_frames as isize))
        - ((pc_after as isize) - (pc_before as isize))
        - ((rd_after as isize) - (rd_before as isize));
    let slub_leaked =
        (s_after.total_active_objects as isize) - (s_before.total_active_objects as isize);
    let slub_large_leaked =
        (s_after.large_active_pages as isize) - (s_before.large_active_pages as isize);

    assert_eq!(
        buddy_leaked, 0,
        "M14 selftest leaked Buddy frames ({})",
        buddy_leaked
    );
    assert_eq!(
        slub_leaked, 0,
        "M14 selftest leaked SLUB objects ({})",
        slub_leaked
    );
    assert_eq!(
        slub_large_leaked, 0,
        "M14 selftest leaked SLUB large pages ({})",
        slub_large_leaked
    );
    assert_eq!(
        cap_after, cap_before,
        "M14 selftest leaked CapTree nodes ({} -> {})",
        cap_before, cap_after
    );
    assert_eq!(
        exit_after, exit_before,
        "M14 selftest leaked EXIT_TABLE slots ({:?} -> {:?})",
        exit_before, exit_after
    );
    assert_eq!(page_cache::mmap_pinned_pages(), 0);
    assert_eq!(ext4.active_mmap_inodes_count(), 0);

    kprintln!(
        "[BENCH-CRASH] ext4 JBD2 WAL Power-Loss Fault Injection: crash_points={} (whole_block={}, torn_4k_sector={}) | state_S0={} state_S1={} state_S2={} | jbd2_replays={} torn_rollbacks={} | corruptions=0 | avg_recovery={} cyc | zero_leak=ok",
        report.crash_points,
        report.whole_block_cuts,
        report.torn_4k_sector_cuts,
        report.state_s0,
        report.state_s1,
        report.state_s2,
        report.jbd2_replays,
        report.torn_rollbacks,
        report.avg_recovery_cycles
    );
    kprintln!(
        "\x1b[32m[SELFTEST][M14] PASS\x1b[0m: phys_frame_fusion={:#x} ebusy=ok mmap_demo=ok msync_durable=ok uaccess=ok crash_points={} (wb={}, torn4k={}) replays={} rollbacks={} corruptions=0 mmap_pinned=0 active_inodes=0 zero_leak=ok",
        matched_pa,
        report.crash_points,
        report.whole_block_cuts,
        report.torn_4k_sector_cuts,
        report.jbd2_replays,
        report.torn_rollbacks
    );
}

#[cfg(feature = "qemu-test")]
#[inline(never)]
fn m14_step1_phys_fusion_and_ebusy(ext4: &alloc::sync::Arc<crate::fs::ext4::Ext4Fs>) -> u64 {
    use crate::fs::{page_cache, vfs::{self, VfsError}};
    use crate::mm::address_space::{self, AddressSpace};
    use crate::mm::addr::VirtAddr;
    use crate::mm::vma::VmaFlags;
    use crate::mm::vmm;
    use crate::sync::IrqSpinLock;
    use crate::user::uaccess;

    let probe_path = "/mnt/ext4/.m14_probe.bin";
    let probe_rel = ".m14_probe.bin";
    let _ = vfs::unlink(probe_path);
    {
        let mut seed = alloc::vec![0x41u8; 4096];
        seed[..16].copy_from_slice(b"M14-PHYS-FUSION!");
        vfs::write_all(probe_path, &seed).expect("M14 seed probe file");
    }
    let probe_meta = vfs::stat(probe_path).expect("M14 stat probe file");
    let (ino_u32, dev_id, dev, file_size) = ext4
        .open_mmap_info(probe_rel, probe_meta.ino)
        .expect("M14 open_mmap_info");
    let phys_blk = ext4
        .resolve_mmap_block(ino_u32, 0, false)
        .expect("M14 resolve_mmap_block")
        .expect("M14 probe block must be allocated");

    let matched_pa: u64;
    {
        let as_lock = IrqSpinLock::new(
            AddressSpace::new_user().expect("M14 probe AddressSpace::new_user"),
        );
        let va = as_lock
            .lock()
            .alloc_file_vma(
                probe_path,
                alloc::sync::Arc::clone(ext4),
                dev_id,
                alloc::sync::Arc::clone(&dev),
                ino_u32,
                0,
                4096,
                file_size,
                VmaFlags::READ | VmaFlags::WRITE,
                true,
            )
            .expect("M14 alloc_file_vma");

        // 活跃映射期间：unlink 与 truncate (O_TRUNC) 必须返回 VfsError::Busy (EBUSY)
        assert_eq!(ext4.active_mmap_inodes_count(), 1);
        assert_eq!(
            vfs::unlink(probe_path),
            Err(VfsError::Busy),
            "M14 unlink on active mmap inode must fail with Busy"
        );
        assert_eq!(
            vfs::truncate(probe_path, 0),
            Err(VfsError::Busy),
            "M14 truncate/O_TRUNC on active mmap inode must fail with Busy"
        );

        // uaccess 直接写入尚未触发 Ring 3 #PF 的 FileShared VMA -> 自动调入并标脏 PageCache
        let ua_msg = b"M14-UACCESS-DIRTY";
        uaccess::copy_to_user(&as_lock, va, ua_msg).expect("M14 uaccess copy_to_user FileShared");
        let mut ua_back = [0u8; 17];
        uaccess::copy_from_user(&as_lock, va, &mut ua_back)
            .expect("M14 uaccess copy_from_user FileShared");
        assert_eq!(&ua_back, ua_msg, "M14 uaccess readback mismatch");

        // 逐位验证 VMM PTE 物理帧 == PageCache 物理帧，且 PageCache 已被标脏并钉扎
        let pml4 = as_lock.lock().pml4_phys();
        let walk = vmm::walk_va_in(pml4, VirtAddr::new(va));
        let pc_pa = page_cache::query_block_frame_pa(dev_id, phys_blk)
            .expect("M14 block must be resident in PageCache");
        assert!(walk.mapped, "M14 FileShared page must be mapped");
        assert_eq!(
            walk.phys_addr,
            Some(pc_pa),
            "M14 VMM phys_addr MUST bit-for-bit match PageCache frame_pa!"
        );
        matched_pa = pc_pa.as_u64();
        assert!(
            page_cache::is_block_dirty(dev_id, phys_blk),
            "M14 uaccess write to FileShared must mark PageCache block dirty"
        );
        assert_eq!(page_cache::mmap_pinned_pages(), 1);

        // 通过 VFS read_at 读取同一文件：必须即时看到 uaccess 写入内容（零拷贝一致）
        let mut vfs_back = [0u8; 17];
        let n = vfs::read_at(probe_path, 0, &mut vfs_back).expect("M14 vfs read_at probe");
        assert_eq!(n, ua_msg.len());
        assert_eq!(&vfs_back, ua_msg, "M14 VFS read must see FileShared mutation");

        // 解除映射后：mmap_pinned 归零、active_inodes 归零，unlink 立即成功
        as_lock
            .lock()
            .munmap_range(va, 4096)
            .expect("M14 munmap_range");
        assert_eq!(page_cache::mmap_pinned_pages(), 0);
        assert_eq!(ext4.active_mmap_inodes_count(), 0);

        // 也验证 handle_file_page_in 直接调页 + AddressSpace::drop 自动清理
        let va2 = as_lock
            .lock()
            .alloc_file_vma(
                probe_path,
                alloc::sync::Arc::clone(ext4),
                dev_id,
                alloc::sync::Arc::clone(&dev),
                ino_u32,
                0,
                4096,
                file_size,
                VmaFlags::READ,
                false,
            )
            .expect("M14 alloc_file_vma FilePrivate");
        address_space::handle_file_page_in(&as_lock, va2, false)
            .expect("M14 handle_file_page_in FilePrivate RO");
        assert_eq!(page_cache::mmap_pinned_pages(), 1);
        assert_eq!(ext4.active_mmap_inodes_count(), 1);
    }
    // AddressSpace Drop 后必须全自动归零
    assert_eq!(page_cache::mmap_pinned_pages(), 0);
    assert_eq!(ext4.active_mmap_inodes_count(), 0);
    vfs::unlink(probe_path).expect("M14 unlink must succeed immediately after munmap/drop");
    matched_pa
}
