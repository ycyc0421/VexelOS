//! `ext4` 确定性块层掉电 & 4K 跨扇区撕裂写故障注入基准与 M9b JBD2 回归测试。

use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;

use crate::drivers::block::{
    BLOCK_SIZE_4K, BlockDevice, OverlayBlockDevice, SECTORS_PER_4K, register_device,
    unregister_device,
};
use crate::fs::page_cache;
use crate::fs::vfs::{Filesystem, VfsError};

use super::Ext4Fs;
#[cfg(feature = "qemu-test")]
use super::layout::{EXT4_SUPER_OFFSET, JBD2_DESCRIPTOR_BLOCK, JBD2_MAGIC, put_be32};
use super::layout::{
    CrashBenchReport, EXT4_EXTENTS_FL, EXT4_INCOMPAT_RECOVER, EXT4_ROOT_INO, Ext4Inner,
    FT_REG_FILE, RawInode, S_IFREG, le32,
};

impl Ext4Fs {
    /// M14 基准事务 1 (`S0 -> S1`)：单笔原子 JBD2 事务内写时分配新数据块覆写 `/tx_alpha.txt` 并创建 `/tx_beta.txt`。
    #[inline(never)]
    fn apply_bench_txn1_inner(g: &mut Ext4Inner) -> Result<(), VfsError> {
        const ALPHA_V1: &[u8] = b"ALPHA-V1-COMMITTED-TXN-111111111";
        const BETA_V1: &[u8] = b"BETA-V1-NEW-FILE-111111111111111";

        let mut root = g.read_inode(EXT4_ROOT_INO)?;
        let alpha_ino_num = g
            .lookup_entry_in_dir(&root, "tx_alpha.txt")?
            .ok_or(VfsError::NotFound)?;
        let mut alpha = g.read_inode(alpha_ino_num)?;
        let old_alpha_pblk = g
            .map_logical_block(&alpha, 0)?
            .ok_or(VfsError::Corrupt("bench txn1 missing alpha block"))?
            .phys_blk;

        // 严格先分配新数据块（B1 与 B_beta），再释放旧块 B0，保证掉电回滚时 S0 物理数据块绝不被覆写
        let new_alpha_pblk = g.alloc_block(false)?;
        let beta_pblk = g.alloc_block(false)?;

        let mut buf = vec![0u8; BLOCK_SIZE_4K];
        buf[..ALPHA_V1.len()].copy_from_slice(ALPHA_V1);
        g.write_data_block(new_alpha_pblk, &buf)?;

        buf.fill(0);
        buf[..BETA_V1.len()].copy_from_slice(BETA_V1);
        g.write_data_block(beta_pblk, &buf)?;

        Ext4Inner::init_empty_extent_root(&mut alpha);
        alpha.blocks_512 = 0;
        g.extent_insert_block(&mut alpha, 0, new_alpha_pblk)?;
        alpha.size = ALPHA_V1.len() as u64;
        g.write_inode(&alpha)?;
        g.free_block(old_alpha_pblk)?;

        let beta_ino_num = g.alloc_inode(false)?;
        let extra = if g.sb.inode_size >= 256 { 32 } else { 0 };
        let mut beta = RawInode {
            ino: beta_ino_num,
            mode: S_IFREG | 0o644,
            uid: 0,
            gid: 0,
            size: BETA_V1.len() as u64,
            links_count: 1,
            blocks_512: 0,
            flags: EXT4_EXTENTS_FL,
            dtime: 0,
            block: [0u8; 60],
            file_acl_lo: 0,
            extra_isize: extra,
        };
        Ext4Inner::init_empty_extent_root(&mut beta);
        g.extent_insert_block(&mut beta, 0, beta_pblk)?;
        g.write_inode(&beta)?;
        g.dir_add_entry(&mut root, "tx_beta.txt", beta_ino_num, FT_REG_FILE)?;
        Ok(())
    }

    /// M14 基准事务 2 (`S1 -> S2`)：单笔原子 JBD2 事务内写时分配覆写 `/tx_alpha.txt`、删除 `/tx_beta.txt` 并创建 `/tx_gamma.txt`。
    #[inline(never)]
    fn apply_bench_txn2_inner(g: &mut Ext4Inner) -> Result<(), VfsError> {
        const ALPHA_V2: &[u8] = b"ALPHA-V2-FINAL-STATE-22222222222";
        const GAMMA_V2: &[u8] = b"GAMMA-V2-RENAMED-222222222222222";
        const EXT4_SYNTHETIC_DELETE_DTIME: u32 = 1_765_200_000;

        let mut root = g.read_inode(EXT4_ROOT_INO)?;
        let alpha_ino_num = g
            .lookup_entry_in_dir(&root, "tx_alpha.txt")?
            .ok_or(VfsError::NotFound)?;
        let beta_ino_num = g
            .lookup_entry_in_dir(&root, "tx_beta.txt")?
            .ok_or(VfsError::NotFound)?;
        let mut alpha = g.read_inode(alpha_ino_num)?;
        let mut beta = g.read_inode(beta_ino_num)?;
        let old_alpha_pblk = g
            .map_logical_block(&alpha, 0)?
            .ok_or(VfsError::Corrupt("bench txn2 missing alpha block"))?
            .phys_blk;

        // 严格先分配 B2 与 B_gamma，再释放 B1 与 tx_beta 数据块，保证掉电回滚时 S1 物理块毫发无损
        let new_alpha_pblk = g.alloc_block(false)?;
        let gamma_pblk = g.alloc_block(false)?;

        let mut buf = vec![0u8; BLOCK_SIZE_4K];
        buf[..ALPHA_V2.len()].copy_from_slice(ALPHA_V2);
        g.write_data_block(new_alpha_pblk, &buf)?;

        buf.fill(0);
        buf[..GAMMA_V2.len()].copy_from_slice(GAMMA_V2);
        g.write_data_block(gamma_pblk, &buf)?;

        Ext4Inner::init_empty_extent_root(&mut alpha);
        alpha.blocks_512 = 0;
        g.extent_insert_block(&mut alpha, 0, new_alpha_pblk)?;
        alpha.size = ALPHA_V2.len() as u64;
        g.write_inode(&alpha)?;
        g.free_block(old_alpha_pblk)?;

        let _ = g.dir_remove_entry(&root, "tx_beta.txt")?;
        g.extent_free_all(&mut beta)?;
        beta.links_count = 0;
        beta.size = 0;
        beta.dtime = EXT4_SYNTHETIC_DELETE_DTIME;
        g.write_inode(&beta)?;
        g.free_inode(beta_ino_num, false)?;

        let gamma_ino_num = g.alloc_inode(false)?;
        let extra = if g.sb.inode_size >= 256 { 32 } else { 0 };
        let mut gamma = RawInode {
            ino: gamma_ino_num,
            mode: S_IFREG | 0o644,
            uid: 0,
            gid: 0,
            size: GAMMA_V2.len() as u64,
            links_count: 1,
            blocks_512: 0,
            flags: EXT4_EXTENTS_FL,
            dtime: 0,
            block: [0u8; 60],
            file_acl_lo: 0,
            extra_isize: extra,
        };
        Ext4Inner::init_empty_extent_root(&mut gamma);
        g.extent_insert_block(&mut gamma, 0, gamma_pblk)?;
        g.write_inode(&gamma)?;
        g.dir_add_entry(&mut root, "tx_gamma.txt", gamma_ino_num, FT_REG_FILE)?;
        Ok(())
    }

    fn run_bench_txn1(&self) -> Result<(), VfsError> {
        let mut g = self.inner.lock();
        let mut tx = g.start_tx();
        Self::apply_bench_txn1_inner(&mut tx)?;
        tx.commit()
    }

    fn run_bench_txn2(&self) -> Result<(), VfsError> {
        let mut g = self.inner.lock();
        let mut tx = g.start_tx();
        Self::apply_bench_txn2_inner(&mut tx)?;
        tx.commit()
    }

    /// 流水线 JBD2 撕裂写试验：先将 `T1` 完整提交至日志（置位 `RECOVER` 与 `s_start`，不 checkpoint 主页），
    /// 再将 `T2` 叠加写入日志时触发 `FaultInjectBlockDevice` 4K 跨扇区撕裂掉电，验证重挂载精确重放 `T1` 并回滚撕裂 `T2`。
    /// `target_stage`: `0` = 撕裂 `T2` 描述符块 (`cut_after_writes = t2_staged.len()`), `1` = 撕裂 `T2` 首载荷块 (`cut_after_writes = 0`)。
    #[inline(never)]
    fn run_pipelined_torn_jbd2_trial(
        &self,
        fault_dev: &crate::fs::crash_inject::FaultInjectBlockDevice,
        target_stage: usize,
        tear_sectors_on_cut: usize,
    ) -> Result<(), VfsError> {
        let mut g = self.inner.lock();
        if !g.jbd2.present || g.read_only {
            return Err(VfsError::Unsupported);
        }

        // 1. 执行 T1 并将 data=ordered 数据块刷盘 + 仅提交至 JBD2 日志（不 checkpoint）
        g.begin_tx();
        Self::apply_bench_txn1_inner(&mut g)?;
        let t1_data = core::mem::take(&mut g.tx_data_blocks);
        if !t1_data.is_empty() {
            page_cache::writeback_blocks_and_flush(g.dev_id, g.dev.as_ref(), &t1_data)
                .map_err(VfsError::from)?;
        }
        if g.tx_meta_blocks.contains(&0) {
            g.sb.incompat |= EXT4_INCOMPAT_RECOVER;
            g.flush_superblock()?;
        }
        let mut t1_meta = core::mem::take(&mut g.tx_meta_blocks);
        t1_meta.sort_unstable();
        t1_meta.dedup();
        let mut t1_staged: Vec<(u64, Vec<u8>)> = Vec::with_capacity(t1_meta.len());
        for &blk in &t1_meta {
            let mut buf = vec![0u8; BLOCK_SIZE_4K];
            g.read_block(blk, &mut buf)?;
            t1_staged.push((blk, buf));
        }
        let seq0 = g.jbd2.sequence;
        let jstart = g.jbd2.first_block;
        let next_jblk = g.write_jbd2_txn_ordered(jstart, seq0, &t1_staged, true)?;
        g.set_disk_sb_recover_raw()?;
        g.write_jbd2_superblock_direct(seq0, jstart)?;
        page_cache::flush_device_hw(g.dev_id, g.dev.as_ref()).map_err(VfsError::from)?;
        g.jbd2.start = jstart;

        // 2. 在 T1 内存状态之上构造 T2 并落盘 T2 的新数据块（B2/B_gamma 不覆盖 S1 数据块）
        g.begin_tx();
        Self::apply_bench_txn2_inner(&mut g)?;
        let t2_data = core::mem::take(&mut g.tx_data_blocks);
        if !t2_data.is_empty() {
            page_cache::writeback_blocks_and_flush(g.dev_id, g.dev.as_ref(), &t2_data)
                .map_err(VfsError::from)?;
        }
        if g.tx_meta_blocks.contains(&0) {
            g.sb.incompat |= EXT4_INCOMPAT_RECOVER;
            g.flush_superblock()?;
        }
        let mut t2_meta = core::mem::take(&mut g.tx_meta_blocks);
        t2_meta.sort_unstable();
        t2_meta.dedup();
        let mut t2_staged: Vec<(u64, Vec<u8>)> = Vec::with_capacity(t2_meta.len());
        for &blk in &t2_meta {
            let mut buf = vec![0u8; BLOCK_SIZE_4K];
            g.read_block(blk, &mut buf)?;
            t2_staged.push((blk, buf));
        }

        // 3. 上膛故障注入器：write_jbd2_txn_ordered 先写 t2_staged.len() 个载荷块，再写描述符块，再写提交块
        let cut_after_writes = if target_stage == 0 {
            t2_staged.len()
        } else {
            0
        };
        fault_dev.arm_inject(cut_after_writes, tear_sectors_on_cut);
        let _ = g.write_jbd2_txn_ordered(next_jblk, seq0.wrapping_add(1), &t2_staged, true);
        Ok(())
    }

    /// 校验恢复挂载后的 `Ext4Fs` 严格满足：
    /// 1) `jinfo.start == 0` 且磁盘超级块 `EXT4_INCOMPAT_RECOVER == 0`；
    /// 2) 根目录可读、Extent Tree 完整合法、空闲块/Inode 统计自洽；
    /// 3) 三个文件 (`tx_alpha.txt`/`tx_beta.txt`/`tx_gamma.txt`) 逐字节匹配 `{S0, S1, S2}` 之一。
    #[inline(never)]
    fn verify_crash_bench_state(fs: &Ext4Fs, dev: &dyn BlockDevice) -> Result<u8, VfsError> {
        const ALPHA_V0: &[u8] = b"ALPHA-V0-BASELINE-STATE-00000000";
        const ALPHA_V1: &[u8] = b"ALPHA-V1-COMMITTED-TXN-111111111";
        const BETA_V1: &[u8] = b"BETA-V1-NEW-FILE-111111111111111";
        const ALPHA_V2: &[u8] = b"ALPHA-V2-FINAL-STATE-22222222222";
        const GAMMA_V2: &[u8] = b"GAMMA-V2-RENAMED-222222222222222";

        let (_, _, _, _, jinfo) = fs.summary();
        if jinfo.start != 0 {
            return Err(VfsError::Corrupt("JBD2 s_start not cleared after recovery"));
        }
        let mut sb_sec = vec![0u8; 512];
        dev.read_sectors(2, &mut sb_sec).map_err(VfsError::from)?;
        if (le32(&sb_sec, 0x60) & EXT4_INCOMPAT_RECOVER) != 0 {
            return Err(VfsError::Corrupt(
                "on-disk EXT4_INCOMPAT_RECOVER not cleared after recovery",
            ));
        }

        // 结构一致性校验：根目录枚举、statfs 计数边界与各文件 Extent Tree
        let _ = fs.readdir("")?;
        let stfs = fs.statfs()?;
        if stfs.free_blocks > stfs.total_blocks || stfs.free_inodes > stfs.total_inodes {
            return Err(VfsError::Corrupt("ext4 statfs free counts out of bounds"));
        }
        {
            let g = fs.inner.lock();
            let root = g.read_inode(EXT4_ROOT_INO)?;
            g.validate_extent_tree(&root)?;
            for name in ["tx_alpha.txt", "tx_beta.txt", "tx_gamma.txt"] {
                if let Some(ino_n) = g.lookup_entry_in_dir(&root, name)? {
                    let ino = g.read_inode(ino_n)?;
                    g.validate_extent_tree(&ino)?;
                }
            }
        }

        let read_opt = |name: &str| -> Result<Option<Vec<u8>>, VfsError> {
            match fs.lookup(name) {
                Ok(meta) => {
                    let mut out = vec![0u8; meta.size as usize];
                    if !out.is_empty() {
                        let n = fs.read_at(name, 0, &mut out)?;
                        out.truncate(n);
                    }
                    Ok(Some(out))
                }
                Err(VfsError::NotFound) => Ok(None),
                Err(e) => Err(e),
            }
        };

        let alpha = read_opt("tx_alpha.txt")?;
        let beta = read_opt("tx_beta.txt")?;
        let gamma = read_opt("tx_gamma.txt")?;

        if alpha.as_deref() == Some(ALPHA_V0) && beta.is_none() && gamma.is_none() {
            Ok(0)
        } else if alpha.as_deref() == Some(ALPHA_V1)
            && beta.as_deref() == Some(BETA_V1)
            && gamma.is_none()
        {
            Ok(1)
        } else if alpha.as_deref() == Some(ALPHA_V2)
            && beta.is_none()
            && gamma.as_deref() == Some(GAMMA_V2)
        {
            Ok(2)
        } else {
            Err(VfsError::Corrupt("ext4 atomic prefix state violation"))
        }
    }

    #[inline(never)]
    fn run_single_crash_cut(
        base_s0_ov: &Arc<dyn BlockDevice>,
        cut_k: usize,
        tear_secs: usize,
        is_torn: bool,
        report: &mut CrashBenchReport,
        total_recovery_cycles: &mut u64,
    ) {
        use crate::fs::crash_inject::FaultInjectBlockDevice;
        let trial_ov: Arc<dyn BlockDevice> = Arc::new(OverlayBlockDevice::new(
            "ext4-crash-trial",
            Arc::clone(base_s0_ov),
        ));
        let fdev = Arc::new(FaultInjectBlockDevice::new_inject(
            "crash-inj",
            trial_ov,
            cut_k,
            tear_secs,
        ));
        let fdev_dyn: Arc<dyn BlockDevice> = fdev.clone();
        let tid = register_device(Arc::clone(&fdev_dyn), "fault-inject", "ext4");

        if let Ok(fs) = Ext4Fs::mount(tid, Arc::clone(&fdev_dyn)) {
            let _ = fs.run_bench_txn1().and_then(|()| fs.run_bench_txn2());
            drop(fs);
        }
        page_cache::discard_device(tid);
        fdev.power_restore();

        let t0 = crate::arch::cpu::rdtsc_ordered();
        let rec_res = Ext4Fs::mount(tid, Arc::clone(&fdev_dyn));
        let t1 = crate::arch::cpu::rdtsc_ordered();
        *total_recovery_cycles = total_recovery_cycles.saturating_add(t1.saturating_sub(t0));

        report.crash_points += 1;
        if is_torn {
            report.torn_4k_sector_cuts += 1;
        } else {
            report.whole_block_cuts += 1;
        }

        match rec_res {
            Ok(rec_fs) => {
                let (_, _, _, _, jinfo) = rec_fs.summary();
                report.jbd2_replays += jinfo.replayed_txns as usize;
                report.torn_rollbacks += jinfo.ignored_uncommitted as usize;
                match Self::verify_crash_bench_state(&rec_fs, fdev_dyn.as_ref()) {
                    Ok(0) => report.state_s0 += 1,
                    Ok(1) => report.state_s1 += 1,
                    Ok(2) => report.state_s2 += 1,
                    _ => report.corruptions += 1,
                }
                drop(rec_fs);
            }
            Err(_) => {
                report.corruptions += 1;
            }
        }

        page_cache::discard_device(tid);
        unregister_device(tid);
    }

    #[inline(never)]
    fn run_pipelined_crash_cut(
        base_s0_ov: &Arc<dyn BlockDevice>,
        target_stage: usize,
        tear_secs: usize,
        report: &mut CrashBenchReport,
        total_recovery_cycles: &mut u64,
    ) {
        use crate::fs::crash_inject::FaultInjectBlockDevice;
        let trial_ov: Arc<dyn BlockDevice> = Arc::new(OverlayBlockDevice::new(
            "ext4-crash-pipe",
            Arc::clone(base_s0_ov),
        ));
        let fdev = Arc::new(FaultInjectBlockDevice::new_passthrough(
            "crash-pipe",
            trial_ov,
        ));
        let fdev_dyn: Arc<dyn BlockDevice> = fdev.clone();
        let tid = register_device(Arc::clone(&fdev_dyn), "fault-inject", "ext4");

        if let Ok(fs) = Ext4Fs::mount(tid, Arc::clone(&fdev_dyn)) {
            let _ = fs.run_pipelined_torn_jbd2_trial(&fdev, target_stage, tear_secs);
            drop(fs);
        }
        page_cache::discard_device(tid);
        fdev.power_restore();

        let t0 = crate::arch::cpu::rdtsc_ordered();
        let rec_res = Ext4Fs::mount(tid, Arc::clone(&fdev_dyn));
        let t1 = crate::arch::cpu::rdtsc_ordered();
        *total_recovery_cycles = total_recovery_cycles.saturating_add(t1.saturating_sub(t0));

        report.crash_points += 1;
        report.torn_4k_sector_cuts += 1;

        match rec_res {
            Ok(rec_fs) => {
                let (_, _, _, _, jinfo) = rec_fs.summary();
                report.jbd2_replays += jinfo.replayed_txns as usize;
                report.torn_rollbacks += jinfo.ignored_uncommitted as usize;
                let expect_ignored = target_stage == 0;
                let jbd2_ok = jinfo.replayed_txns >= 1
                    && (!expect_ignored || jinfo.ignored_uncommitted >= 1);
                match Self::verify_crash_bench_state(&rec_fs, fdev_dyn.as_ref()) {
                    Ok(1) if jbd2_ok => {
                        report.state_s1 += 1;
                    }
                    _ => report.corruptions += 1,
                }
                drop(rec_fs);
            }
            Err(_) => {
                report.corruptions += 1;
            }
        }

        page_cache::discard_device(tid);
        unregister_device(tid);
    }

    /// 执行 M14 确定性块层掉电与 4 KiB 跨扇区撕裂写故障注入遍历基准（全程运行在隔离叠加层，零污染实盘，零内存泄漏）。
    #[inline(never)]
    pub fn run_crash_consistency_bench(&self) -> Result<CrashBenchReport, VfsError> {
        use crate::fs::crash_inject::FaultInjectBlockDevice;
        const ALPHA_V0: &[u8] = b"ALPHA-V0-BASELINE-STATE-00000000";

        self.sync()?;
        let (lower_dev, journal_blks) = {
            let g = self.inner.lock();
            if !g.jbd2.present || g.read_only {
                return Err(VfsError::Unsupported);
            }
            (Arc::clone(&g.dev), g.jbd2.journal_blocks.clone())
        };

        // Step 0: 构造一次干净的 S0 基线叠加镜像供所有崩溃试验共享（绝不污染实盘）
        let base_s0_ov: Arc<dyn BlockDevice> =
            Arc::new(OverlayBlockDevice::new("ext4-crash-base-s0", lower_dev));
        let base_s0_id = register_device(Arc::clone(&base_s0_ov), "overlay-ram", "ext4");
        let base_setup = (|| -> Result<(), VfsError> {
            let base_fs = Ext4Fs::mount(base_s0_id, Arc::clone(&base_s0_ov))?;
            base_fs.create("tx_alpha.txt", 0o644)?;
            base_fs.write_at("tx_alpha.txt", 0, ALPHA_V0)?;
            base_fs.sync()?;
            Ok(())
        })();
        page_cache::discard_device(base_s0_id);
        unregister_device(base_s0_id);
        base_setup?;

        // Phase A: 干跑轨迹录制，测绘 T1 + T2 发出的精确写与刷盘总数
        let trace_ov: Arc<dyn BlockDevice> = Arc::new(OverlayBlockDevice::new(
            "ext4-crash-trace",
            Arc::clone(&base_s0_ov),
        ));
        let rec_dev = Arc::new(FaultInjectBlockDevice::new_record("crash-rec", trace_ov));
        let rec_dyn: Arc<dyn BlockDevice> = rec_dev.clone();
        let rec_id = register_device(Arc::clone(&rec_dyn), "fault-inject", "ext4");
        let trace_res = (|| -> Result<(usize, usize, Vec<crate::fs::crash_inject::IoTraceOp>), VfsError> {
            let fs = Ext4Fs::mount(rec_id, Arc::clone(&rec_dyn))?;
            fs.run_bench_txn1()?;
            fs.run_bench_txn2()?;
            let st = Self::verify_crash_bench_state(&fs, rec_dyn.as_ref())?;
            if st != 2 {
                return Err(VfsError::Corrupt("dry-run did not reach S2"));
            }
            Ok(rec_dev.trace_snapshot())
        })();
        page_cache::discard_device(rec_id);
        unregister_device(rec_id);
        let (total_traced_writes, total_traced_flushes, trace_ops) = trace_res?;

        let mut report = CrashBenchReport {
            total_traced_writes,
            total_traced_flushes,
            crash_points: 0,
            whole_block_cuts: 0,
            torn_4k_sector_cuts: 0,
            state_s0: 0,
            state_s1: 0,
            state_s2: 0,
            jbd2_replays: 0,
            torn_rollbacks: 0,
            corruptions: 0,
            avg_recovery_cycles: 0,
        };
        let mut total_recovery_cycles: u64 = 0;

        // Phase B1: 穷举全部整块写边界 0..=total_traced_writes
        for k in 0..=total_traced_writes {
            Self::run_single_crash_cut(&base_s0_ov, k, 0, false, &mut report, &mut total_recovery_cycles);
        }

        // Phase B2: 基于录制轨迹精准定位 JBD2 日志写与 Checkpoint 主页写，注入 4K 跨扇区撕裂写 (1/3/5/7 扇区)
        let mut key_cuts: Vec<usize> = Vec::new();
        let mut picked_jbd2 = 0usize;
        let mut picked_ckp = 0usize;
        for op in &trace_ops {
            if op.is_flush || op.sectors != SECTORS_PER_4K || op.op_idx >= total_traced_writes {
                continue;
            }
            let blk = op.lba / SECTORS_PER_4K;
            let in_journal = journal_blks.contains(&blk);
            if in_journal && picked_jbd2 < 2 && !key_cuts.contains(&op.op_idx) {
                key_cuts.push(op.op_idx);
                picked_jbd2 += 1;
            } else if !in_journal && picked_ckp < 2 && op.op_idx > 2 && !key_cuts.contains(&op.op_idx) {
                key_cuts.push(op.op_idx);
                picked_ckp += 1;
            }
            if picked_jbd2 >= 2 && picked_ckp >= 2 {
                break;
            }
        }
        if key_cuts.is_empty() && total_traced_writes >= 4 {
            key_cuts.push(total_traced_writes / 2);
        }
        for &k in &key_cuts {
            for tear_secs in [1usize, 3, 5, 7] {
                Self::run_single_crash_cut(&base_s0_ov, k, tear_secs, true, &mut report, &mut total_recovery_cycles);
            }
        }

        // Phase B3: 流水线 JBD2 跨扇区撕裂写（T1 已提交驻留日志，T2 描述符/载荷写一半断电 -> 精确重放 T1 并回滚撕裂 T2）
        for target_stage in [0usize, 1] {
            for tear_secs in [1usize, 3, 5, 7] {
                Self::run_pipelined_crash_cut(
                    &base_s0_ov,
                    target_stage,
                    tear_secs,
                    &mut report,
                    &mut total_recovery_cycles,
                );
            }
        }

        if report.crash_points > 0 {
            report.avg_recovery_cycles = total_recovery_cycles / (report.crash_points as u64);
        }
        Ok(report)
    }

    /// 仅限 `qemu-test`：验证 M9b `EXT4_INCOMPAT_RECOVER` 生命周期（重放后自动清零）与
    /// Pass 1 容忍未提交撕裂 `JBD2_DESCRIPTOR_BLOCK` 尾部（无 `LAST_TAG` / 无 `COMMIT_BLOCK`）且完整恢复先前已提交事务。
    #[cfg(feature = "qemu-test")]
    #[inline(never)]
    pub fn run_m9b_jbd2_regression_test(&self) -> Result<(), VfsError> {
        self.sync()?;
        let lower_dev = {
            let g = self.inner.lock();
            Arc::clone(&g.dev)
        };

        let overlay: Arc<dyn BlockDevice> =
            Arc::new(OverlayBlockDevice::new("ext4-m9b-jbd2-reg", lower_dev));
        let ov_id = register_device(Arc::clone(&overlay), "overlay-ram", "ext4");

        let res = (|| -> Result<(), VfsError> {
            let demo_fs = Ext4Fs::mount(ov_id, Arc::clone(&overlay))?;
            demo_fs.create("m9b_committed.txt", 0o644)?;
            demo_fs.write_at("m9b_committed.txt", 0, b"M9B-BASE-COMMITTED")?;
            demo_fs.sync()?;

            {
                let g = demo_fs.inner.lock();
                if !g.jbd2.present {
                    return Err(VfsError::Unsupported);
                }
                let ino_c = g.resolve_path("m9b_committed.txt")?;
                let pblk_c = g
                    .map_logical_block(&ino_c, 0)?
                    .ok_or(VfsError::Corrupt("missing m9b committed block"))?
                    .phys_blk;

                let mut blk_c = vec![0u8; BLOCK_SIZE_4K];
                let msg = b"M9B-REPLAYED-OK!!!";
                blk_c[..msg.len()].copy_from_slice(msg);

                let seq0 = g.jbd2.sequence;
                let jstart = g.jbd2.first_block;
                // 事务 1（已提交）
                let next_jblk = g.write_jbd2_txn_ordered(jstart, seq0, &[(pblk_c, blk_c)], true)?;

                // 事务 2（撕裂 Descriptor 块：仅含头部 magic+DESCRIPTOR+seq0+1，后部全零 -> 无 LAST_TAG 且无 COMMIT_BLOCK）
                let torn_desc_phys = g.jbd2.journal_blocks[next_jblk as usize];
                let mut torn_desc = vec![0u8; BLOCK_SIZE_4K];
                put_be32(&mut torn_desc, 0, JBD2_MAGIC);
                put_be32(&mut torn_desc, 4, JBD2_DESCRIPTOR_BLOCK);
                put_be32(&mut torn_desc, 8, seq0.wrapping_add(1));
                page_cache::write_block_direct(ov_id, &overlay, torn_desc_phys, &torn_desc)
                    .map_err(VfsError::from)?;

                g.set_disk_sb_recover_raw()?;
                g.write_jbd2_superblock_direct(seq0, jstart)?;
                page_cache::flush_device_hw(ov_id, overlay.as_ref()).map_err(VfsError::from)?;
            }

            drop(demo_fs);
            page_cache::discard_device(ov_id);

            // 重挂载：必须容忍撕裂 Descriptor 尾、重放事务 1 并清零盘上 EXT4_INCOMPAT_RECOVER
            let recovered = Ext4Fs::mount(ov_id, Arc::clone(&overlay))?;
            let (_, _, _, _, jinfo) = recovered.summary();
            if jinfo.replayed_txns != 1 || jinfo.ignored_uncommitted != 1 || jinfo.start != 0 {
                return Err(VfsError::Corrupt("M9b JBD2 torn descriptor tail replay mismatch"));
            }

            let mut rbuf = [0u8; 32];
            let n = recovered.read_at("m9b_committed.txt", 0, &mut rbuf)?;
            if &rbuf[..n] != b"M9B-REPLAYED-OK!!!" {
                return Err(VfsError::Corrupt("M9b JBD2 replayed payload mismatch"));
            }

            // 直接读取磁盘块 0 校验 EXT4_INCOMPAT_RECOVER 已清零
            let mut blk0 = vec![0u8; BLOCK_SIZE_4K];
            overlay.read_sectors(0, &mut blk0).map_err(VfsError::from)?;
            let on_disk_incompat = le32(&blk0, EXT4_SUPER_OFFSET as usize + 0x60);
            if (on_disk_incompat & EXT4_INCOMPAT_RECOVER) != 0 {
                return Err(VfsError::Corrupt(
                    "M9b EXT4_INCOMPAT_RECOVER not cleared after replay",
                ));
            }
            Ok(())
        })();

        page_cache::discard_device(ov_id);
        unregister_device(ov_id);
        res
    }
}

