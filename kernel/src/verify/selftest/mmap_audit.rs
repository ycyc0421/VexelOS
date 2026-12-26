//! M14 深度安全审计回归自检（2.5a–2.5g：双 VMA W^X、64-inode 上限、配额、fork/msync、PROT_EXEC EBUSY、Checkout Fence、procfs 多句柄）。

use alloc::sync::Arc;

use crate::drivers::block;
use crate::fs::ext4::Ext4Fs;
use crate::fs::{page_cache, vfs::{self, VfsError}};
use crate::mm::address_space::{self, AddressSpace};
use crate::mm::buddy;
use crate::mm::slub;
use crate::mm::vma::VmaFlags;
use crate::sched;
use crate::sync::IrqSpinLock;
use crate::user::{self, cap, uaccess};

use super::{Arg, AsmProbeBuilder, Reg};

#[inline(never)]
pub(super) fn run_m14_audit_regressions(ext4: &Arc<Ext4Fs>) {
    // 2.5a [P0-1 / P2-2]: ActiveMmapInodeTable 64 槽位 Fail-Closed + 0o755 双 VMA W^X 反别名隔离
    {
        for i in 0..64u32 {
            ext4.inc_mmap_inode(9000 + i, false, false)
                .expect("M14 P0-1 inc_mmap_inode within 64-slot capacity");
        }
        assert_eq!(
            ext4.inc_mmap_inode(9064, false, false),
            Err(VfsError::NoSpace),
            "M14 P0-1 ActiveMmapInodeTable MUST fail closed with NoSpace past 64 inodes"
        );
        for i in 0..64u32 {
            ext4.dec_mmap_inode(9000 + i, false, false);
        }
        assert_eq!(ext4.active_mmap_inodes_count(), 0);

        let wx_path = "/mnt/ext4/.m14_probe_wx.bin";
        let _ = vfs::unlink(wx_path);
        vfs::write_all_with_mode(wx_path, &alloc::vec![0x90u8; 4096], 0o755)
            .expect("M14 seed 0o755 wx probe");

        let mut b = AsmProbeBuilder::new();
        let s_wx = b.intern(b"/mnt/ext4/.m14_probe_wx.bin\0");
        b.sub_rsp(64);
        b.syscall(2, &[Arg::Str(s_wx), Arg::Imm(2), Arg::Imm(0)]);
        b.expect_nonneg(1);
        b.save_rax(Reg::R12);
        b.syscall(2, &[Arg::Str(s_wx), Arg::Imm(0x10000), Arg::Imm(0)]);
        b.expect_nonneg(2);
        b.save_rax(Reg::R13);
        // Dir 1: RW MAP_SHARED -> blocks RX MAP_SHARED & MAP_PRIVATE (-13)
        b.syscall(206, &[Arg::Reg(Reg::R12), Arg::Imm(0), Arg::Imm(4096), Arg::Imm(3), Arg::Imm(1)]);
        b.expect_pos(3);
        b.save_rax(Reg::R14);
        b.syscall(206, &[Arg::Reg(Reg::R13), Arg::Imm(0), Arg::Imm(4096), Arg::Imm(5), Arg::Imm(1)]);
        b.expect_eq(-13, 4);
        b.syscall(206, &[Arg::Reg(Reg::R13), Arg::Imm(0), Arg::Imm(4096), Arg::Imm(5), Arg::Imm(2)]);
        b.expect_eq(-13, 5);
        b.syscall(11, &[Arg::Reg(Reg::R14), Arg::Imm(4096)]);
        b.expect_eq(0, 6);
        // Dir 2: RX MAP_SHARED -> blocks RW MAP_SHARED (-13)
        b.syscall(206, &[Arg::Reg(Reg::R13), Arg::Imm(0), Arg::Imm(4096), Arg::Imm(5), Arg::Imm(1)]);
        b.expect_pos(7);
        b.save_rax(Reg::R15);
        b.syscall(206, &[Arg::Reg(Reg::R12), Arg::Imm(0), Arg::Imm(4096), Arg::Imm(3), Arg::Imm(1)]);
        b.expect_eq(-13, 8);
        b.syscall(11, &[Arg::Reg(Reg::R15), Arg::Imm(4096)]);
        b.expect_eq(0, 9);
        b.syscall(3, &[Arg::Reg(Reg::R12)]);
        b.syscall(3, &[Arg::Reg(Reg::R13)]);
        b.exit(0);

        let wx_elf = b.finish_elf();
        let (_, wx_rc) = user::run_elf_bytes_and_wait("m14-wx-probe", &wx_elf)
            .expect("M14 run m14-wx-probe");
        assert_eq!(wx_rc, 0, "M14 P2-2 dual-VMA W^X anti-aliasing probe failed at step {}", wx_rc);
        assert_eq!(page_cache::mmap_pinned_pages(), 0);
        assert_eq!(ext4.active_mmap_inodes_count(), 0);
        vfs::unlink(wx_path).expect("M14 cleanup wx probe");
    }

    // 2.5b..2.5f: x86_64 专用内联机器码探针（RV64 上由同源 `/bin/mmap_demo.elf`、`/bin/contract_demo.elf`、`/bin/swarm_demo.elf` 及下方内核回归全覆盖）
    #[cfg(target_arch = "x86_64")]
    {
    // 2.5b [P0-2]: 紧配额沙箱 (mem_quota_pages=2) 映射 16 KiB MAP_SHARED 熔断 -12 + FilePrivate CoW 1:1 账本转移
    {
        let q_path = "/mnt/ext4/.m14_probe_quota.bin";
        let _ = vfs::unlink(q_path);
        vfs::write_all(q_path, &alloc::vec![0x51u8; 16384]).expect("M14 seed 16KiB quota probe");

        let mut b = AsmProbeBuilder::new();
        let s_q = b.intern(b"/mnt/ext4/.m14_probe_quota.bin\0");
        b.sub_rsp(64);
        b.syscall(204, &[Arg::Imm(3), Arg::Imm(2), Arg::Imm(0)]);
        b.expect_eq(2, 1);
        b.syscall(2, &[Arg::Str(s_q), Arg::Imm(2), Arg::Imm(0)]);
        b.expect_nonneg(2);
        b.save_rax(Reg::R12);
        b.syscall(206, &[Arg::Reg(Reg::R12), Arg::Imm(0), Arg::Imm(16384), Arg::Imm(3), Arg::Imm(1)]);
        b.expect_pos(3);
        b.save_rax(Reg::R14);
        b.raw(&[0x41, 0xC6, 0x06, 0x61]); // [r14] = 0x61
        for (off, val) in [(0x1000u32, 0x62u8), (0x2000, 0x63), (0x3000, 0x64)] {
            b.raw(&[0x41, 0xC6, 0x86]);
            b.raw(&off.to_le_bytes());
            b.raw(&[val]);
        }
        b.exit(0);

        let q_elf = b.finish_elf();
        let (_, q_rc) = user::run_elf_bytes_and_wait("m14-quota-probe", &q_elf)
            .expect("M14 run m14-quota-probe");
        assert_eq!(q_rc, -12, "M14 P0-2 tight-quota MAP_SHARED must terminate with -12, got {}", q_rc);
        sched::reap_exited();
        assert_eq!(page_cache::mmap_pinned_pages(), 0);
        assert_eq!(ext4.active_mmap_inodes_count(), 0);

        let q_meta = vfs::stat(q_path).expect("M14 stat quota probe");
        let (q_ino, q_dev_id, q_dev, q_sz) = ext4
            .open_mmap_info(".m14_probe_quota.bin", q_meta.ino)
            .expect("M14 open_mmap_info quota probe");
        let acct = Arc::new(address_space::SandboxMemAccount::new_unlimited());
        acct.tighten_quota(1).expect("M14 P0-2 tighten quota to 1");
        let as_lock = IrqSpinLock::new(
            AddressSpace::new_user_with_account(Arc::clone(&acct), false)
                .expect("M14 P0-2 CoW AddressSpace"),
        );
        let va_p = as_lock
            .lock()
            .alloc_file_vma(
                q_path, Arc::clone(ext4), q_dev_id, Arc::clone(&q_dev),
                q_ino, 0, 4096, q_sz, VmaFlags::READ | VmaFlags::WRITE, false,
            )
            .expect("M14 P0-2 alloc FilePrivate");
        address_space::handle_file_page_in(&as_lock, va_p, false).expect("M14 P0-2 fault read");
        assert_eq!((acct.used_pages(), page_cache::mmap_pinned_pages()), (1, 1));
        uaccess::copy_to_user(&as_lock, va_p, b"COW-1TO1")
            .expect("M14 P0-2 FilePrivate CoW with quota=1 must transfer charge");
        assert_eq!((acct.used_pages(), page_cache::mmap_pinned_pages()), (1, 0));
        as_lock.lock().munmap_range(va_p, 4096).expect("M14 P0-2 munmap FilePrivate");
        assert_eq!((acct.used_pages(), acct.vm_pages()), (0, 0));
        vfs::unlink(q_path).expect("M14 cleanup quota probe");
    }

    // 2.5c [P1-3]: fork 前/后存活父进程 PTE DIRTY 写 -> 子进程 MS_SYNC 即时落盘校验
    {
        let ms_path = "/mnt/ext4/.m14_probe_msync.bin";
        let _ = vfs::unlink(ms_path);
        vfs::write_all(ms_path, &alloc::vec![0x41u8; 8192]).expect("M14 seed 8KiB msync probe");
        let ms_meta = vfs::stat(ms_path).expect("M14 stat msync probe");
        let (ms_ino, ms_dev_id, ms_dev, ms_sz) = ext4
            .open_mmap_info(".m14_probe_msync.bin", ms_meta.ino)
            .expect("M14 open_mmap_info msync probe");
        let ms_pblk0 = ext4.resolve_mmap_block(ms_ino, 0, false).unwrap().unwrap();
        let ms_pblk1 = ext4.resolve_mmap_block(ms_ino, 1, false).unwrap().unwrap();
        page_cache::writeback_blocks_and_flush(ms_dev_id, ms_dev.as_ref(), &[ms_pblk0, ms_pblk1])
            .expect("M14 flush initial msync probe seed");
        assert!(!page_cache::is_block_dirty(ms_dev_id, ms_pblk0) && !page_cache::is_block_dirty(ms_dev_id, ms_pblk1));

        let mut b = AsmProbeBuilder::new();
        let s_ms = b.intern(b"/mnt/ext4/.m14_probe_msync.bin\0");
        b.sub_rsp(128);
        b.syscall(2, &[Arg::Str(s_ms), Arg::Imm(2), Arg::Imm(0)]);
        b.expect_nonneg(1);
        b.save_rax(Reg::R12);
        b.syscall(206, &[Arg::Reg(Reg::R12), Arg::Imm(0), Arg::Imm(8192), Arg::Imm(3), Arg::Imm(1)]);
        b.expect_pos(2);
        b.save_rax(Reg::R14);
        // 页 0 写 "PREFORK1", 页 1 只读调入保持干净
        b.raw(&[0x48, 0xB8]);
        b.raw(b"PREFORK1");
        b.raw(&[0x49, 0x89, 0x06, 0x41, 0x8A, 0x86, 0x00, 0x10, 0x00, 0x00]);
        b.syscall(22, &[Arg::Reg(Reg::Rsp)]);
        b.expect_eq(0, 3);
        b.syscall(22, &[Arg::RspOff(0x10)]);
        b.expect_eq(0, 4);
        b.syscall(57, &[]);
        b.expect_nonneg(5);
        let jnz_parent = b.jnz_rax_placeholder();
        // Child: read(r1) -> msync(8K, MS_SYNC=4) -> write(w2) -> exit(0)
        b.raw(&[0x48, 0x8B, 0x3C, 0x24]); // rdi = r1
        b.syscall(0, &[Arg::Reg(Reg::Rdi), Arg::RspOff(0x20), Arg::Imm(1)]);
        b.expect_eq(1, 10);
        b.syscall(26, &[Arg::Reg(Reg::R14), Arg::Imm(8192), Arg::Imm(4)]);
        b.expect_eq(0, 11);
        b.raw(&[0xC6, 0x44, 0x24, 0x20, 0x5A, 0x48, 0x8B, 0x7C, 0x24, 0x18]); // rdi = w2
        b.syscall(1, &[Arg::Reg(Reg::Rdi), Arg::RspOff(0x20), Arg::Imm(1)]);
        b.expect_eq(1, 12);
        b.exit(0);
        // Parent: write "LIVEP13!" -> write(w1) -> read(r2) -> waitpid -> exit(0)
        b.patch_jnz(jnz_parent);
        b.save_rax(Reg::R13);
        b.raw(&[0x48, 0xB8]);
        b.raw(b"LIVEP13!");
        b.raw(&[0x49, 0x89, 0x86, 0x00, 0x10, 0x00, 0x00]);
        b.raw(&[0xC6, 0x44, 0x24, 0x20, 0x47, 0x48, 0x8B, 0x7C, 0x24, 0x08]); // rdi = w1
        b.syscall(1, &[Arg::Reg(Reg::Rdi), Arg::RspOff(0x20), Arg::Imm(1)]);
        b.expect_eq(1, 20);
        b.raw(&[0x48, 0x8B, 0x7C, 0x24, 0x10]); // rdi = r2
        b.syscall(0, &[Arg::Reg(Reg::Rdi), Arg::RspOff(0x20), Arg::Imm(1)]);
        b.expect_eq(1, 21);
        b.syscall(61, &[Arg::Reg(Reg::R13), Arg::RspOff(0x28)]);
        b.raw(&[0x4C, 0x39, 0xE8]);
        b.fail_if_ne(22);
        b.raw(&[0x83, 0x7C, 0x24, 0x28, 0]);
        b.fail_if_ne(23);
        b.exit(0);

        let ms_elf = b.finish_elf();
        let (_, ms_rc) = user::run_elf_bytes_and_wait("m14-msync-probe", &ms_elf)
            .expect("M14 run m14-msync-probe");
        assert_eq!(ms_rc, 0, "M14 P1-3 live-parent fork+msync probe failed at step {}", ms_rc);

        let (mut raw_blk0, mut raw_blk1) = (alloc::vec![0u8; 4096], alloc::vec![0u8; 4096]);
        ms_dev.read_sectors(ms_pblk0 * block::SECTORS_PER_4K, &mut raw_blk0).unwrap();
        ms_dev.read_sectors(ms_pblk1 * block::SECTORS_PER_4K, &mut raw_blk1).unwrap();
        assert_eq!(&raw_blk0[0..8], b"PREFORK1");
        assert_eq!(&raw_blk1[0..8], b"LIVEP13!");

        // 同步验证父 AddressSpace 存活且未 munmap 时，子进程 prepare_msync(MS_SYNC) 即刻刷新裸盘
        let parent_as = IrqSpinLock::new(AddressSpace::new_user().unwrap());
        let va_ms = parent_as
            .lock()
            .alloc_file_vma(
                ms_path, Arc::clone(ext4), ms_dev_id, Arc::clone(&ms_dev),
                ms_ino, 0, 4096, ms_sz, VmaFlags::READ | VmaFlags::WRITE, true,
            )
            .unwrap();
        uaccess::copy_to_user(&parent_as, va_ms + 16, b"STILL-ALIVE-SYNC").unwrap();
        let mut child_as = parent_as.lock().clone_cow().unwrap();
        let (d_id, d_dev, d_blks) = child_as.prepare_msync(va_ms, 4096, true).unwrap().unwrap();
        page_cache::writeback_blocks_and_flush(d_id, d_dev.as_ref(), &d_blks).unwrap();
        ms_dev.read_sectors(ms_pblk0 * block::SECTORS_PER_4K, &mut raw_blk0).unwrap();
        assert_eq!(&raw_blk0[16..32], b"STILL-ALIVE-SYNC");
        drop(child_as);
        drop(parent_as);
        assert_eq!((page_cache::mmap_pinned_pages(), ext4.active_mmap_inodes_count()), (0, 0));
        vfs::unlink(ms_path).expect("M14 cleanup msync probe");
    }

    // 2.5d [P0-03]: PROT_EXEC mmap 活跃期间 SYS_WRITE 与可写 SYS_OPEN 返回 EBUSY (-16)，munmap 后恢复
    {
        let p03_path = "/mnt/ext4/.m14_probe_p03.bin";
        let _ = vfs::unlink(p03_path);
        vfs::write_all_with_mode(p03_path, &alloc::vec![0x90u8; 4096], 0o755)
            .expect("M14 P0-03 seed 0o755");

        let mut b = AsmProbeBuilder::new();
        let s_p03 = b.intern(b"/mnt/ext4/.m14_probe_p03.bin\0");
        b.sub_rsp(64);
        b.raw(&[0xC7, 0x04, 0x24, b'P', b'0', b'3', b'!']);
        b.syscall(2, &[Arg::Str(s_p03), Arg::Imm(2), Arg::Imm(0)]);
        b.expect_nonneg(1);
        b.save_rax(Reg::R12);
        b.syscall(2, &[Arg::Str(s_p03), Arg::Imm(0x10000), Arg::Imm(0)]);
        b.expect_nonneg(2);
        b.save_rax(Reg::R13);
        b.syscall(206, &[Arg::Reg(Reg::R13), Arg::Imm(0), Arg::Imm(4096), Arg::Imm(5), Arg::Imm(2)]);
        b.expect_pos(3);
        b.save_rax(Reg::R14);
        b.syscall(1, &[Arg::Reg(Reg::R12), Arg::Reg(Reg::Rsp), Arg::Imm(4)]);
        b.expect_eq(-16, 4);
        for (idx, &oflags) in [1u32, 2, 0x202].iter().enumerate() {
            b.syscall(2, &[Arg::Str(s_p03), Arg::Imm(oflags), Arg::Imm(0)]);
            b.expect_eq(-16, 5 + (idx as u8));
        }
        b.syscall(11, &[Arg::Reg(Reg::R14), Arg::Imm(4096)]);
        b.expect_eq(0, 9);
        b.syscall(1, &[Arg::Reg(Reg::R12), Arg::Reg(Reg::Rsp), Arg::Imm(4)]);
        b.expect_eq(4, 10);
        b.syscall(2, &[Arg::Str(s_p03), Arg::Imm(1), Arg::Imm(0)]);
        b.expect_nonneg(11);
        b.syscall(3, &[Arg::Reg(Reg::Rax)]);
        b.syscall(3, &[Arg::Reg(Reg::R12)]);
        b.syscall(3, &[Arg::Reg(Reg::R13)]);
        b.exit(0);

        let p03_elf = b.finish_elf();
        let (_, p03_rc) = user::run_elf_bytes_and_wait("m14-p03-exec-wx", &p03_elf)
            .expect("M14 P0-03 run m14-p03-exec-wx");
        assert_eq!(p03_rc, 0, "M14 P0-03 PROT_EXEC write/open EBUSY failed at step {}", p03_rc);
        let mut head = [0u8; 4];
        assert_eq!(vfs::read_at(p03_path, 0, &mut head).unwrap(), 4);
        assert_eq!(&head, b"P03!");
        assert_eq!((page_cache::mmap_pinned_pages(), ext4.active_mmap_inodes_count()), (0, 0));
        vfs::unlink(p03_path).expect("M14 P0-03 cleanup");
    }

    // 2.5e [P1-01 / P1-02]: 宿主 MAP_SHARED 写触发 /wt Fence 遮蔽 + 活跃 mmap 下 WT_OP_APPLY Phase 1 原子 EBUSY
    {
        use crate::agent::checkout;

        let wt_base = "/mnt/ext4/.m14_probe_wt";
        let (cache_host, src_a_host, src_b_host) = (
            "/mnt/ext4/.m14_probe_wt/dep.o",
            "/mnt/ext4/.m14_probe_wt/a.txt",
            "/mnt/ext4/.m14_probe_wt/b.txt",
        );
        for p in [cache_host, src_a_host, src_b_host, wt_base] {
            let _ = vfs::unlink(p);
        }
        vfs::mkdir(wt_base, 0o755).expect("M14 P1-01/02 mkdir wt_base");
        for (path, fill, head) in [
            (cache_host, 0u8, b"CACHE-V1" as &[u8]),
            (src_a_host, b'.', b"SRC-A-ORIG"),
            (src_b_host, b'.', b"SRC-B-ORIG"),
        ] {
            let mut seed = alloc::vec![fill; 4096];
            seed[..head.len()].copy_from_slice(head);
            vfs::write_all(path, &seed).unwrap();
        }

        let mut b = AsmProbeBuilder::new();
        let s_name = b.intern(b"m14p11\0");
        let s_base = b.intern(b"/mnt/ext4/.m14_probe_wt\0");
        let s_dep = b.intern(b"dep.o\0");
        let s_hdep = b.intern(b"/mnt/ext4/.m14_probe_wt/dep.o\0");
        let s_a = b.intern(b"a.txt\0");
        let s_b = b.intern(b"b.txt\0");
        let s_new_a = b.intern(b"SRC-A-NEW!");
        let s_new_b = b.intern(b"SRC-B-NEW!");
        let s_ha = b.intern(b"/mnt/ext4/.m14_probe_wt/a.txt\0");
        let s_hb = b.intern(b"/mnt/ext4/.m14_probe_wt/b.txt\0");
        b.sub_rsp(128);

        // 1-2. wt_create -> r12; WT_OP_OPEN("dep.o") succeeds before host mmap write
        b.syscall(210, &[Arg::Str(s_name), Arg::Str(s_base), Arg::Imm(0)]);
        b.expect_pos(1);
        b.save_rax(Reg::R12);
        b.syscall(211, &[Arg::Reg(Reg::R12), Arg::Imm(1), Arg::Str(s_dep), Arg::Imm(0), Arg::Imm(0)]);
        b.expect_nonneg(2);
        b.syscall(3, &[Arg::Reg(Reg::Rax)]);
        // 3-4. Host MAP_SHARED|PROT_WRITE write to dep.o -> active Checkout immediately masked with ENOENT (-2)
        b.syscall(2, &[Arg::Str(s_hdep), Arg::Imm(2), Arg::Imm(0)]);
        b.expect_nonneg(3);
        b.save_rax(Reg::R13);
        b.syscall(206, &[Arg::Reg(Reg::R13), Arg::Imm(0), Arg::Imm(4096), Arg::Imm(3), Arg::Imm(1)]);
        b.expect_pos(4);
        b.save_rax(Reg::R14);
        b.raw(&[0x48, 0xB8]);
        b.raw(b"CACHE-V2");
        b.raw(&[0x49, 0x89, 0x06]);
        b.syscall(211, &[Arg::Reg(Reg::R12), Arg::Imm(1), Arg::Str(s_dep), Arg::Imm(0), Arg::Imm(0)]);
        b.expect_eq(-2, 5);
        b.syscall(11, &[Arg::Reg(Reg::R14), Arg::Imm(4096)]);
        b.expect_eq(0, 6);
        b.syscall(3, &[Arg::Reg(Reg::R13)]);
        // 5. Modify a.txt and b.txt inside Checkout
        for (rel, new_s, s_open, s_wr) in [(s_a, s_new_a, 7u8, 8u8), (s_b, s_new_b, 9u8, 10u8)] {
            b.syscall(211, &[Arg::Reg(Reg::R12), Arg::Imm(1), Arg::Str(rel), Arg::Imm(1), Arg::Imm(0)]);
            b.expect_nonneg(s_open);
            b.save_rax(Reg::R13);
            b.syscall(1, &[Arg::Reg(Reg::R13), Arg::Str(new_s), Arg::Imm(10)]);
            b.expect_eq(10, s_wr);
            b.syscall(3, &[Arg::Reg(Reg::R13)]);
        }
        // 6-8. Pin host b.txt RO mmap -> WT_OP_APPLY returns EBUSY (-16) without mutating a.txt ("ORIG")
        b.syscall(2, &[Arg::Str(s_hb), Arg::Imm(0), Arg::Imm(0)]);
        b.expect_nonneg(11);
        b.save_rax(Reg::R13);
        b.syscall(206, &[Arg::Reg(Reg::R13), Arg::Imm(0), Arg::Imm(4096), Arg::Imm(1), Arg::Imm(2)]);
        b.expect_pos(12);
        b.save_rax(Reg::R14);
        b.syscall(211, &[Arg::Reg(Reg::R12), Arg::Imm(5), Arg::Imm(0), Arg::Imm(0), Arg::Imm(0)]);
        b.expect_eq(-16, 13);
        b.syscall(2, &[Arg::Str(s_ha), Arg::Imm(0), Arg::Imm(0)]);
        b.expect_nonneg(14);
        b.save_rax(Reg::R15);
        b.syscall(0, &[Arg::Reg(Reg::R15), Arg::Reg(Reg::Rsp), Arg::Imm(10)]);
        b.expect_eq(10, 15);
        b.syscall(3, &[Arg::Reg(Reg::R15)]);
        b.raw(&[0x81, 0x7C, 0x24, 0x06, b'O', b'R', b'I', b'G']);
        b.fail_if_ne(16);
        // 9. Unpin b.txt -> WT_OP_APPLY commits 2 files -> WT_OP_DISCARD(sync_free=true)
        b.syscall(11, &[Arg::Reg(Reg::R14), Arg::Imm(4096)]);
        b.expect_eq(0, 17);
        b.syscall(3, &[Arg::Reg(Reg::R13)]);
        b.syscall(211, &[Arg::Reg(Reg::R12), Arg::Imm(5), Arg::Imm(0), Arg::Imm(0), Arg::Imm(0)]);
        b.expect_eq(2, 18);
        b.syscall(211, &[Arg::Reg(Reg::R12), Arg::Imm(6), Arg::Imm(2), Arg::Imm(0), Arg::Imm(0)]);
        b.expect_eq(0, 19);
        b.exit(0);

        let wt_elf = b.finish_elf();
        let (_, wt_rc) = user::run_elf_bytes_and_wait("m14-p11-p12-wt", &wt_elf)
            .expect("M14 P1-01/02 run m14-p11-p12-wt");
        assert_eq!(wt_rc, 0, "M14 P1-01/02 fence & apply EBUSY failed at step {}", wt_rc);
        let (mut va, mut vb) = ([0u8; 10], [0u8; 10]);
        assert_eq!(vfs::read_at(src_a_host, 0, &mut va).unwrap(), 10);
        assert_eq!(vfs::read_at(src_b_host, 0, &mut vb).unwrap(), 10);
        assert_eq!((&va, &vb), (b"SRC-A-NEW!", b"SRC-B-NEW!"));
        for p in [cache_host, src_a_host, src_b_host, wt_base] {
            vfs::unlink(p).unwrap();
        }
        checkout::clear_host_change_log_prefix(wt_base);
    }

    // 2.5f [P1-03]: 有限配额沙箱 SYS_FEXECVE 超额 ELF 被拦截返回 ENOMEM (-12) 且零账本泄漏
    {
        let big_elf_path = "/mnt/ext4/.m14_probe_big.elf";
        let _ = vfs::unlink(big_elf_path);
        // 复用合成 ELF（PHDR 0 = PT_LOAD, PHDR 1 = PT_NOTE）再追加 PHDR 2（16 页 .bss PT_LOAD：1p text + 16p bss + 4p stack = 21p > quota 8）
        let mut big_img = super::build_synthetic_elf64(&[0x31, 0xFF, 0xB8, 60, 0, 0, 0, 0x0F, 0x05, 0xEB, 0xFE]);
        big_img[56..58].copy_from_slice(&3u16.to_le_bytes());
        big_img[176..180].copy_from_slice(&1u32.to_le_bytes());
        big_img[180..184].copy_from_slice(&6u32.to_le_bytes());
        big_img[184..192].copy_from_slice(&0x1000u64.to_le_bytes());
        big_img[192..200].copy_from_slice(&0x0041_0000u64.to_le_bytes());
        big_img[200..208].copy_from_slice(&0x0041_0000u64.to_le_bytes());
        big_img[216..224].copy_from_slice(&(16u64 * 4096).to_le_bytes());
        big_img[224..232].copy_from_slice(&0x1000u64.to_le_bytes());
        vfs::write_all_with_mode(big_elf_path, &big_img, 0o755).expect("M14 P1-03 write big_elf");

        let audit_before_p13 = cap::audit_stats();
        let mut b = AsmProbeBuilder::new();
        let s_big = b.intern(b"/mnt/ext4/.m14_probe_big.elf\0");
        b.sub_rsp(96);
        b.raw(&[0x48, 0xC7, 0x04, 0x24, 0, 0, 0, 0]);
        b.syscall(2, &[Arg::Str(s_big), Arg::Imm(0x10000), Arg::Imm(0)]);
        b.expect_nonneg(1);
        b.save_rax(Reg::R12);
        b.syscall(204, &[Arg::Imm(3), Arg::Imm(8), Arg::Imm(0)]);
        b.expect_eq(8, 2);
        b.syscall(203, &[]);
        b.expect_eq(0, 3);
        b.syscall(205, &[Arg::Reg(Reg::R12), Arg::Reg(Reg::Rsp), Arg::Reg(Reg::Rsp)]);
        b.expect_eq(-12, 4);
        b.syscall(204, &[Arg::Imm(4), Arg::RspOff(0x10), Arg::Imm(0)]);
        b.expect_eq(0, 5);
        b.raw(&[0x83, 0x7C, 0x24, 0x14, 0]);
        b.fail_if_ne(6);
        b.raw(&[0x83, 0x7C, 0x24, 0x18, 0]);
        b.fail_if_ne(7);
        b.syscall(3, &[Arg::Reg(Reg::R12)]);
        b.exit(0);

        let p13_elf = b.finish_elf();
        let (_, p13_rc) = user::run_elf_bytes_and_wait("m14-p13-fexecve", &p13_elf)
            .expect("M14 P1-03 run m14-p13-fexecve");
        assert_eq!(p13_rc, 0, "M14 P1-03 finite-quota SYS_FEXECVE failed at step {}", p13_rc);
        assert!(cap::audit_stats().total_events > audit_before_p13.total_events);
        vfs::unlink(big_elf_path).expect("M14 P1-03 cleanup big_elf");
    }
    }

    // 2.5g [P2-02]: 多打开句柄交错分块读取 /proc/* 且中途提前关闭时无串流撕裂且内核堆零滞留
    {
        sched::reap_exited();
        buddy::drain_deferred_refcount_releases();
        let slub_p22_before = slub::snapshot();

        #[cfg(target_arch = "x86_64")]
        {
            let mut b = AsmProbeBuilder::new();
            let s_slab = b.intern(b"/proc/slabinfo\0");
            let s_sched = b.intern(b"/proc/schedstat\0");
            b.sub_rsp(128);
            for (s, dst, step) in [(s_slab, Reg::R12, 1u8), (s_slab, Reg::R13, 2), (s_sched, Reg::R14, 3)] {
                b.syscall(2, &[Arg::Str(s), Arg::Imm(0), Arg::Imm(0)]);
                b.expect_nonneg(step);
                b.save_rax(dst);
            }
            b.syscall(0, &[Arg::Reg(Reg::R12), Arg::Reg(Reg::Rsp), Arg::Imm(23)]);
            b.expect_eq(23, 4);
            b.syscall(0, &[Arg::Reg(Reg::R13), Arg::RspOff(0x20), Arg::Imm(19)]);
            b.expect_eq(19, 5);
            b.syscall(0, &[Arg::Reg(Reg::R14), Arg::RspOff(0x40), Arg::Imm(31)]);
            b.expect_eq(31, 6);
            b.syscall(3, &[Arg::Reg(Reg::R13)]);
            b.expect_eq(0, 7);
            b.syscall(3, &[Arg::Reg(Reg::R14)]);
            b.expect_eq(0, 8);
            b.syscall(0, &[Arg::Reg(Reg::R12), Arg::RspOff(23), Arg::Imm(9)]);
            b.expect_eq(9, 9);
            b.raw(&[0x81, 0x7C, 0x24, 24, b'(', b'V', b'e', b'x']);
            b.fail_if_ne(10);
            b.syscall(3, &[Arg::Reg(Reg::R12)]);
            b.exit(0);

            let p22_elf = b.finish_elf();
            let (_, p22_rc) = user::run_elf_bytes_and_wait("m14-p22-procfs", &p22_elf)
                .expect("M14 P2-02 run m14-p22-procfs");
            drop(p22_elf);
            assert_eq!(p22_rc, 0, "M14 P2-02 Ring 3 multi-FD /proc read failed at step {}", p22_rc);
        }

        // 内核侧双 OpenFileInner 交错逐 17 字节分块读完整 /proc/schedstat + 提前 drop 句柄 B，校验全流零撕裂
        {
            let r = vfs::resolve_from("/", "/proc/schedstat").expect("resolve /proc/schedstat");
            let m = r.fs.lookup(&r.rel_path).expect("lookup /proc/schedstat");
            let mk = || cap::OpenFileInner {
                fs: Arc::clone(&r.fs),
                mountpoint: r.mountpoint.clone(),
                rel_path: r.rel_path.clone(),
                ino: m.ino,
                file_type: m.file_type,
                offset: 0,
                open_flags: 0,
                proc_snapshot: None,
                dir_cursor: 0,
                virtual_path: None,
            };
            let (mut h_a, mut h_b) = (mk(), mk());
            let (mut stream_a, mut tmp_a, mut tmp_b) = (alloc::vec::Vec::new(), [0u8; 17], [0u8; 13]);
            let na0 = h_a.fs.read_bound_with_snapshot(&h_a.rel_path, h_a.ino, h_a.offset, &mut tmp_a, &mut h_a.proc_snapshot).unwrap();
            h_a.offset += na0 as u64;
            stream_a.extend_from_slice(&tmp_a[..na0]);
            let expected_full = alloc::string::String::from(h_a.proc_snapshot.as_deref().unwrap());

            sched::yield_now();
            let nb0 = h_b.fs.read_bound_with_snapshot(&h_b.rel_path, h_b.ino, h_b.offset, &mut tmp_b, &mut h_b.proc_snapshot).unwrap();
            assert_eq!(nb0, tmp_b.len());
            assert!(h_b.proc_snapshot.is_some());
            drop(h_b);

            loop {
                let n = h_a.fs.read_bound_with_snapshot(&h_a.rel_path, h_a.ino, h_a.offset, &mut tmp_a, &mut h_a.proc_snapshot).unwrap();
                if n == 0 {
                    break;
                }
                h_a.offset += n as u64;
                stream_a.extend_from_slice(&tmp_a[..n]);
            }
            assert!(h_a.proc_snapshot.is_none());
            assert_eq!(stream_a.as_slice(), expected_full.as_bytes());
        }

        sched::reap_exited();
        buddy::drain_deferred_refcount_releases();
        let slub_p22_after = slub::snapshot();
        assert_eq!(slub_p22_after.total_active_objects, slub_p22_before.total_active_objects);
        assert_eq!(slub_p22_after.large_active_pages, slub_p22_before.large_active_pages);
    }
}

#[inline(never)]
fn alloc_boxed_user_as() -> alloc::boxed::Box<IrqSpinLock<AddressSpace>> {
    alloc::boxed::Box::new(IrqSpinLock::new(
        AddressSpace::new_user().expect("Slice A AddressSpace::new_user"),
    ))
}

#[inline(never)]
fn mount_arc_ext4(dev_id: u32, dev: Arc<dyn block::BlockDevice>) -> Arc<Ext4Fs> {
    Arc::new(Ext4Fs::mount(dev_id, dev).expect("Slice A mount sandbox ext4"))
}

#[inline(never)]
fn slub_active_counts() -> (usize, usize) {
    let s = slub::snapshot();
    (s.total_active_objects, s.large_active_pages)
}

#[inline(never)]
fn slice_a_test_p1_1() {
    use core::sync::atomic::{AtomicBool, Ordering};
    use crate::drivers::block::{
        BLOCK_SIZE_4K, BlockDevice, BlockError, RamDisk, register_device, unregister_device,
    };

    struct P11ReadFailDev {
        ram: RamDisk,
        fail_reads: AtomicBool,
    }
    impl BlockDevice for P11ReadFailDev {
        fn name(&self) -> &str {
            "slice-a-p11-dev"
        }
        fn sector_count(&self) -> u64 {
            self.ram.sector_count()
        }
        fn read_only(&self) -> bool {
            false
        }
        fn read_sectors(&self, lba: u64, buf: &mut [u8]) -> Result<(), BlockError> {
            if self.fail_reads.load(Ordering::Acquire) {
                return Err(BlockError::IoError);
            }
            self.ram.read_sectors(lba, buf)
        }
        fn write_sectors(&self, lba: u64, buf: &[u8]) -> Result<(), BlockError> {
            self.ram.write_sectors(lba, buf)
        }
        fn flush(&self) -> Result<(), BlockError> {
            self.ram.flush()
        }
    }

    vfs::sync_all().expect("Slice A P1-1 pre-sync");
    let orig_policy = page_cache::current_policy();
    let orig_cap = page_cache::stats().capacity;

    let p11_dev = Arc::new(P11ReadFailDev {
        ram: RamDisk::new_zeroed("slice-a-p11-ram", 8 * BLOCK_SIZE_4K),
        fail_reads: AtomicBool::new(false),
    });
    let p11_trait: Arc<dyn BlockDevice> = p11_dev.clone();
    let p11_id = register_device(p11_trait.clone(), "ramdisk-test", "raw");

    page_cache::set_policy(page_cache::CachePolicy::Lru);
    page_cache::set_capacity(4).expect("Slice A P1-1 shrink capacity to 4");

    let mut tmp_blk = alloc::vec![0u8; BLOCK_SIZE_4K];
    for blk in 0..4u64 {
        page_cache::read_block(p11_id, &p11_trait, blk, &mut tmp_blk)
            .expect("Slice A P1-1 warm 4-page cache");
    }
    let victim_pa = page_cache::query_block_frame_pa(p11_id, 0)
        .expect("Slice A P1-1 victim block 0 must reside in PageCache");
    // 模拟 #PF CoW 已解钉 PageCache (mmap_pinned == 0) 但 Buddy 引用仍在 DEFERRED_REF_RELEASES 中 (refcount == 2)
    assert_eq!(
        buddy::inc_page_refcount(victim_pa),
        2,
        "Slice A P1-1 victim frame refcount must be 2"
    );
    for blk in 1..4u64 {
        page_cache::read_block(p11_id, &p11_trait, blk, &mut tmp_blk)
            .expect("Slice A P1-1 refresh blocks 1..3");
    }

    p11_dev.fail_reads.store(true, Ordering::Release);
    let read_err = page_cache::read_block(p11_id, &p11_trait, 4, &mut tmp_blk);
    assert_eq!(
        read_err,
        Err(BlockError::IoError),
        "Slice A P1-1 read failure rollback must return IoError without Panic"
    );
    assert_eq!(
        buddy::try_page_refcount(victim_pa),
        Ok(1),
        "Slice A P1-1 rollback must decrement victim refcount 2 -> 1 without premature free"
    );
    assert_eq!(
        buddy::dec_page_refcount_and_free(victim_pa),
        0,
        "Slice A P1-1 simulated deferred ref release must drop refcount 1 -> 0 and free frame"
    );

    page_cache::set_capacity(orig_cap).expect("Slice A P1-1 restore capacity");
    page_cache::set_policy(orig_policy);
    page_cache::discard_device(p11_id);
    unregister_device(p11_id);
}

#[inline(never)]
fn slice_a_test_p2_1() {
    use crate::drivers::block::{
        BLOCK_SIZE_4K, BlockDevice, RamDisk, register_device, unregister_device,
    };

    let p21_dev: Arc<dyn BlockDevice> =
        Arc::new(RamDisk::new_zeroed("slice-a-p21-ram", 2 * BLOCK_SIZE_4K));
    let p21_id = register_device(p21_dev.clone(), "ramdisk-test", "raw");

    // (a) 模拟 #PF CoW 争用慢路径真实入队 DEFERRED_MMAP_UNPINS (mark_dirty=false) -> discard_block 排空扣减并清脏摘除
    let pinned_pa = page_cache::pin_block_frame(p21_id, &p21_dev, 0)
        .expect("Slice A P2-1 pin_block_frame blk 0");
    assert!(page_cache::mark_block_dirty(p21_id, 0));
    assert!(page_cache::is_block_dirty(p21_id, 0));
    assert_eq!(page_cache::block_mmap_pin_count(p21_id, 0), 1);
    assert_eq!(page_cache::debug_deferred_mmap_unpin_counts_for_test(), (0, 0));

    assert!(
        page_cache::debug_enqueue_deferred_mmap_unpin_for_test(p21_id, 0, false),
        "Slice A R2-P2-2 enqueue deferred unpin blk 0"
    );
    assert_eq!(
        page_cache::debug_deferred_mmap_unpin_counts_for_test(),
        (1, 1),
        "Slice A R2-P2-2 DEFERRED_MMAP_UNPINS must hold 1 queued entry before drain"
    );
    assert_eq!(buddy::dec_page_refcount_and_free(pinned_pa), 1);

    page_cache::discard_block(p21_id, 0);
    assert_eq!(
        page_cache::debug_deferred_mmap_unpin_counts_for_test(),
        (0, 0),
        "Slice A R2-P2-2 discard_block must drain DEFERRED_MMAP_UNPINS and reset reserved==0"
    );
    assert!(
        !page_cache::is_block_dirty(p21_id, 0),
        "Slice A P2-1 discard_block must clear dirty state after deferred unpin"
    );
    assert!(
        page_cache::query_block_frame_pa(p21_id, 0).is_none(),
        "Slice A P2-1 discard_block must evict unpinned block"
    );
    assert_eq!(page_cache::mmap_pinned_pages(), 0);

    // (b) 模拟真实入队 DEFERRED_MMAP_UNPINS (mark_dirty=true) -> mmap_pinned_pages() 触发排空循环并传播脏位
    let pinned_pa1 = page_cache::pin_block_frame(p21_id, &p21_dev, 1)
        .expect("Slice A R2-P2-2 pin_block_frame blk 1");
    assert!(!page_cache::is_block_dirty(p21_id, 1));
    assert!(
        page_cache::debug_enqueue_deferred_mmap_unpin_for_test(p21_id, 1, true),
        "Slice A R2-P2-2 enqueue deferred dirty unpin blk 1"
    );
    assert_eq!(page_cache::debug_deferred_mmap_unpin_counts_for_test(), (1, 1));
    assert_eq!(buddy::dec_page_refcount_and_free(pinned_pa1), 1);

    assert_eq!(
        page_cache::mmap_pinned_pages(),
        0,
        "Slice A R2-P2-2 mmap_pinned_pages must drain DEFERRED_MMAP_UNPINS to 0"
    );
    assert_eq!(page_cache::debug_deferred_mmap_unpin_counts_for_test(), (0, 0));
    assert!(
        page_cache::is_block_dirty(p21_id, 1),
        "Slice A R2-P2-2 drain_deferred_mmap_unpins must propagate mark_dirty on valid slot"
    );
    page_cache::discard_block(p21_id, 1);
    assert!(!page_cache::is_block_dirty(p21_id, 1));
    assert!(page_cache::query_block_frame_pa(p21_id, 1).is_none());

    page_cache::discard_device(p21_id);
    unregister_device(p21_id);
}

#[inline(never)]
fn slice_a_test_p1_2(lower_dev: &Arc<dyn block::BlockDevice>) {
    use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
    use crate::drivers::block::{
        BLOCK_SIZE_4K, BlockDevice, BlockError, OverlayBlockDevice, SECTOR_SIZE, register_device,
        unregister_device,
    };
    use crate::fs::vfs::Filesystem;

    struct P12WriteFailDev {
        inner: Arc<OverlayBlockDevice>,
        armed: AtomicBool,
        flushes_seen: AtomicU32,
        fail_after_flushes: AtomicU32,
        fail_read_lba: AtomicU64,
    }
    impl BlockDevice for P12WriteFailDev {
        fn name(&self) -> &str {
            "slice-a-p12-fault"
        }
        fn sector_count(&self) -> u64 {
            self.inner.sector_count()
        }
        fn read_only(&self) -> bool {
            false
        }
        fn read_sectors(&self, lba: u64, buf: &mut [u8]) -> Result<(), BlockError> {
            let bad_lba = self.fail_read_lba.load(Ordering::Acquire);
            let secs = (buf.len() / SECTOR_SIZE) as u64;
            if bad_lba != u64::MAX
                && lba < bad_lba.saturating_add(8)
                && lba.saturating_add(secs) > bad_lba
            {
                return Err(BlockError::IoError);
            }
            self.inner.read_sectors(lba, buf)
        }
        fn write_sectors(&self, lba: u64, buf: &[u8]) -> Result<(), BlockError> {
            if self.armed.load(Ordering::Acquire)
                && self.flushes_seen.load(Ordering::Acquire)
                    >= self.fail_after_flushes.load(Ordering::Acquire)
            {
                return Err(BlockError::IoError);
            }
            self.inner.write_sectors(lba, buf)
        }
        fn flush(&self) -> Result<(), BlockError> {
            if self.armed.load(Ordering::Acquire) {
                self.flushes_seen.fetch_add(1, Ordering::AcqRel);
            }
            self.inner.flush()
        }
    }

    let ov = Arc::new(OverlayBlockDevice::new(
        "slice-a-p12-ov",
        Arc::clone(lower_dev),
    ));
    let fdev = Arc::new(P12WriteFailDev {
        inner: ov,
        armed: AtomicBool::new(false),
        flushes_seen: AtomicU32::new(0),
        fail_after_flushes: AtomicU32::new(0),
        fail_read_lba: AtomicU64::new(u64::MAX),
    });
    let fdev_trait: Arc<dyn BlockDevice> = fdev.clone();
    let ov_id = register_device(fdev_trait.clone(), "fault-overlay", "ext4");

    {
        let sb_fs = mount_arc_ext4(ov_id, fdev_trait.clone());
        sb_fs
            .create("p12_probe.bin", 0o644)
            .expect("Slice A P1-2 create p12_probe.bin");
        let mut seed = alloc::vec![0x42u8; BLOCK_SIZE_4K];
        seed[..24].copy_from_slice(b"CLEAN-BEFORE-IMAGE-P12!!");
        sb_fs
            .write_at("p12_probe.bin", 0, &seed)
            .expect("Slice A P1-2 write clean seed");
        sb_fs.sync().expect("Slice A P1-2 sync seed");

        let pmeta = sb_fs.lookup("p12_probe.bin").expect("Slice A P1-2 lookup");
        let (ino_u32, _, _, fsz) = sb_fs
            .open_mmap_info("p12_probe.bin", pmeta.ino)
            .expect("Slice A P1-2 open_mmap_info");
        let pblk0 = sb_fs
            .resolve_mmap_block(ino_u32, 0, false)
            .expect("Slice A P1-2 resolve_mmap_block")
            .expect("Slice A P1-2 block 0 allocated");

        let as_lock = alloc_boxed_user_as();

        // Part A: 干净 mmap_pinned 页遭遇 WAL write_at Step 1 失败 -> 立即重载盘上干净 before-image
        let va_ro = as_lock
            .lock()
            .alloc_file_vma(
                "/mnt/ext4/p12_probe.bin",
                Arc::clone(&sb_fs),
                ov_id,
                Arc::clone(&fdev_trait),
                ino_u32,
                0,
                4096,
                fsz,
                VmaFlags::READ,
                false,
            )
            .expect("Slice A P1-2 alloc FilePrivate RO");
        address_space::handle_file_page_in(&as_lock, va_ro, false)
            .expect("Slice A P1-2 page-in FilePrivate RO");
        assert_eq!(page_cache::block_mmap_pin_count(ov_id, pblk0), 1);
        assert!(!page_cache::is_block_dirty(ov_id, pblk0));

        fdev.flushes_seen.store(0, Ordering::Release);
        fdev.fail_after_flushes.store(0, Ordering::Release);
        fdev.armed.store(true, Ordering::Release);

        let ghost = alloc::vec![0xEEu8; BLOCK_SIZE_4K];
        assert!(
            sb_fs.write_at("p12_probe.bin", 0, &ghost).is_err(),
            "Slice A P1-2 fault-injected write_at must fail"
        );
        fdev.armed.store(false, Ordering::Release);

        assert!(
            !page_cache::is_block_dirty(ov_id, pblk0),
            "Slice A P1-2 reloaded block must be clean"
        );
        assert_eq!(page_cache::wal_pinned_count(ov_id), 0);
        let mut mmap_read = [0u8; 24];
        uaccess::copy_from_user(&as_lock, va_ro, &mut mmap_read)
            .expect("Slice A P1-2 uaccess read after abort");
        assert_eq!(
            &mmap_read, b"CLEAN-BEFORE-IMAGE-P12!!",
            "Slice A P1-2 mmap_pinned frame leaked uncommitted WAL bytes!"
        );
        let mut fs_read = [0u8; 24];
        assert_eq!(sb_fs.read_at("p12_probe.bin", 0, &mut fs_read), Ok(24));
        assert_eq!(
            &fs_read, b"CLEAN-BEFORE-IMAGE-P12!!",
            "Slice A P1-2 PageCache read_at leaked uncommitted WAL bytes!"
        );
        as_lock
            .lock()
            .munmap_range(va_ro, 4096)
            .expect("Slice A P1-2 munmap RO");

        // Part B: 活跃可写 MAP_SHARED 承载未刷盘脏修改 -> WAL 事务先行刷盘既有脏页，随后事务失败回滚时不抹掉 MAP_SHARED 修改
        let va_rw = as_lock
            .lock()
            .alloc_file_vma(
                "/mnt/ext4/p12_probe.bin",
                Arc::clone(&sb_fs),
                ov_id,
                Arc::clone(&fdev_trait),
                ino_u32,
                0,
                4096,
                fsz,
                VmaFlags::READ | VmaFlags::WRITE,
                true,
            )
            .expect("Slice A P1-2 alloc FileShared RW");
        uaccess::copy_to_user(&as_lock, va_rw, b"MAP-SHARED-DIRTY-PRE-TX!")
            .expect("Slice A P1-2 dirty MAP_SHARED before WAL tx");
        assert!(page_cache::is_block_dirty(ov_id, pblk0));

        fdev.flushes_seen.store(0, Ordering::Release);
        fdev.fail_after_flushes.store(1, Ordering::Release);
        fdev.armed.store(true, Ordering::Release);

        let ghost2 = alloc::vec![0xDDu8; BLOCK_SIZE_4K];
        assert!(
            sb_fs.write_at("p12_probe.bin", 0, &ghost2).is_err(),
            "Slice A P1-2 WAL write_at after pre-flush must fail on Step 1"
        );
        fdev.armed.store(false, Ordering::Release);

        uaccess::copy_from_user(&as_lock, va_rw, &mut mmap_read)
            .expect("Slice A P1-2 uaccess read FileShared after abort");
        assert_eq!(
            &mmap_read, b"MAP-SHARED-DIRTY-PRE-TX!",
            "Slice A P1-2 abort_wal_blocks must preserve pre-existing MAP_SHARED dirty edit"
        );
        assert_eq!(sb_fs.read_at("p12_probe.bin", 0, &mut fs_read), Ok(24));
        assert_eq!(&fs_read, b"MAP-SHARED-DIRTY-PRE-TX!");
        as_lock
            .lock()
            .munmap_range(va_rw, 4096)
            .expect("Slice A P1-2 munmap RW");
        assert_eq!(sb_fs.active_mmap_inodes_count(), 0);

        // Part C (R2-P1-1): WAL write_at 失败触发 abort_wal_blocks 且回滚期间 read_sectors 亦返回 IoError：
        // 1) 绝不原地抹零直播 mmap 物理帧，绝不残留 dirty=true，且拒绝后续对失效槽位标脏或当作有效缓存命中；
        // 2) munmap + 恢复块设备正常 + vfs::sync_all() 绝不将未提交/全零字节刷回覆写磁盘，read_at 重载精确读回已提交块；
        // 3) 若 mmap 保持映射，恢复设备后 read_at 经堆 staging 原地重载进同一 frame_pa，恢复直播 mmap 一致性。
        sb_fs
            .write_at("p12_probe.bin", 0, &seed)
            .expect("Slice A R2-P1-1 re-seed clean before-image");
        sb_fs.sync().expect("Slice A R2-P1-1 sync re-seeded block");
        assert!(!page_cache::is_block_dirty(ov_id, pblk0));

        let va_c1 = as_lock
            .lock()
            .alloc_file_vma(
                "/mnt/ext4/p12_probe.bin",
                Arc::clone(&sb_fs),
                ov_id,
                Arc::clone(&fdev_trait),
                ino_u32,
                0,
                4096,
                fsz,
                VmaFlags::READ,
                false,
            )
            .expect("Slice A R2-P1-1 alloc FilePrivate RO C1");
        address_space::handle_file_page_in(&as_lock, va_c1, false)
            .expect("Slice A R2-P1-1 page-in FilePrivate RO C1");
        assert_eq!(page_cache::block_mmap_pin_count(ov_id, pblk0), 1);

        fdev.flushes_seen.store(0, Ordering::Release);
        fdev.fail_after_flushes.store(0, Ordering::Release);
        fdev.fail_read_lba.store(pblk0 * 8, Ordering::Release);
        fdev.armed.store(true, Ordering::Release);

        let ghost3 = alloc::vec![0xCCu8; BLOCK_SIZE_4K];
        assert!(
            sb_fs.write_at("p12_probe.bin", 0, &ghost3).is_err(),
            "Slice A R2-P1-1 write_at with rollback read_sectors IoError must fail"
        );

        assert!(
            !page_cache::is_block_dirty(ov_id, pblk0),
            "Slice A R2-P1-1 rollback read failure MUST clear dirty bit"
        );
        assert_eq!(page_cache::wal_pinned_count(ov_id), 0);
        uaccess::copy_from_user(&as_lock, va_c1, &mut mmap_read)
            .expect("Slice A R2-P1-1 uaccess inspect live frame after failed reload");
        assert_ne!(
            &mmap_read, &[0u8; 24],
            "Slice A R2-P1-1 failed rollback read_sectors must not zero live mmap frame in-place"
        );
        assert!(
            !page_cache::mark_block_dirty(ov_id, pblk0),
            "Slice A R2-P1-1 invalid cache slot must reject mark_block_dirty"
        );
        assert!(
            !page_cache::mark_dirty_if_dirty_or_shared_pinned(ov_id, pblk0, true),
            "Slice A R2-P1-1 invalid cache slot must reject pre_flush dirty marking"
        );
        assert!(
            sb_fs.read_at("p12_probe.bin", 0, &mut fs_read).is_err(),
            "Slice A R2-P1-1 invalid cache slot must not be served as valid cache hit"
        );

        as_lock
            .lock()
            .munmap_range(va_c1, 4096)
            .expect("Slice A R2-P1-1 munmap C1");
        assert_eq!(page_cache::block_mmap_pin_count(ov_id, pblk0), 0);
        assert!(
            page_cache::query_block_frame_pa(ov_id, pblk0).is_none(),
            "Slice A R2-P1-1 unpinning last mmap ref on invalid slot must evict slot"
        );

        fdev.armed.store(false, Ordering::Release);
        fdev.fail_read_lba.store(u64::MAX, Ordering::Release);
        vfs::sync_all().expect("Slice A R2-P1-1 sync_all after munmap & device recovery");

        fs_read.fill(0);
        assert_eq!(sb_fs.read_at("p12_probe.bin", 0, &mut fs_read), Ok(24));
        assert_eq!(
            &fs_read, b"CLEAN-BEFORE-IMAGE-P12!!",
            "Slice A R2-P1-1 committed disk block was corrupted after rollback read failure!"
        );

        // Part C2: 保持 mmap 钉扎跨过回滚读败 -> sync_all 不误写 -> 恢复后 read_at 原地重载同一 frame_pa
        let va_c2 = as_lock
            .lock()
            .alloc_file_vma(
                "/mnt/ext4/p12_probe.bin",
                Arc::clone(&sb_fs),
                ov_id,
                Arc::clone(&fdev_trait),
                ino_u32,
                0,
                4096,
                fsz,
                VmaFlags::READ,
                false,
            )
            .expect("Slice A R2-P1-1 alloc FilePrivate RO C2");
        address_space::handle_file_page_in(&as_lock, va_c2, false)
            .expect("Slice A R2-P1-1 page-in FilePrivate RO C2");
        let c2_pa = page_cache::query_block_frame_pa(ov_id, pblk0)
            .expect("Slice A R2-P1-1 C2 pinned frame_pa");

        fdev.flushes_seen.store(0, Ordering::Release);
        fdev.fail_after_flushes.store(0, Ordering::Release);
        fdev.fail_read_lba.store(pblk0 * 8, Ordering::Release);
        fdev.armed.store(true, Ordering::Release);
        assert!(sb_fs.write_at("p12_probe.bin", 0, &ghost3).is_err());

        fdev.armed.store(false, Ordering::Release);
        fdev.fail_read_lba.store(u64::MAX, Ordering::Release);
        vfs::sync_all().expect("Slice A R2-P1-1 sync_all while invalid slot still pinned");

        fs_read.fill(0);
        assert_eq!(sb_fs.read_at("p12_probe.bin", 0, &mut fs_read), Ok(24));
        assert_eq!(&fs_read, b"CLEAN-BEFORE-IMAGE-P12!!");
        assert_eq!(
            page_cache::query_block_frame_pa(ov_id, pblk0),
            Some(c2_pa),
            "Slice A R2-P1-1 in-place reload must preserve frame_pa identity with live mmap PTE"
        );
        mmap_read.fill(0);
        uaccess::copy_from_user(&as_lock, va_c2, &mut mmap_read)
            .expect("Slice A R2-P1-1 uaccess read C2 after in-place recovery");
        assert_eq!(&mmap_read, b"CLEAN-BEFORE-IMAGE-P12!!");
        as_lock
            .lock()
            .munmap_range(va_c2, 4096)
            .expect("Slice A R2-P1-1 munmap C2");

        // Part D (R2-P2-1): 单锁原子 mark_dirty_if_dirty_or_shared_pinned 消除并发 SYS_MUNMAP TOCTOU
        assert!(!page_cache::is_block_dirty(ov_id, pblk0));
        assert_eq!(page_cache::block_mmap_pin_count(ov_id, pblk0), 0);
        assert!(
            !page_cache::mark_dirty_if_dirty_or_shared_pinned(ov_id, pblk0, true),
            "Slice A R2-P2-1 clean unpinned slot must not trigger pre_flush"
        );
        let va_d = as_lock
            .lock()
            .alloc_file_vma(
                "/mnt/ext4/p12_probe.bin",
                Arc::clone(&sb_fs),
                ov_id,
                Arc::clone(&fdev_trait),
                ino_u32,
                0,
                4096,
                fsz,
                VmaFlags::READ | VmaFlags::WRITE,
                true,
            )
            .expect("Slice A R2-P2-1 alloc FileShared RW");
        address_space::handle_file_page_in(&as_lock, va_d, true)
            .expect("Slice A R2-P2-1 page-in FileShared RW");
        assert_eq!(page_cache::block_mmap_pin_count(ov_id, pblk0), 1);
        assert!(!page_cache::is_block_dirty(ov_id, pblk0));
        assert!(
            !page_cache::mark_dirty_if_dirty_or_shared_pinned(ov_id, pblk0, false),
            "Slice A R2-P2-1 clean pinned slot without shared_write_active must return false"
        );
        assert!(
            page_cache::mark_dirty_if_dirty_or_shared_pinned(ov_id, pblk0, true),
            "Slice A R2-P2-1 shared_write_active + mmap_pinned>0 must atomically mark dirty"
        );
        assert!(page_cache::is_block_dirty(ov_id, pblk0));
        as_lock
            .lock()
            .munmap_range(va_d, 4096)
            .expect("Slice A R2-P2-1 munmap FileShared RW");
        assert_eq!(page_cache::block_mmap_pin_count(ov_id, pblk0), 0);
        assert!(
            page_cache::mark_dirty_if_dirty_or_shared_pinned(ov_id, pblk0, false),
            "Slice A R2-P2-1 post-munmap harvested dirty slot must return true even after pin drops to 0"
        );
        sb_fs.sync().expect("Slice A R2-P2-1 sync after atomic dirty test");
        assert!(!page_cache::is_block_dirty(ov_id, pblk0));
        assert_eq!(sb_fs.active_mmap_inodes_count(), 0);
    }

    page_cache::discard_device(ov_id);
    unregister_device(ov_id);
}

#[inline(never)]
fn slice_a_test_p1_3(lower_dev: &Arc<dyn block::BlockDevice>) {
    use crate::drivers::block::{
        BLOCK_SIZE_4K, BlockDevice, OverlayBlockDevice, register_device, unregister_device,
    };
    use crate::fs::vfs::Filesystem;

    let ov: Arc<dyn BlockDevice> = Arc::new(OverlayBlockDevice::new(
        "slice-a-p13-jbd2",
        Arc::clone(lower_dev),
    ));
    let ov_id = register_device(Arc::clone(&ov), "overlay-ram", "ext4");

    {
        let demo_fs = mount_arc_ext4(ov_id, Arc::clone(&ov));
        demo_fs
            .create("jbd2_del_reused.txt", 0o644)
            .expect("Slice A P1-3 create del_reused");
        demo_fs
            .write_at(
                "jbd2_del_reused.txt",
                0,
                b"REALLOCATED-ORDERED-DATA-SURVIVES!",
            )
            .expect("Slice A P1-3 write del_reused");
        demo_fs
            .create("jbd2_live_meta.txt", 0o644)
            .expect("Slice A P1-3 create live_meta");
        demo_fs
            .write_at("jbd2_live_meta.txt", 0, b"LIVE-BEFORE-REPLAY----------------")
            .expect("Slice A P1-3 write live_meta");
        demo_fs.sync().expect("Slice A P1-3 sync baseline");

        let m_del = demo_fs.lookup("jbd2_del_reused.txt").unwrap();
        let m_live = demo_fs.lookup("jbd2_live_meta.txt").unwrap();
        let pblk_del = demo_fs
            .resolve_mmap_block(m_del.ino as u32, 0, false)
            .unwrap()
            .unwrap();
        let pblk_live = demo_fs
            .resolve_mmap_block(m_live.ino as u32, 0, false)
            .unwrap()
            .unwrap();
        let (_, _, _, _, jinfo) = demo_fs.summary();
        assert!(jinfo.present, "Slice A P1-3 ext4 fixture must have JBD2 journal");

        drop(demo_fs);
        page_cache::discard_device(ov_id);

        let next_jblk = |cur: u32| -> u32 {
            if cur + 1 >= jinfo.max_len {
                jinfo.first_block
            } else {
                cur + 1
            }
        };
        let is_64bit = (jinfo.incompat & 0x02) != 0;
        let j_desc = jinfo.first_block;
        let j_data_del = next_jblk(j_desc);
        let j_data_live = next_jblk(j_data_del);
        let j_commit = next_jblk(j_data_live);

        let mut desc = alloc::vec![0u8; BLOCK_SIZE_4K];
        desc[0..4].copy_from_slice(&0xC03B_3998u32.to_be_bytes());
        desc[4..8].copy_from_slice(&1u32.to_be_bytes()); // JBD2_DESCRIPTOR_BLOCK
        desc[8..12].copy_from_slice(&jinfo.sequence.to_be_bytes());
        let mut off = 12usize;
        if is_64bit {
            desc[off..off + 4].copy_from_slice(&((pblk_del & 0xFFFF_FFFF) as u32).to_be_bytes());
            desc[off + 6..off + 8].copy_from_slice(&0x0004u16.to_be_bytes()); // JBD2_FLAG_DELETED
            desc[off + 8..off + 12].copy_from_slice(&((pblk_del >> 32) as u32).to_be_bytes());
            off += 12;
        } else {
            desc[off..off + 4].copy_from_slice(&(pblk_del as u32).to_be_bytes());
            desc[off + 6..off + 8].copy_from_slice(&0x0004u16.to_be_bytes()); // JBD2_FLAG_DELETED
            off += 8;
        }
        desc[off..off + 16].copy_from_slice(&jinfo.uuid);
        off += 16;
        if is_64bit {
            desc[off..off + 4]
                .copy_from_slice(&((pblk_live & 0xFFFF_FFFF) as u32).to_be_bytes());
            desc[off + 6..off + 8].copy_from_slice(&0x000Au16.to_be_bytes()); // SAME_UUID | LAST_TAG
            desc[off + 8..off + 12].copy_from_slice(&((pblk_live >> 32) as u32).to_be_bytes());
        } else {
            desc[off..off + 4].copy_from_slice(&(pblk_live as u32).to_be_bytes());
            desc[off + 6..off + 8].copy_from_slice(&0x000Au16.to_be_bytes()); // SAME_UUID | LAST_TAG
        }

        let mut poison_blk = alloc::vec![0u8; BLOCK_SIZE_4K];
        poison_blk[..34].copy_from_slice(b"STALE-DELETED-METADATA-POISON!!!!!");

        let mut live_blk = alloc::vec![0u8; BLOCK_SIZE_4K];
        live_blk[..34].copy_from_slice(b"JBD2-LIVE-TAG-AFTER-DELETED-OK!!!!");

        let mut commit = alloc::vec![0u8; BLOCK_SIZE_4K];
        commit[0..4].copy_from_slice(&0xC03B_3998u32.to_be_bytes());
        commit[4..8].copy_from_slice(&2u32.to_be_bytes()); // JBD2_COMMIT_BLOCK
        commit[8..12].copy_from_slice(&jinfo.sequence.to_be_bytes());

        ov.write_sectors(jinfo.journal_blocks[j_desc as usize] * 8, &desc)
            .unwrap();
        ov.write_sectors(jinfo.journal_blocks[j_data_del as usize] * 8, &poison_blk)
            .unwrap();
        ov.write_sectors(jinfo.journal_blocks[j_data_live as usize] * 8, &live_blk)
            .unwrap();
        ov.write_sectors(jinfo.journal_blocks[j_commit as usize] * 8, &commit)
            .unwrap();

        let mut jsb = alloc::vec![0u8; BLOCK_SIZE_4K];
        ov.read_sectors(jinfo.journal_blocks[0] * 8, &mut jsb)
            .unwrap();
        jsb[24..28].copy_from_slice(&jinfo.sequence.to_be_bytes());
        jsb[28..32].copy_from_slice(&j_desc.to_be_bytes());
        ov.write_sectors(jinfo.journal_blocks[0] * 8, &jsb).unwrap();

        let mut blk0 = alloc::vec![0u8; BLOCK_SIZE_4K];
        ov.read_sectors(0, &mut blk0).unwrap();
        let incompat =
            u32::from_le_bytes(blk0[1024 + 0x60..1024 + 0x64].try_into().unwrap()) | 0x0004;
        blk0[1024 + 0x60..1024 + 0x64].copy_from_slice(&incompat.to_le_bytes());
        ov.write_sectors(0, &blk0).unwrap();
        ov.flush().unwrap();

        let rec_fs = mount_arc_ext4(ov_id, Arc::clone(&ov));
        let (_, _, _, _, rec_jinfo) = rec_fs.summary();
        assert_eq!(rec_jinfo.replayed_txns, 1, "Slice A P1-3 expected 1 replayed txn");
        assert_eq!(
            rec_jinfo.replayed_blocks, 1,
            "Slice A P1-3 JBD2_FLAG_DELETED block MUST NOT be replayed (expected 1 block)"
        );
        assert_eq!(rec_jinfo.start, 0);

        let mut check_del = [0u8; 34];
        assert_eq!(
            rec_fs.read_at("jbd2_del_reused.txt", 0, &mut check_del),
            Ok(34)
        );
        assert_eq!(
            &check_del, b"REALLOCATED-ORDERED-DATA-SURVIVES!",
            "Slice A P1-3 JBD2_FLAG_DELETED overwrote reallocated physical block!"
        );

        let mut check_live = [0u8; 34];
        assert_eq!(
            rec_fs.read_at("jbd2_live_meta.txt", 0, &mut check_live),
            Ok(34)
        );
        assert_eq!(
            &check_live, b"JBD2-LIVE-TAG-AFTER-DELETED-OK!!!!",
            "Slice A P1-3 journal cursor misaligned after JBD2_FLAG_DELETED tag!"
        );
    }

    page_cache::discard_device(ov_id);
    unregister_device(ov_id);
}

#[inline(never)]
fn slice_a_seed_polluted_tail(ext4: &Arc<Ext4Fs>, p22_path: &str, p22_rel: &str) -> (u32, u64) {
    use crate::drivers::block::BLOCK_SIZE_4K;

    let _ = vfs::unlink(p22_path);
    let prefix = alloc::vec![0x55u8; 100];
    vfs::write_all(p22_path, &prefix).expect("Slice A P2-2 write 100B prefix");
    let meta = vfs::stat(p22_path).expect("Slice A P2-2 stat");
    assert_eq!(meta.size, 100);
    let (ino_u32, dev_id, dev, fsz) = ext4
        .open_mmap_info(p22_rel, meta.ino)
        .expect("Slice A P2-2 open_mmap_info");
    let pblk0 = ext4
        .resolve_mmap_block(ino_u32, 0, false)
        .expect("Slice A P2-2 resolve_mmap_block")
        .expect("Slice A P2-2 block 0 allocated");
    let as_lock = alloc_boxed_user_as();
    let va = as_lock
        .lock()
        .alloc_file_vma(
            p22_path,
            Arc::clone(ext4),
            dev_id,
            Arc::clone(&dev),
            ino_u32,
            0,
            4096,
            fsz,
            VmaFlags::READ | VmaFlags::WRITE,
            true,
        )
        .expect("Slice A P2-2 alloc FileShared");
    let tail_poison = alloc::vec![0xAAu8; BLOCK_SIZE_4K - 100];
    uaccess::copy_to_user(&as_lock, va + 100, &tail_poison)
        .expect("Slice A P2-2 pollute MAP_SHARED page tail [100..4096)");
    let (_, flush_dev, dirty_blks) = as_lock
        .lock()
        .prepare_msync(va, 4096, true)
        .expect("Slice A P2-2 prepare_msync")
        .expect("Slice A P2-2 FileShared Some");
    page_cache::writeback_blocks_and_flush(dev_id, flush_dev.as_ref(), &dirty_blks)
        .expect("Slice A P2-2 flush polluted tail to disk");
    drop(as_lock);
    assert_eq!(ext4.active_mmap_inodes_count(), 0);
    (dev_id, pblk0)
}

#[inline(never)]
fn slice_a_test_p2_2(ext4: &Arc<Ext4Fs>) {
    let p22_path = "/mnt/ext4/.m14_probe_p22.bin";
    let p22_rel = ".m14_probe_p22.bin";

    // (a) truncate 扩容: 100 -> 1024
    let (dev_id, pblk0) = slice_a_seed_polluted_tail(ext4, p22_path, p22_rel);
    vfs::truncate(p22_path, 1024).expect("Slice A P2-2 truncate expand 100 -> 1024");
    let back_trunc = vfs::read_to_vec(p22_path).expect("Slice A P2-2 read after truncate");
    assert_eq!(back_trunc.len(), 1024);
    assert!(back_trunc[..100].iter().all(|&b| b == 0x55));
    assert!(
        back_trunc[100..1024].iter().all(|&b| b == 0),
        "Slice A P2-2 truncate expand leaked non-zero MAP_SHARED page tail!"
    );
    page_cache::discard_block(dev_id, pblk0);
    let back_trunc_disk =
        vfs::read_to_vec(p22_path).expect("Slice A P2-2 disk read after truncate");
    assert!(back_trunc_disk[100..1024].iter().all(|&b| b == 0));

    // (b) 同块 write_at 越过旧 EOF: old_size = 100, offset = 512
    let (dev_id, pblk0) = slice_a_seed_polluted_tail(ext4, p22_path, p22_rel);
    vfs::write_at(p22_path, 512, b"SAME_BLK_EOF")
        .expect("Slice A P2-2 same-block sparse write_at");
    page_cache::discard_block(dev_id, pblk0);
    let back_same = vfs::read_to_vec(p22_path).expect("Slice A P2-2 read same-block sparse");
    assert_eq!(back_same.len(), 524);
    assert!(back_same[..100].iter().all(|&b| b == 0x55));
    assert!(
        back_same[100..512].iter().all(|&b| b == 0),
        "Slice A P2-2 same-block write_at past EOF leaked stale tail bytes!"
    );
    assert_eq!(&back_same[512..524], b"SAME_BLK_EOF");

    // (c) 跨块 write_at 越过旧 EOF: old_size = 100, offset = 5000 (lblk 1)
    let (dev_id, pblk0) = slice_a_seed_polluted_tail(ext4, p22_path, p22_rel);
    vfs::write_at(p22_path, 5000, b"CROSS_BLK_EOF")
        .expect("Slice A P2-2 cross-block sparse write_at");
    page_cache::discard_block(dev_id, pblk0);
    let back_cross = vfs::read_to_vec(p22_path).expect("Slice A P2-2 read cross-block sparse");
    assert_eq!(back_cross.len(), 5013);
    assert!(back_cross[..100].iter().all(|&b| b == 0x55));
    assert!(
        back_cross[100..5000].iter().all(|&b| b == 0),
        "Slice A P2-2 cross-block write_at past EOF leaked stale tail bytes in old last block!"
    );
    assert_eq!(&back_cross[5000..5013], b"CROSS_BLK_EOF");

    vfs::unlink(p22_path).expect("Slice A P2-2 cleanup");
}

#[inline(never)]
fn slice_a_test_p2_3() {
    use crate::agent::checkout;
    use crate::fs::vfs::FileType;

    let base = "/mnt/ext4/.m14_probe_p23";
    let foo_host = "/mnt/ext4/.m14_probe_p23/foo";
    let foo_bar_host = "/mnt/ext4/.m14_probe_p23/foo/bar.txt";
    let dir_host = "/mnt/ext4/.m14_probe_p23/dir";
    let dir_child_host = "/mnt/ext4/.m14_probe_p23/dir/inside.txt";

    let _ = vfs::unlink(foo_bar_host);
    let _ = vfs::unlink(foo_host);
    let _ = vfs::unlink(dir_child_host);
    let _ = vfs::unlink(dir_host);
    let _ = vfs::unlink(base);

    vfs::mkdir(base, 0o755).expect("Slice A P2-3 mkdir base");
    vfs::write_all(foo_host, b"baseline regular file foo\n")
        .expect("Slice A P2-3 seed regular file foo");
    vfs::mkdir(dir_host, 0o755).expect("Slice A P2-3 mkdir dir");
    vfs::write_all(dir_child_host, b"baseline dir child\n")
        .expect("Slice A P2-3 seed dir/inside.txt");

    // (a) Checkout 内删常规文件 foo -> 建同名目录 foo/bar.txt -> apply_checkout 必须成功
    let wt1 = checkout::create_checkout("slice_a_p23_f2d", base, None)
        .expect("Slice A P2-3 create wt1");
    vfs::unlink("/wt/slice_a_p23_f2d/foo").expect("Slice A P2-3 wt unlink foo");
    vfs::mkdir("/wt/slice_a_p23_f2d/foo", 0o755).expect("Slice A P2-3 wt mkdir foo");
    vfs::write_all(
        "/wt/slice_a_p23_f2d/foo/bar.txt",
        b"replaced by dir child!\n",
    )
    .expect("Slice A P2-3 wt write foo/bar.txt");

    let applied = checkout::apply_checkout(wt1)
        .expect("Slice A P2-3 apply_checkout replaced_by_dir MUST succeed");
    assert_eq!(applied, 2, "Slice A P2-3 expected 2 applied changes (D foo + A foo/bar.txt)");
    assert_eq!(
        vfs::stat(foo_host).expect("Slice A P2-3 stat host foo").file_type,
        FileType::Dir
    );
    assert_eq!(
        vfs::read_to_vec(foo_bar_host)
            .expect("Slice A P2-3 read host foo/bar.txt")
            .as_slice(),
        b"replaced by dir child!\n"
    );
    checkout::discard_checkout(wt1, None, true).expect("Slice A P2-3 discard wt1");

    // (b) 宿主并发将基线目录 dir 替换为同名常规文件 dir -> apply_checkout 必须返回 Conflict (ECONFLICT)
    let wt2 = checkout::create_checkout("slice_a_p23_d2f", base, None)
        .expect("Slice A P2-3 create wt2");
    vfs::write_all(
        "/wt/slice_a_p23_d2f/dir/inside.txt",
        b"branch modified child\n",
    )
    .expect("Slice A P2-3 wt edit dir/inside.txt");

    vfs::unlink(dir_child_host).expect("Slice A P2-3 host unlink dir/inside.txt");
    vfs::unlink(dir_host).expect("Slice A P2-3 host rmdir dir");
    vfs::write_all(dir_host, b"host replaced dir with regular file\n")
        .expect("Slice A P2-3 host create regular file dir");

    let audit_before = cap::audit_stats();
    let conflict_res = checkout::apply_checkout(wt2);
    assert_eq!(
        conflict_res,
        Err(checkout::CheckoutError::Conflict),
        "Slice A P2-3 host dir->file conflict MUST return CheckoutError::Conflict (ECONFLICT)"
    );
    let audit_after = cap::audit_stats();
    assert!(
        audit_after.conflict_denials > audit_before.conflict_denials,
        "Slice A P2-3 host dir->file conflict MUST record ConflictDenied audit event"
    );
    assert_eq!(
        vfs::read_to_vec(dir_host).unwrap().as_slice(),
        b"host replaced dir with regular file\n"
    );
    checkout::discard_checkout(wt2, None, true).expect("Slice A P2-3 discard wt2");

    vfs::unlink(foo_bar_host).expect("Slice A P2-3 cleanup foo/bar.txt");
    vfs::unlink(foo_host).expect("Slice A P2-3 cleanup foo dir");
    vfs::unlink(dir_host).expect("Slice A P2-3 cleanup dir file");
    vfs::unlink(base).expect("Slice A P2-3 cleanup base");
    checkout::clear_host_change_log_prefix(base);
}

#[inline(never)]
pub(super) fn run_slice_a_stage2_regressions(ext4: &Arc<Ext4Fs>) {
    use crate::agent::checkout;
    use crate::fs::vfs::Filesystem;
    use crate::kprintln;

    checkout::gc_drain();
    sched::reap_exited();
    buddy::drain_deferred_refcount_releases();
    assert_eq!(page_cache::mmap_pinned_pages(), 0);
    assert_eq!(ext4.active_mmap_inodes_count(), 0);

    let b_before = buddy::stats().free_frames;
    let slab_before = buddy::stats().slab_frames;
    let (slub_obj_before, slub_large_before) = slub_active_counts();
    let pc_before = page_cache::stats().cached_pages;
    let rd_before = block::ramdisk_overlay_frames();
    let acct_before = address_space::SandboxMemAccount::registered_count();

    slice_a_test_p1_1();
    slice_a_test_p2_1();

    ext4.sync().expect("Slice A sync base ext4");
    let welcome_meta = vfs::stat("/mnt/ext4/welcome.txt").expect("Slice A stat welcome.txt");
    let (_w_ino, _w_dev_id, lower_dev, _w_sz) = ext4
        .open_mmap_info("welcome.txt", welcome_meta.ino)
        .expect("Slice A open_mmap_info welcome.txt");

    slice_a_test_p1_2(&lower_dev);
    slice_a_test_p1_3(&lower_dev);
    drop(lower_dev);

    slice_a_test_p2_2(ext4);
    slice_a_test_p2_3();

    // 全项零泄漏断言（Buddy / SLUB / PageCache / RamDisk Overlay / Inode / SandboxMemAccount）
    checkout::gc_drain();
    sched::reap_exited();
    buddy::drain_deferred_refcount_releases();
    let b_stats_after = buddy::stats();
    let (slub_obj_after, slub_large_after) = slub_active_counts();
    let pc_after = page_cache::stats().cached_pages;
    let rd_after = block::ramdisk_overlay_frames();
    let acct_after = address_space::SandboxMemAccount::registered_count();

    let buddy_leaked = ((b_before as isize) - (b_stats_after.free_frames as isize))
        - ((b_stats_after.slab_frames as isize) - (slab_before as isize))
        - ((pc_after as isize) - (pc_before as isize))
        - ((rd_after as isize) - (rd_before as isize));
    let slub_leaked = (slub_obj_after as isize) - (slub_obj_before as isize);
    let slub_large_leaked = (slub_large_after as isize) - (slub_large_before as isize);

    assert_eq!(
        buddy_leaked, 0,
        "Slice A Stage 2 regressions leaked Buddy frames ({})",
        buddy_leaked
    );
    assert_eq!(
        slub_leaked, 0,
        "Slice A Stage 2 regressions leaked SLUB objects ({})",
        slub_leaked
    );
    assert_eq!(
        slub_large_leaked, 0,
        "Slice A Stage 2 regressions leaked SLUB large pages ({})",
        slub_large_leaked
    );
    assert_eq!(
        rd_after, rd_before,
        "Slice A Stage 2 regressions leaked RamDisk overlay frames ({} -> {})",
        rd_before, rd_after
    );
    assert_eq!(
        acct_after, acct_before,
        "Slice A Stage 2 regressions leaked SandboxMemAccount entries ({} -> {})",
        acct_before, acct_after
    );
    assert_eq!(page_cache::mmap_pinned_pages(), 0);
    assert_eq!(ext4.active_mmap_inodes_count(), 0);

    kprintln!(
        "\x1b[32m[PASS]\x1b[0m Slice A Stage 2 Storage & Merge Regressions: P1-1..P1-3 + P2-1..P2-3 + R2-P1-1/R2-P2-1/R2-P2-2 verified (zero_leak=ok)"
    );
}
