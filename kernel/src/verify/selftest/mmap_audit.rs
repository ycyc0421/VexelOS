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

use super::build_synthetic_elf64;

#[inline(never)]
pub(super) fn run_m14_audit_regressions(ext4: &Arc<Ext4Fs>) {
    // 2.5 M14 Audit Regressions (P0-1/P2-2 dual-VMA W^X + 64-inode fail-closed, P0-2 tight-quota mmap, P1-3 live-peer/fork msync)
    {
        let emit_fail_if_ne = |buf: &mut alloc::vec::Vec<u8>, code: u8| {
            buf.extend_from_slice(&[0x74, 0x0C]); // je +12
            buf.extend_from_slice(&[0xBF, code, 0, 0, 0]); // mov edi, code
            buf.extend_from_slice(&[0xB8, 60, 0, 0, 0]); // mov eax, SYS_EXIT
            buf.extend_from_slice(&[0x0F, 0x05]); // syscall
        };
        let emit_fail_if_neg = |buf: &mut alloc::vec::Vec<u8>, code: u8| {
            buf.extend_from_slice(&[0x48, 0x85, 0xC0]); // test rax, rax
            buf.extend_from_slice(&[0x79, 0x0C]); // jns +12
            buf.extend_from_slice(&[0xBF, code, 0, 0, 0]);
            buf.extend_from_slice(&[0xB8, 60, 0, 0, 0]);
            buf.extend_from_slice(&[0x0F, 0x05]);
        };
        let emit_fail_if_le_zero = |buf: &mut alloc::vec::Vec<u8>, code: u8| {
            buf.extend_from_slice(&[0x48, 0x85, 0xC0]); // test rax, rax
            buf.extend_from_slice(&[0x7F, 0x0C]); // jg +12
            buf.extend_from_slice(&[0xBF, code, 0, 0, 0]);
            buf.extend_from_slice(&[0xB8, 60, 0, 0, 0]);
            buf.extend_from_slice(&[0x0F, 0x05]);
        };

        // 2.5a [P0-1 / P2-2]: ActiveMmapInodeTable 64 槽位 Fail-Closed + 0o755 双 VMA W^X 反别名隔离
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
        {
            let seed = alloc::vec![0x90u8; 4096];
            vfs::write_all_with_mode(wx_path, &seed, 0o755).expect("M14 seed 0o755 wx probe");
        }
        let mut wx_code = alloc::vec::Vec::<u8>::new();
        wx_code.extend_from_slice(&[0x48, 0x83, 0xEC, 0x40]); // sub rsp, 64
        // open(wx_path, O_RDWR=2, 0) -> r12
        wx_code.push(0xBF);
        let wx_patch1 = wx_code.len();
        wx_code.extend_from_slice(&[0, 0, 0, 0]);
        wx_code.extend_from_slice(&[0xBE, 2, 0, 0, 0, 0x31, 0xD2]);
        wx_code.extend_from_slice(&[0xB8, 2, 0, 0, 0, 0x0F, 0x05]);
        emit_fail_if_neg(&mut wx_code, 1);
        wx_code.extend_from_slice(&[0x49, 0x89, 0xC4]); // mov r12, rax
        // open(wx_path, O_RDONLY|O_EXEC=0x10000, 0) -> r13
        wx_code.push(0xBF);
        let wx_patch2 = wx_code.len();
        wx_code.extend_from_slice(&[0, 0, 0, 0]);
        wx_code.extend_from_slice(&[0xBE, 0x00, 0x00, 0x01, 0x00, 0x31, 0xD2]);
        wx_code.extend_from_slice(&[0xB8, 2, 0, 0, 0, 0x0F, 0x05]);
        emit_fail_if_neg(&mut wx_code, 2);
        wx_code.extend_from_slice(&[0x49, 0x89, 0xC5]); // mov r13, rax
        // Dir 1: mmap_file(r12, 0, 4096, PROT_READ|PROT_WRITE=3, MAP_SHARED=1) -> r14
        wx_code.extend_from_slice(&[0x4C, 0x89, 0xE7, 0x31, 0xF6, 0xBA, 0x00, 0x10, 0x00, 0x00]);
        wx_code.extend_from_slice(&[0x41, 0xBA, 3, 0, 0, 0, 0x41, 0xB8, 1, 0, 0, 0]);
        wx_code.extend_from_slice(&[0xB8, 206, 0, 0, 0, 0x0F, 0x05]);
        emit_fail_if_le_zero(&mut wx_code, 3);
        wx_code.extend_from_slice(&[0x49, 0x89, 0xC6]); // mov r14, rax
        // Concurrent PROT_READ|PROT_EXEC MAP_SHARED -> EACCES (-13 = 0xF3)
        wx_code.extend_from_slice(&[0x4C, 0x89, 0xEF, 0x31, 0xF6, 0xBA, 0x00, 0x10, 0x00, 0x00]);
        wx_code.extend_from_slice(&[0x41, 0xBA, 5, 0, 0, 0, 0x41, 0xB8, 1, 0, 0, 0]);
        wx_code.extend_from_slice(&[0xB8, 206, 0, 0, 0, 0x0F, 0x05]);
        wx_code.extend_from_slice(&[0x48, 0x83, 0xF8, 0xF3]);
        emit_fail_if_ne(&mut wx_code, 4);
        // Concurrent PROT_READ|PROT_EXEC MAP_PRIVATE -> EACCES (-13 = 0xF3)
        wx_code.extend_from_slice(&[0x4C, 0x89, 0xEF, 0x31, 0xF6, 0xBA, 0x00, 0x10, 0x00, 0x00]);
        wx_code.extend_from_slice(&[0x41, 0xBA, 5, 0, 0, 0, 0x41, 0xB8, 2, 0, 0, 0]);
        wx_code.extend_from_slice(&[0xB8, 206, 0, 0, 0, 0x0F, 0x05]);
        wx_code.extend_from_slice(&[0x48, 0x83, 0xF8, 0xF3]);
        emit_fail_if_ne(&mut wx_code, 5);
        // munmap(r14, 4096) == 0
        wx_code.extend_from_slice(&[0x4C, 0x89, 0xF7, 0xBE, 0x00, 0x10, 0x00, 0x00]);
        wx_code.extend_from_slice(&[0xB8, 11, 0, 0, 0, 0x0F, 0x05]);
        wx_code.extend_from_slice(&[0x48, 0x83, 0xF8, 0x00]);
        emit_fail_if_ne(&mut wx_code, 6);
        // Dir 2 (vice versa): mmap_file(r13, 0, 4096, PROT_READ|PROT_EXEC=5, MAP_SHARED=1) -> r15
        wx_code.extend_from_slice(&[0x4C, 0x89, 0xEF, 0x31, 0xF6, 0xBA, 0x00, 0x10, 0x00, 0x00]);
        wx_code.extend_from_slice(&[0x41, 0xBA, 5, 0, 0, 0, 0x41, 0xB8, 1, 0, 0, 0]);
        wx_code.extend_from_slice(&[0xB8, 206, 0, 0, 0, 0x0F, 0x05]);
        emit_fail_if_le_zero(&mut wx_code, 7);
        wx_code.extend_from_slice(&[0x49, 0x89, 0xC7]); // mov r15, rax
        // Concurrent PROT_READ|PROT_WRITE MAP_SHARED -> EACCES (-13 = 0xF3)
        wx_code.extend_from_slice(&[0x4C, 0x89, 0xE7, 0x31, 0xF6, 0xBA, 0x00, 0x10, 0x00, 0x00]);
        wx_code.extend_from_slice(&[0x41, 0xBA, 3, 0, 0, 0, 0x41, 0xB8, 1, 0, 0, 0]);
        wx_code.extend_from_slice(&[0xB8, 206, 0, 0, 0, 0x0F, 0x05]);
        wx_code.extend_from_slice(&[0x48, 0x83, 0xF8, 0xF3]);
        emit_fail_if_ne(&mut wx_code, 8);
        // munmap(r15, 4096) == 0, close both, exit(0)
        wx_code.extend_from_slice(&[0x4C, 0x89, 0xFF, 0xBE, 0x00, 0x10, 0x00, 0x00]);
        wx_code.extend_from_slice(&[0xB8, 11, 0, 0, 0, 0x0F, 0x05]);
        wx_code.extend_from_slice(&[0x48, 0x83, 0xF8, 0x00]);
        emit_fail_if_ne(&mut wx_code, 9);
        wx_code.extend_from_slice(&[0x4C, 0x89, 0xE7, 0xB8, 3, 0, 0, 0, 0x0F, 0x05]);
        wx_code.extend_from_slice(&[0x4C, 0x89, 0xEF, 0xB8, 3, 0, 0, 0, 0x0F, 0x05]);
        wx_code.extend_from_slice(&[0x31, 0xFF, 0xB8, 60, 0, 0, 0, 0x0F, 0x05, 0xEB, 0xFE]);
        let wx_str_va = (0x0040_0000u32) + (wx_code.len() as u32);
        wx_code.extend_from_slice(b"/mnt/ext4/.m14_probe_wx.bin\0");
        wx_code[wx_patch1..wx_patch1 + 4].copy_from_slice(&wx_str_va.to_le_bytes());
        wx_code[wx_patch2..wx_patch2 + 4].copy_from_slice(&wx_str_va.to_le_bytes());

        let wx_elf = build_synthetic_elf64(&wx_code);
        let (_, wx_rc) = user::run_elf_bytes_and_wait("m14-wx-probe", &wx_elf)
            .expect("M14 run m14-wx-probe");
        assert_eq!(
            wx_rc, 0,
            "M14 P2-2 dual-VMA W^X anti-aliasing probe failed at step {}",
            wx_rc
        );
        assert_eq!(page_cache::mmap_pinned_pages(), 0);
        assert_eq!(ext4.active_mmap_inodes_count(), 0);
        vfs::unlink(wx_path).expect("M14 cleanup wx probe");

        // 2.5b [P0-2]: 紧配额沙箱 (mem_quota_pages = 2) 映射 16 KiB (4 页) MAP_SHARED 文件必须命中配额以 -12 (ENOMEM) 熔断并全归零
        let q_path = "/mnt/ext4/.m14_probe_quota.bin";
        let _ = vfs::unlink(q_path);
        {
            let seed16k = alloc::vec![0x51u8; 16384];
            vfs::write_all(q_path, &seed16k).expect("M14 seed 16KiB quota probe");
        }
        let mut q_code = alloc::vec::Vec::<u8>::new();
        q_code.extend_from_slice(&[0x48, 0x83, 0xEC, 0x40]);
        // SYS_SANDBOX_CTL(SANDBOX_OP_SET_MEM_QUOTA=3, 2, 0) == 2
        q_code.extend_from_slice(&[0xBF, 3, 0, 0, 0, 0xBE, 2, 0, 0, 0, 0x31, 0xD2]);
        q_code.extend_from_slice(&[0xB8, 204, 0, 0, 0, 0x0F, 0x05]);
        q_code.extend_from_slice(&[0x48, 0x83, 0xF8, 2]);
        emit_fail_if_ne(&mut q_code, 1);
        // open(q_path, O_RDWR=2, 0) -> r12
        q_code.push(0xBF);
        let q_patch = q_code.len();
        q_code.extend_from_slice(&[0, 0, 0, 0]);
        q_code.extend_from_slice(&[0xBE, 2, 0, 0, 0, 0x31, 0xD2]);
        q_code.extend_from_slice(&[0xB8, 2, 0, 0, 0, 0x0F, 0x05]);
        emit_fail_if_neg(&mut q_code, 2);
        q_code.extend_from_slice(&[0x49, 0x89, 0xC4]);
        // mmap_file(r12, 0, 16384, PROT_READ|PROT_WRITE=3, MAP_SHARED=1) -> r14
        q_code.extend_from_slice(&[0x4C, 0x89, 0xE7, 0x31, 0xF6, 0xBA, 0x00, 0x40, 0x00, 0x00]);
        q_code.extend_from_slice(&[0x41, 0xBA, 3, 0, 0, 0, 0x41, 0xB8, 1, 0, 0, 0]);
        q_code.extend_from_slice(&[0xB8, 206, 0, 0, 0, 0x0F, 0x05]);
        emit_fail_if_le_zero(&mut q_code, 3);
        q_code.extend_from_slice(&[0x49, 0x89, 0xC6]);
        // 依次触碰 4 个页（第 3 页必然击中 mem_quota_pages = 2 并由内核 #PF 以 -12 终止）
        q_code.extend_from_slice(&[0x41, 0xC6, 0x06, 0x61]); // mov byte [r14], 0x61
        q_code.extend_from_slice(&[0x41, 0xC6, 0x86, 0x00, 0x10, 0x00, 0x00, 0x62]); // [r14+0x1000]
        q_code.extend_from_slice(&[0x41, 0xC6, 0x86, 0x00, 0x20, 0x00, 0x00, 0x63]); // [r14+0x2000]
        q_code.extend_from_slice(&[0x41, 0xC6, 0x86, 0x00, 0x30, 0x00, 0x00, 0x64]); // [r14+0x3000]
        q_code.extend_from_slice(&[0x31, 0xFF, 0xB8, 60, 0, 0, 0, 0x0F, 0x05, 0xEB, 0xFE]);
        let q_str_va = (0x0040_0000u32) + (q_code.len() as u32);
        q_code.extend_from_slice(b"/mnt/ext4/.m14_probe_quota.bin\0");
        q_code[q_patch..q_patch + 4].copy_from_slice(&q_str_va.to_le_bytes());

        let q_elf = build_synthetic_elf64(&q_code);
        let (_, q_rc) = user::run_elf_bytes_and_wait("m14-quota-probe", &q_elf)
            .expect("M14 run m14-quota-probe");
        assert_eq!(
            q_rc, -12,
            "M14 P0-2 tight-quota MAP_SHARED 4-page fault MUST terminate with -12 (ENOMEM), got {}",
            q_rc
        );
        sched::reap_exited();
        assert_eq!(page_cache::mmap_pinned_pages(), 0);
        assert_eq!(ext4.active_mmap_inodes_count(), 0);

        // 验证 FilePrivate 钉扎页 CoW 替换 1:1 配额无双扣/无双释
        {
            let q_meta = vfs::stat(q_path).expect("M14 stat quota probe");
            let (q_ino, q_dev_id, q_dev, q_sz) = ext4
                .open_mmap_info(".m14_probe_quota.bin", q_meta.ino)
                .expect("M14 open_mmap_info quota probe");
            let acct = alloc::sync::Arc::new(address_space::SandboxMemAccount::new_unlimited());
            acct.tighten_quota(1).expect("M14 P0-2 tighten quota to 1");
            let as_lock = IrqSpinLock::new(
                AddressSpace::new_user_with_account(alloc::sync::Arc::clone(&acct), false)
                    .expect("M14 P0-2 CoW AddressSpace"),
            );
            let va_p = as_lock
                .lock()
                .alloc_file_vma(
                    q_path,
                    alloc::sync::Arc::clone(&ext4),
                    q_dev_id,
                    alloc::sync::Arc::clone(&q_dev),
                    q_ino,
                    0,
                    4096,
                    q_sz,
                    VmaFlags::READ | VmaFlags::WRITE,
                    false,
                )
                .expect("M14 P0-2 alloc FilePrivate");
            address_space::handle_file_page_in(&as_lock, va_p, false)
                .expect("M14 P0-2 fault read FilePrivate");
            assert_eq!(acct.used_pages(), 1);
            assert_eq!(page_cache::mmap_pinned_pages(), 1);
            uaccess::copy_to_user(&as_lock, va_p, b"COW-1TO1")
                .expect("M14 P0-2 FilePrivate CoW with quota=1 must transfer existing charge");
            assert_eq!(acct.used_pages(), 1);
            assert_eq!(page_cache::mmap_pinned_pages(), 0);
            as_lock.lock().munmap_range(va_p, 4096).expect("M14 P0-2 munmap FilePrivate");
            assert_eq!(acct.used_pages(), 0);
            assert_eq!(acct.vm_pages(), 0);
        }
        vfs::unlink(q_path).expect("M14 cleanup quota probe");

        // 2.5c [P1-3]: 2 页文件同时独立验证 Case A (fork 前写 -> clone_cow 收割脏位) 与 Case B (fork 时干净页 -> fork 后存活父进程直写 -> 子进程 MS_SYNC)
        let ms_path = "/mnt/ext4/.m14_probe_msync.bin";
        let _ = vfs::unlink(ms_path);
        {
            let seed = alloc::vec![0x41u8; 8192];
            vfs::write_all(ms_path, &seed).expect("M14 seed 8KiB msync probe");
        }
        let ms_meta = vfs::stat(ms_path).expect("M14 stat msync probe");
        let (ms_ino, ms_dev_id, ms_dev, ms_sz) = ext4
            .open_mmap_info(".m14_probe_msync.bin", ms_meta.ino)
            .expect("M14 open_mmap_info msync probe");
        let ms_pblk0 = ext4
            .resolve_mmap_block(ms_ino, 0, false)
            .expect("M14 resolve msync probe block 0")
            .expect("M14 msync probe block 0 allocated");
        let ms_pblk1 = ext4
            .resolve_mmap_block(ms_ino, 1, false)
            .expect("M14 resolve msync probe block 1")
            .expect("M14 msync probe block 1 allocated");
        page_cache::writeback_blocks_and_flush(ms_dev_id, ms_dev.as_ref(), &[ms_pblk0, ms_pblk1])
            .expect("M14 flush initial msync probe seed");
        assert!(
            !page_cache::is_block_dirty(ms_dev_id, ms_pblk0)
                && !page_cache::is_block_dirty(ms_dev_id, ms_pblk1),
            "M14 P1-3 initial probe blocks must be clean in PageCache"
        );

        // Ring 3 真硬件 PTE DIRTY 回归：
        // - 页 0: 父进程在 fork() 前直写 "PREFORK1"（仅置父 PTE DIRTY）；
        // - 页 1: 父进程在 fork() 前只读调入（干净页，PageCache.dirty == false），fork() 后保持存活直写 "LIVEP13!"（仅置父 PTE DIRTY）；
        // - 父进程阻塞于 pipe2 保持存活，子进程对 8 KiB 调用 SYS_MSYNC(MS_SYNC) 后才放行父进程直接退出（父进程绝不调 msync）。
        let mut ms_code = alloc::vec::Vec::<u8>::new();
        ms_code.extend_from_slice(&[0x48, 0x81, 0xEC, 0x80, 0x00, 0x00, 0x00]); // sub rsp, 128
        // open(ms_path, O_RDWR=2, 0) -> r12
        ms_code.push(0xBF);
        let ms_patch = ms_code.len();
        ms_code.extend_from_slice(&[0, 0, 0, 0]);
        ms_code.extend_from_slice(&[0xBE, 2, 0, 0, 0, 0x31, 0xD2]);
        ms_code.extend_from_slice(&[0xB8, 2, 0, 0, 0, 0x0F, 0x05]);
        emit_fail_if_neg(&mut ms_code, 1);
        ms_code.extend_from_slice(&[0x49, 0x89, 0xC4]); // mov r12, rax
        // mmap_file(r12, 0, 8192, PROT_READ|PROT_WRITE=3, MAP_SHARED=1) -> r14
        ms_code.extend_from_slice(&[0x4C, 0x89, 0xE7, 0x31, 0xF6, 0xBA, 0x00, 0x20, 0x00, 0x00]);
        ms_code.extend_from_slice(&[0x41, 0xBA, 3, 0, 0, 0, 0x41, 0xB8, 1, 0, 0, 0]);
        ms_code.extend_from_slice(&[0xB8, 206, 0, 0, 0, 0x0F, 0x05]);
        emit_fail_if_le_zero(&mut ms_code, 2);
        ms_code.extend_from_slice(&[0x49, 0x89, 0xC6]); // mov r14, rax
        // 页 0：fork() 前直写 "PREFORK1" 到 [r14+0]
        ms_code.extend_from_slice(&[0x48, 0xB8]);
        ms_code.extend_from_slice(b"PREFORK1");
        ms_code.extend_from_slice(&[0x49, 0x89, 0x06]); // mov [r14], rax
        // 页 1：fork() 前仅只读调入 [r14+0x1000]（保持 DIRTY=0 且 PageCache.dirty=false）
        ms_code.extend_from_slice(&[0x41, 0x8A, 0x86, 0x00, 0x10, 0x00, 0x00]); // mov al, [r14+0x1000]
        // pipe1 at [rsp+0x00], pipe2 at [rsp+0x10]
        ms_code.extend_from_slice(&[0x48, 0x89, 0xE7, 0xB8, 22, 0, 0, 0, 0x0F, 0x05]);
        ms_code.extend_from_slice(&[0x48, 0x83, 0xF8, 0]);
        emit_fail_if_ne(&mut ms_code, 3);
        ms_code.extend_from_slice(&[0x48, 0x8D, 0x7C, 0x24, 0x10, 0xB8, 22, 0, 0, 0, 0x0F, 0x05]);
        ms_code.extend_from_slice(&[0x48, 0x83, 0xF8, 0]);
        emit_fail_if_ne(&mut ms_code, 4);
        // fork()
        ms_code.extend_from_slice(&[0xB8, 57, 0, 0, 0, 0x0F, 0x05]);
        emit_fail_if_neg(&mut ms_code, 5);
        ms_code.extend_from_slice(&[0x48, 0x85, 0xC0, 0x0F, 0x85]); // test rax, rax; jnz parent
        let parent_jnz_patch = ms_code.len();
        ms_code.extend_from_slice(&[0, 0, 0, 0]);

        // --- Child ---
        // read(r1=[rsp+0], [rsp+0x20], 1) == 1 (等待父进程完成 post-fork 页 1 写入并保持存活)
        ms_code.extend_from_slice(&[0x48, 0x8B, 0x3C, 0x24, 0x48, 0x8D, 0x74, 0x24, 0x20]);
        ms_code.extend_from_slice(&[0xBA, 1, 0, 0, 0, 0x31, 0xC0, 0x0F, 0x05]);
        ms_code.extend_from_slice(&[0x48, 0x83, 0xF8, 1]);
        emit_fail_if_ne(&mut ms_code, 10);
        // msync(r14, 8192, MS_SYNC=4) == 0 (此时父进程仍存活且未调 msync/munmap!)
        ms_code.extend_from_slice(&[0x4C, 0x89, 0xF7, 0xBE, 0x00, 0x20, 0x00, 0x00, 0xBA, 4, 0, 0, 0]);
        ms_code.extend_from_slice(&[0xB8, 26, 0, 0, 0, 0x0F, 0x05]);
        ms_code.extend_from_slice(&[0x48, 0x83, 0xF8, 0]);
        emit_fail_if_ne(&mut ms_code, 11);
        // write(w2=[rsp+0x18], [rsp+0x20], 1) == 1 (通知父进程 msync 已完成)
        ms_code.extend_from_slice(&[0xC6, 0x44, 0x24, 0x20, 0x5A]);
        ms_code.extend_from_slice(&[0x48, 0x8B, 0x7C, 0x24, 0x18, 0x48, 0x8D, 0x74, 0x24, 0x20]);
        ms_code.extend_from_slice(&[0xBA, 1, 0, 0, 0, 0xB8, 1, 0, 0, 0, 0x0F, 0x05]);
        ms_code.extend_from_slice(&[0x48, 0x83, 0xF8, 1]);
        emit_fail_if_ne(&mut ms_code, 12);
        ms_code.extend_from_slice(&[0x31, 0xFF, 0xB8, 60, 0, 0, 0, 0x0F, 0x05, 0xEB, 0xFE]);

        // --- Parent ---
        let parent_target = ms_code.len();
        let parent_rel = (parent_target as i32) - ((parent_jnz_patch + 4) as i32);
        ms_code[parent_jnz_patch..parent_jnz_patch + 4].copy_from_slice(&parent_rel.to_le_bytes());
        ms_code.extend_from_slice(&[0x49, 0x89, 0xC5]); // mov r13, rax (child_pid)
        // 页 1：fork() 后父进程保持存活直写 "LIVEP13!" 到 [r14+0x1000]（仅置父 PTE DIRTY 位，PageCache.dirty 仍为 false）
        ms_code.extend_from_slice(&[0x48, 0xB8]);
        ms_code.extend_from_slice(b"LIVEP13!");
        ms_code.extend_from_slice(&[0x49, 0x89, 0x86, 0x00, 0x10, 0x00, 0x00]); // mov [r14+0x1000], rax
        // write(w1=[rsp+0x08], [rsp+0x20], 1) == 1 (唤醒子进程调用 msync)
        ms_code.extend_from_slice(&[0xC6, 0x44, 0x24, 0x20, 0x47]);
        ms_code.extend_from_slice(&[0x48, 0x8B, 0x7C, 0x24, 0x08, 0x48, 0x8D, 0x74, 0x24, 0x20]);
        ms_code.extend_from_slice(&[0xBA, 1, 0, 0, 0, 0xB8, 1, 0, 0, 0, 0x0F, 0x05]);
        ms_code.extend_from_slice(&[0x48, 0x83, 0xF8, 1]);
        emit_fail_if_ne(&mut ms_code, 20);
        // read(r2=[rsp+0x10], [rsp+0x20], 1) == 1 (保持存活直到子进程 msync 返回!)
        ms_code.extend_from_slice(&[0x48, 0x8B, 0x7C, 0x24, 0x10, 0x48, 0x8D, 0x74, 0x24, 0x20]);
        ms_code.extend_from_slice(&[0xBA, 1, 0, 0, 0, 0x31, 0xC0, 0x0F, 0x05]);
        ms_code.extend_from_slice(&[0x48, 0x83, 0xF8, 1]);
        emit_fail_if_ne(&mut ms_code, 21);
        // waitpid(r13, [rsp+0x28]) == r13 && status == 0
        ms_code.extend_from_slice(&[0x4C, 0x89, 0xEF, 0x48, 0x8D, 0x74, 0x24, 0x28]);
        ms_code.extend_from_slice(&[0xB8, 61, 0, 0, 0, 0x0F, 0x05]);
        ms_code.extend_from_slice(&[0x4C, 0x39, 0xE8]);
        emit_fail_if_ne(&mut ms_code, 22);
        ms_code.extend_from_slice(&[0x8B, 0x44, 0x24, 0x28, 0x83, 0xF8, 0]);
        emit_fail_if_ne(&mut ms_code, 23);
        // 父进程不调 msync 直接退出
        ms_code.extend_from_slice(&[0x31, 0xFF, 0xB8, 60, 0, 0, 0, 0x0F, 0x05, 0xEB, 0xFE]);

        let ms_str_va = (0x0040_0000u32) + (ms_code.len() as u32);
        ms_code.extend_from_slice(b"/mnt/ext4/.m14_probe_msync.bin\0");
        ms_code[ms_patch..ms_patch + 4].copy_from_slice(&ms_str_va.to_le_bytes());

        let ms_elf = build_synthetic_elf64(&ms_code);
        let (_, ms_rc) = user::run_elf_bytes_and_wait("m14-msync-probe", &ms_elf)
            .expect("M14 run m14-msync-probe");
        assert_eq!(
            ms_rc, 0,
            "M14 P1-3 live-parent fork+pipe+msync probe failed at step {}",
            ms_rc
        );
        // 绕过 PageCache 直接读取底层块设备扇区：父进程从未调用 msync，唯一可能写盘的仅有父存活期间子进程的 MS_SYNC！
        let mut raw_blk0 = alloc::vec![0u8; 4096];
        let mut raw_blk1 = alloc::vec![0u8; 4096];
        ms_dev
            .read_sectors(ms_pblk0 * block::SECTORS_PER_4K, &mut raw_blk0)
            .expect("M14 P1-3 raw block 0 read_sectors");
        ms_dev
            .read_sectors(ms_pblk1 * block::SECTORS_PER_4K, &mut raw_blk1)
            .expect("M14 P1-3 raw block 1 read_sectors");
        assert_eq!(
            &raw_blk0[0..8],
            b"PREFORK1",
            "M14 P1-3 raw disk block 0 missing parent pre-fork stamp after child MS_SYNC"
        );
        assert_eq!(
            &raw_blk1[0..8],
            b"LIVEP13!",
            "M14 P1-3 raw disk block 1 missing live-parent post-fork stamp after child MS_SYNC"
        );

        // 同步验证父 AddressSpace 尚未退出/尚未 munmap 时的即时落盘：父进程存活期间，子进程 prepare_msync(MS_SYNC) 即刻刷新裸盘
        {
            let parent_as = IrqSpinLock::new(
                AddressSpace::new_user().expect("M14 P1-3 kernel parent AddressSpace"),
            );
            let va_ms = parent_as
                .lock()
                .alloc_file_vma(
                    ms_path,
                    alloc::sync::Arc::clone(&ext4),
                    ms_dev_id,
                    alloc::sync::Arc::clone(&ms_dev),
                    ms_ino,
                    0,
                    4096,
                    ms_sz,
                    VmaFlags::READ | VmaFlags::WRITE,
                    true,
                )
                .expect("M14 P1-3 kernel alloc_file_vma");
            uaccess::copy_to_user(&parent_as, va_ms + 16, b"STILL-ALIVE-SYNC")
                .expect("M14 P1-3 parent write before clone_cow");
            let mut child_as = parent_as
                .lock()
                .clone_cow()
                .expect("M14 P1-3 kernel clone_cow");
            let (d_id, d_dev, d_blks) = child_as
                .prepare_msync(va_ms, 4096, true)
                .expect("M14 P1-3 child prepare_msync")
                .expect("M14 P1-3 FileShared must return Some");
            page_cache::writeback_blocks_and_flush(d_id, d_dev.as_ref(), &d_blks)
                .expect("M14 P1-3 child writeback_blocks_and_flush");
            // 此时 parent_as 仍然存活且处于映射态！立即读取底层块设备扇区验证落盘
            ms_dev
                .read_sectors(ms_pblk0 * block::SECTORS_PER_4K, &mut raw_blk0)
                .expect("M14 P1-3 raw block read while parent alive");
            assert_eq!(
                &raw_blk0[16..32],
                b"STILL-ALIVE-SYNC",
                "M14 P1-3 raw disk block must reflect parent write BEFORE parent exits/munmaps"
            );
            drop(child_as);
            drop(parent_as);
        }
        assert_eq!(page_cache::mmap_pinned_pages(), 0);
        assert_eq!(ext4.active_mmap_inodes_count(), 0);
        vfs::unlink(ms_path).expect("M14 cleanup msync probe");

        let emit_cmp_rax_i32_or_exit =
            |buf: &mut alloc::vec::Vec<u8>, expected: i32, fail_code: u8| {
                buf.extend_from_slice(&[0x48, 0x3D]); // cmp rax, imm32 (sign-extended)
                buf.extend_from_slice(&expected.to_le_bytes());
                emit_fail_if_ne(buf, fail_code);
            };

        // 2.5d [P0-03]: PROT_EXEC mmap 活跃期间，SYS_WRITE 与一切可写 SYS_OPEN (O_WRONLY/O_RDWR/O_TRUNC) 均返回 EBUSY (-16)，munmap 后恢复可写
        {
            let p03_path = "/mnt/ext4/.m14_probe_p03.bin";
            let _ = vfs::unlink(p03_path);
            let seed = alloc::vec![0x90u8; 4096];
            vfs::write_all_with_mode(p03_path, &seed, 0o755).expect("M14 P0-03 seed 0o755");

            let mut c = alloc::vec::Vec::<u8>::new();
            c.extend_from_slice(&[0x48, 0x83, 0xEC, 0x40]); // sub rsp, 64
            // [rsp+0..4] = "P03!"
            c.extend_from_slice(&[0xC7, 0x04, 0x24, b'P', b'0', b'3', b'!']);

            // 1) open(p03_path, O_RDWR=2, 0) -> r12 (先在无 PROT_EXEC 映射时拿到可写 FD)
            c.push(0xBF);
            let patch_p1 = c.len();
            c.extend_from_slice(&[0, 0, 0, 0]);
            c.extend_from_slice(&[0xBE, 2, 0, 0, 0, 0x31, 0xD2, 0xB8, 2, 0, 0, 0, 0x0F, 0x05]);
            emit_fail_if_neg(&mut c, 1);
            c.extend_from_slice(&[0x49, 0x89, 0xC4]); // mov r12, rax

            // 2) open(p03_path, O_RDONLY|O_EXEC=0x10000, 0) -> r13
            c.push(0xBF);
            let patch_p2 = c.len();
            c.extend_from_slice(&[0, 0, 0, 0]);
            c.extend_from_slice(&[
                0xBE, 0x00, 0x00, 0x01, 0x00, 0x31, 0xD2, 0xB8, 2, 0, 0, 0, 0x0F, 0x05,
            ]);
            emit_fail_if_neg(&mut c, 2);
            c.extend_from_slice(&[0x49, 0x89, 0xC5]); // mov r13, rax

            // 3) mmap_file(r13, 0, 4096, PROT_READ|PROT_EXEC=5, MAP_PRIVATE=2) -> r14
            c.extend_from_slice(&[0x4C, 0x89, 0xEF, 0x31, 0xF6, 0xBA, 0x00, 0x10, 0x00, 0x00]);
            c.extend_from_slice(&[0x41, 0xBA, 5, 0, 0, 0, 0x41, 0xB8, 2, 0, 0, 0]);
            c.extend_from_slice(&[0xB8, 206, 0, 0, 0, 0x0F, 0x05]);
            emit_fail_if_le_zero(&mut c, 3);
            c.extend_from_slice(&[0x49, 0x89, 0xC6]); // mov r14, rax

            // 4) 已持有可写 FD 调用 SYS_WRITE(r12, rsp, 4) -> 必须返回 EBUSY (-16)
            c.extend_from_slice(&[0x4C, 0x89, 0xE7, 0x48, 0x89, 0xE6, 0xBA, 4, 0, 0, 0]);
            c.extend_from_slice(&[0xB8, 1, 0, 0, 0, 0x0F, 0x05]);
            emit_cmp_rax_i32_or_exit(&mut c, -16, 4);

            // 5) 新调用 SYS_OPEN(p03_path, O_WRONLY=1) / O_RDWR=2 / O_RDWR|O_TRUNC=0x202 -> 全部返回 EBUSY (-16)
            let mut patch_opens = [0usize; 4];
            for (idx, &oflags) in [1u32, 2u32, 0x202u32].iter().enumerate() {
                c.push(0xBF);
                patch_opens[idx] = c.len();
                c.extend_from_slice(&[0, 0, 0, 0]);
                c.push(0xBE);
                c.extend_from_slice(&oflags.to_le_bytes());
                c.extend_from_slice(&[0x31, 0xD2, 0xB8, 2, 0, 0, 0, 0x0F, 0x05]);
                emit_cmp_rax_i32_or_exit(&mut c, -16, 5 + (idx as u8));
            }

            // 6) munmap(r14, 4096) == 0 后，SYS_WRITE(r12, rsp, 4) == 4 且新可写 SYS_OPEN(O_WRONLY) 立即成功
            c.extend_from_slice(&[0x4C, 0x89, 0xF7, 0xBE, 0x00, 0x10, 0x00, 0x00]);
            c.extend_from_slice(&[0xB8, 11, 0, 0, 0, 0x0F, 0x05]);
            emit_cmp_rax_i32_or_exit(&mut c, 0, 9);

            c.extend_from_slice(&[0x4C, 0x89, 0xE7, 0x48, 0x89, 0xE6, 0xBA, 4, 0, 0, 0]);
            c.extend_from_slice(&[0xB8, 1, 0, 0, 0, 0x0F, 0x05]);
            emit_cmp_rax_i32_or_exit(&mut c, 4, 10);

            c.push(0xBF);
            patch_opens[3] = c.len();
            c.extend_from_slice(&[0, 0, 0, 0]);
            c.extend_from_slice(&[0xBE, 1, 0, 0, 0, 0x31, 0xD2, 0xB8, 2, 0, 0, 0, 0x0F, 0x05]);
            emit_fail_if_neg(&mut c, 11);
            c.extend_from_slice(&[0x48, 0x89, 0xC7, 0xB8, 3, 0, 0, 0, 0x0F, 0x05]); // close new fd
            c.extend_from_slice(&[0x4C, 0x89, 0xE7, 0xB8, 3, 0, 0, 0, 0x0F, 0x05]); // close r12
            c.extend_from_slice(&[0x4C, 0x89, 0xEF, 0xB8, 3, 0, 0, 0, 0x0F, 0x05]); // close r13
            c.extend_from_slice(&[0x31, 0xFF, 0xB8, 60, 0, 0, 0, 0x0F, 0x05, 0xEB, 0xFE]);

            let p03_va = 0x0040_0000u32 + (c.len() as u32);
            c.extend_from_slice(b"/mnt/ext4/.m14_probe_p03.bin\0");
            for off in [
                patch_p1,
                patch_p2,
                patch_opens[0],
                patch_opens[1],
                patch_opens[2],
                patch_opens[3],
            ] {
                c[off..off + 4].copy_from_slice(&p03_va.to_le_bytes());
            }

            let p03_elf = build_synthetic_elf64(&c);
            let (_, p03_rc) = user::run_elf_bytes_and_wait("m14-p03-exec-wx", &p03_elf)
                .expect("M14 P0-03 run m14-p03-exec-wx");
            assert_eq!(
                p03_rc, 0,
                "M14 P0-03 PROT_EXEC write/open EBUSY regression failed at step {}",
                p03_rc
            );
            let mut head = [0u8; 4];
            assert_eq!(vfs::read_at(p03_path, 0, &mut head).expect("P0-03 verify write"), 4);
            assert_eq!(&head, b"P03!");
            assert_eq!(page_cache::mmap_pinned_pages(), 0);
            assert_eq!(ext4.active_mmap_inodes_count(), 0);
            vfs::unlink(p03_path).expect("M14 P0-03 cleanup");
        }

        // 2.5e [P1-01 / P1-02]: 宿主 MAP_SHARED|PROT_WRITE 内存写触发活跃 /wt Checkout Change-Time Fence 遮蔽，
        //      且活跃 mmap 期间 WT_OP_APPLY 在 Phase 1 原子返回 EBUSY (-16) 绝不污染同批其他文件
        {
            use crate::agent::checkout;

            let wt_base = "/mnt/ext4/.m14_probe_wt";
            let cache_host = "/mnt/ext4/.m14_probe_wt/dep.o";
            let src_a_host = "/mnt/ext4/.m14_probe_wt/a.txt";
            let src_b_host = "/mnt/ext4/.m14_probe_wt/b.txt";
            let _ = vfs::unlink(cache_host);
            let _ = vfs::unlink(src_a_host);
            let _ = vfs::unlink(src_b_host);
            let _ = vfs::unlink(wt_base);
            vfs::mkdir(wt_base, 0o755).expect("M14 P1-01/02 mkdir wt_base");

            let mut seed_cache = alloc::vec![0u8; 4096];
            seed_cache[..8].copy_from_slice(b"CACHE-V1");
            vfs::write_all(cache_host, &seed_cache).expect("M14 P1-01 seed dep.o");

            let mut seed_a = alloc::vec![b'.'; 4096];
            seed_a[..10].copy_from_slice(b"SRC-A-ORIG");
            vfs::write_all(src_a_host, &seed_a).expect("M14 P1-02 seed a.txt");

            let mut seed_b = alloc::vec![b'.'; 4096];
            seed_b[..10].copy_from_slice(b"SRC-B-ORIG");
            vfs::write_all(src_b_host, &seed_b).expect("M14 P1-02 seed b.txt");

            let mut c = alloc::vec::Vec::<u8>::new();
            c.extend_from_slice(&[0x48, 0x81, 0xEC, 0x80, 0x00, 0x00, 0x00]); // sub rsp, 128

            // 1) r12 = SYS_WT_CREATE("m14p11", "/mnt/ext4/.m14_probe_wt", 0) (nr=210)
            c.push(0xBF);
            let patch_wt_name = c.len();
            c.extend_from_slice(&[0, 0, 0, 0]);
            c.push(0xBE);
            let patch_wt_base = c.len();
            c.extend_from_slice(&[0, 0, 0, 0]);
            c.extend_from_slice(&[0x31, 0xD2, 0xB8, 210, 0, 0, 0, 0x0F, 0x05]);
            emit_fail_if_le_zero(&mut c, 1);
            c.extend_from_slice(&[0x49, 0x89, 0xC4]); // mov r12, rax (wt_id)

            // 2) 宿主变更前：WT_OP_OPEN(wt_id, 1, "dep.o", O_RDONLY=0, 0) 成功透传读取
            c.extend_from_slice(&[0x4C, 0x89, 0xE7, 0xBE, 1, 0, 0, 0]);
            c.push(0xBA);
            let patch_rel_dep1 = c.len();
            c.extend_from_slice(&[0, 0, 0, 0]);
            c.extend_from_slice(&[0x45, 0x31, 0xD2, 0x45, 0x31, 0xC0]); // xor r10d,r10d; xor r8d,r8d
            c.extend_from_slice(&[0xB8, 211, 0, 0, 0, 0x0F, 0x05]); // SYS_WT_CTL
            emit_fail_if_neg(&mut c, 2);
            c.extend_from_slice(&[0x48, 0x89, 0xC7, 0xB8, 3, 0, 0, 0, 0x0F, 0x05]); // close

            // 3) 宿主打开 "/mnt/ext4/.m14_probe_wt/dep.o" O_RDWR=2 -> r13，MAP_SHARED|PROT_WRITE 映射并直接内存写入
            c.push(0xBF);
            let patch_host_dep = c.len();
            c.extend_from_slice(&[0, 0, 0, 0]);
            c.extend_from_slice(&[0xBE, 2, 0, 0, 0, 0x31, 0xD2, 0xB8, 2, 0, 0, 0, 0x0F, 0x05]);
            emit_fail_if_neg(&mut c, 3);
            c.extend_from_slice(&[0x49, 0x89, 0xC5]); // mov r13, rax
            c.extend_from_slice(&[0x4C, 0x89, 0xEF, 0x31, 0xF6, 0xBA, 0x00, 0x10, 0x00, 0x00]);
            c.extend_from_slice(&[0x41, 0xBA, 3, 0, 0, 0, 0x41, 0xB8, 1, 0, 0, 0]);
            c.extend_from_slice(&[0xB8, 206, 0, 0, 0, 0x0F, 0x05]);
            emit_fail_if_le_zero(&mut c, 4);
            c.extend_from_slice(&[0x49, 0x89, 0xC6]); // mov r14, rax
            c.extend_from_slice(&[0x48, 0xB8]);
            c.extend_from_slice(b"CACHE-V2");
            c.extend_from_slice(&[0x49, 0x89, 0x06]); // mov [r14], rax

            // 4) 即使尚未 munmap/msync，活跃 Checkout 访问 "dep.o" 必须立即被 Change-Time Fence 遮蔽返回 ENOENT (-2)
            c.extend_from_slice(&[0x4C, 0x89, 0xE7, 0xBE, 1, 0, 0, 0]);
            c.push(0xBA);
            let patch_rel_dep2 = c.len();
            c.extend_from_slice(&[0, 0, 0, 0]);
            c.extend_from_slice(&[0x45, 0x31, 0xD2, 0x45, 0x31, 0xC0]);
            c.extend_from_slice(&[0xB8, 211, 0, 0, 0, 0x0F, 0x05]);
            emit_cmp_rax_i32_or_exit(&mut c, -2, 5);

            // munmap(r14, 4096) == 0, close(r13)
            c.extend_from_slice(&[0x4C, 0x89, 0xF7, 0xBE, 0x00, 0x10, 0x00, 0x00]);
            c.extend_from_slice(&[0xB8, 11, 0, 0, 0, 0x0F, 0x05]);
            emit_cmp_rax_i32_or_exit(&mut c, 0, 6);
            c.extend_from_slice(&[0x4C, 0x89, 0xEF, 0xB8, 3, 0, 0, 0, 0x0F, 0x05]);

            // 5) 在 Checkout 内修改 "a.txt" 与 "b.txt"
            c.extend_from_slice(&[0x4C, 0x89, 0xE7, 0xBE, 1, 0, 0, 0]);
            c.push(0xBA);
            let patch_rel_a = c.len();
            c.extend_from_slice(&[0, 0, 0, 0]);
            c.extend_from_slice(&[0x41, 0xBA, 1, 0, 0, 0, 0x45, 0x31, 0xC0]); // O_WRONLY=1
            c.extend_from_slice(&[0xB8, 211, 0, 0, 0, 0x0F, 0x05]);
            emit_fail_if_neg(&mut c, 7);
            c.extend_from_slice(&[0x49, 0x89, 0xC5]); // mov r13, fd_a
            c.extend_from_slice(&[0x4C, 0x89, 0xEF]); // rdi = fd_a
            c.push(0xBE);
            let patch_new_a = c.len();
            c.extend_from_slice(&[0, 0, 0, 0]);
            c.extend_from_slice(&[0xBA, 10, 0, 0, 0, 0xB8, 1, 0, 0, 0, 0x0F, 0x05]);
            emit_cmp_rax_i32_or_exit(&mut c, 10, 8);
            c.extend_from_slice(&[0x4C, 0x89, 0xEF, 0xB8, 3, 0, 0, 0, 0x0F, 0x05]);

            c.extend_from_slice(&[0x4C, 0x89, 0xE7, 0xBE, 1, 0, 0, 0]);
            c.push(0xBA);
            let patch_rel_b = c.len();
            c.extend_from_slice(&[0, 0, 0, 0]);
            c.extend_from_slice(&[0x41, 0xBA, 1, 0, 0, 0, 0x45, 0x31, 0xC0]); // O_WRONLY=1
            c.extend_from_slice(&[0xB8, 211, 0, 0, 0, 0x0F, 0x05]);
            emit_fail_if_neg(&mut c, 9);
            c.extend_from_slice(&[0x49, 0x89, 0xC5]); // mov r13, fd_b
            c.extend_from_slice(&[0x4C, 0x89, 0xEF]);
            c.push(0xBE);
            let patch_new_b = c.len();
            c.extend_from_slice(&[0, 0, 0, 0]);
            c.extend_from_slice(&[0xBA, 10, 0, 0, 0, 0xB8, 1, 0, 0, 0, 0x0F, 0x05]);
            emit_cmp_rax_i32_or_exit(&mut c, 10, 10);
            c.extend_from_slice(&[0x4C, 0x89, 0xEF, 0xB8, 3, 0, 0, 0, 0x0F, 0x05]);

            // 6) 在宿主侧仅对 "b.txt" 建立只读 mmap 钉扎（"a.txt" 未映射且字典序排在 "b.txt" 之前）
            c.push(0xBF);
            let patch_host_b = c.len();
            c.extend_from_slice(&[0, 0, 0, 0]);
            c.extend_from_slice(&[0x31, 0xF6, 0x31, 0xD2, 0xB8, 2, 0, 0, 0, 0x0F, 0x05]); // O_RDONLY
            emit_fail_if_neg(&mut c, 11);
            c.extend_from_slice(&[0x49, 0x89, 0xC5]); // mov r13, host_b_fd
            c.extend_from_slice(&[0x4C, 0x89, 0xEF, 0x31, 0xF6, 0xBA, 0x00, 0x10, 0x00, 0x00]);
            c.extend_from_slice(&[0x41, 0xBA, 1, 0, 0, 0, 0x41, 0xB8, 2, 0, 0, 0]); // PROT_READ, MAP_PRIVATE
            c.extend_from_slice(&[0xB8, 206, 0, 0, 0, 0x0F, 0x05]);
            emit_fail_if_le_zero(&mut c, 12);
            c.extend_from_slice(&[0x49, 0x89, 0xC6]); // mov r14, va_b

            // 7) 调用 WT_OP_APPLY=5：必须在 Phase 1 原子拦截返回 EBUSY (-16)
            c.extend_from_slice(&[0x4C, 0x89, 0xE7, 0xBE, 5, 0, 0, 0, 0x31, 0xD2]);
            c.extend_from_slice(&[0x45, 0x31, 0xD2, 0x45, 0x31, 0xC0]);
            c.extend_from_slice(&[0xB8, 211, 0, 0, 0, 0x0F, 0x05]);
            emit_cmp_rax_i32_or_exit(&mut c, -16, 13);

            // 8) 立刻校验宿主 "/mnt/ext4/.m14_probe_wt/a.txt" 未被半途污染（前 10 字节仍为 "SRC-A-ORIG"）
            c.push(0xBF);
            let patch_host_a = c.len();
            c.extend_from_slice(&[0, 0, 0, 0]);
            c.extend_from_slice(&[0x31, 0xF6, 0x31, 0xD2, 0xB8, 2, 0, 0, 0, 0x0F, 0x05]);
            emit_fail_if_neg(&mut c, 14);
            c.extend_from_slice(&[0x49, 0x89, 0xC7]); // mov r15, host_a_fd
            c.extend_from_slice(&[0x4C, 0x89, 0xFF, 0x48, 0x89, 0xE6, 0xBA, 10, 0, 0, 0]);
            c.extend_from_slice(&[0x31, 0xC0, 0x0F, 0x05]); // SYS_READ
            emit_cmp_rax_i32_or_exit(&mut c, 10, 15);
            c.extend_from_slice(&[0x4C, 0x89, 0xFF, 0xB8, 3, 0, 0, 0, 0x0F, 0x05]); // close r15
            // 比较 [rsp+6..10] == "ORIG" (而非 "NEW!")
            c.extend_from_slice(&[0x81, 0x7C, 0x24, 0x06, b'O', b'R', b'I', b'G']);
            emit_fail_if_ne(&mut c, 16);

            // 9) 解除 b.txt 的 mmap 钉扎后再次 WT_OP_APPLY -> 原子提交 2 个文件返回 2，随后同步销毁 Checkout
            c.extend_from_slice(&[0x4C, 0x89, 0xF7, 0xBE, 0x00, 0x10, 0x00, 0x00]);
            c.extend_from_slice(&[0xB8, 11, 0, 0, 0, 0x0F, 0x05]);
            emit_cmp_rax_i32_or_exit(&mut c, 0, 17);
            c.extend_from_slice(&[0x4C, 0x89, 0xEF, 0xB8, 3, 0, 0, 0, 0x0F, 0x05]); // close r13

            c.extend_from_slice(&[0x4C, 0x89, 0xE7, 0xBE, 5, 0, 0, 0, 0x31, 0xD2]);
            c.extend_from_slice(&[0x45, 0x31, 0xD2, 0x45, 0x31, 0xC0]);
            c.extend_from_slice(&[0xB8, 211, 0, 0, 0, 0x0F, 0x05]);
            emit_cmp_rax_i32_or_exit(&mut c, 2, 18);

            // WT_OP_DISCARD=6, arg1=2 (sync_free=true)
            c.extend_from_slice(&[0x4C, 0x89, 0xE7, 0xBE, 6, 0, 0, 0, 0xBA, 2, 0, 0, 0]);
            c.extend_from_slice(&[0x45, 0x31, 0xD2, 0x45, 0x31, 0xC0]);
            c.extend_from_slice(&[0xB8, 211, 0, 0, 0, 0x0F, 0x05]);
            emit_cmp_rax_i32_or_exit(&mut c, 0, 19);

            c.extend_from_slice(&[0x31, 0xFF, 0xB8, 60, 0, 0, 0, 0x0F, 0x05, 0xEB, 0xFE]);

            let push_str = |buf: &mut alloc::vec::Vec<u8>, s: &[u8]| -> u32 {
                let va = 0x0040_0000u32 + (buf.len() as u32);
                buf.extend_from_slice(s);
                va
            };
            let va_wt_name = push_str(&mut c, b"m14p11\0");
            let va_wt_base = push_str(&mut c, b"/mnt/ext4/.m14_probe_wt\0");
            let va_rel_dep = push_str(&mut c, b"dep.o\0");
            let va_host_dep = push_str(&mut c, b"/mnt/ext4/.m14_probe_wt/dep.o\0");
            let va_rel_a = push_str(&mut c, b"a.txt\0");
            let va_rel_b = push_str(&mut c, b"b.txt\0");
            let va_new_a = push_str(&mut c, b"SRC-A-NEW!");
            let va_new_b = push_str(&mut c, b"SRC-B-NEW!");
            let va_host_a = push_str(&mut c, b"/mnt/ext4/.m14_probe_wt/a.txt\0");
            let va_host_b = push_str(&mut c, b"/mnt/ext4/.m14_probe_wt/b.txt\0");

            c[patch_wt_name..patch_wt_name + 4].copy_from_slice(&va_wt_name.to_le_bytes());
            c[patch_wt_base..patch_wt_base + 4].copy_from_slice(&va_wt_base.to_le_bytes());
            c[patch_rel_dep1..patch_rel_dep1 + 4].copy_from_slice(&va_rel_dep.to_le_bytes());
            c[patch_rel_dep2..patch_rel_dep2 + 4].copy_from_slice(&va_rel_dep.to_le_bytes());
            c[patch_host_dep..patch_host_dep + 4].copy_from_slice(&va_host_dep.to_le_bytes());
            c[patch_rel_a..patch_rel_a + 4].copy_from_slice(&va_rel_a.to_le_bytes());
            c[patch_rel_b..patch_rel_b + 4].copy_from_slice(&va_rel_b.to_le_bytes());
            c[patch_new_a..patch_new_a + 4].copy_from_slice(&va_new_a.to_le_bytes());
            c[patch_new_b..patch_new_b + 4].copy_from_slice(&va_new_b.to_le_bytes());
            c[patch_host_a..patch_host_a + 4].copy_from_slice(&va_host_a.to_le_bytes());
            c[patch_host_b..patch_host_b + 4].copy_from_slice(&va_host_b.to_le_bytes());

            let wt_elf = build_synthetic_elf64(&c);
            let (_, wt_rc) = user::run_elf_bytes_and_wait("m14-p11-p12-wt", &wt_elf)
                .expect("M14 P1-01/02 run m14-p11-p12-wt");
            assert_eq!(
                wt_rc, 0,
                "M14 P1-01/02 MAP_SHARED fence & WT_OP_APPLY Phase 1 EBUSY regression failed at step {}",
                wt_rc
            );
            let mut verify_a = [0u8; 10];
            let mut verify_b = [0u8; 10];
            assert_eq!(vfs::read_at(src_a_host, 0, &mut verify_a).expect("read applied a.txt"), 10);
            assert_eq!(vfs::read_at(src_b_host, 0, &mut verify_b).expect("read applied b.txt"), 10);
            assert_eq!(&verify_a, b"SRC-A-NEW!");
            assert_eq!(&verify_b, b"SRC-B-NEW!");

            vfs::unlink(cache_host).expect("cleanup dep.o");
            vfs::unlink(src_a_host).expect("cleanup a.txt");
            vfs::unlink(src_b_host).expect("cleanup b.txt");
            vfs::unlink(wt_base).expect("cleanup wt_base");
            checkout::clear_host_change_log_prefix(wt_base);
        }

        // 2.5f [P1-03]: 有限配额沙箱调用 SYS_FEXECVE 加载超出剩余配额的 ELF 被精准拦截返回 ENOMEM (-12) 且零物理页/账本泄漏
        {
            let big_elf_path = "/mnt/ext4/.m14_probe_big.elf";
            let _ = vfs::unlink(big_elf_path);

            // 构造双 PT_LOAD 合法 ELF64：1 页 R|X .text + 16 页 R|W .bss + 4 页栈 = 21 页需求，磁盘体积仅 ~4.1 KiB
            let stub_code: &[u8] = &[0x31, 0xFF, 0xB8, 60, 0, 0, 0, 0x0F, 0x05, 0xEB, 0xFE];
            let mut big_img = alloc::vec![0u8; 0x1000 + stub_code.len()];
            big_img[0..4].copy_from_slice(&[0x7F, b'E', b'L', b'F']);
            big_img[4] = 2;
            big_img[5] = 1;
            big_img[6] = 1;
            big_img[16..18].copy_from_slice(&2u16.to_le_bytes());
            big_img[18..20].copy_from_slice(&62u16.to_le_bytes());
            big_img[20..24].copy_from_slice(&1u32.to_le_bytes());
            big_img[24..32].copy_from_slice(&0x0040_0000u64.to_le_bytes());
            big_img[32..40].copy_from_slice(&64u64.to_le_bytes());
            big_img[52..54].copy_from_slice(&64u16.to_le_bytes());
            big_img[54..56].copy_from_slice(&56u16.to_le_bytes());
            big_img[56..58].copy_from_slice(&2u16.to_le_bytes()); // e_phnum = 2
            // PHDR 0: PF_R|PF_X @ 0x0040_0000 (1 page)
            big_img[64..68].copy_from_slice(&1u32.to_le_bytes());
            big_img[68..72].copy_from_slice(&5u32.to_le_bytes());
            big_img[72..80].copy_from_slice(&0x1000u64.to_le_bytes());
            big_img[80..88].copy_from_slice(&0x0040_0000u64.to_le_bytes());
            big_img[88..96].copy_from_slice(&0x0040_0000u64.to_le_bytes());
            big_img[96..104].copy_from_slice(&(stub_code.len() as u64).to_le_bytes());
            big_img[104..112].copy_from_slice(&(stub_code.len() as u64).to_le_bytes());
            big_img[112..120].copy_from_slice(&0x1000u64.to_le_bytes());
            // PHDR 1: PF_R|PF_W .bss @ 0x0041_0000 (16 pages = 65536 bytes, p_filesz = 0)
            big_img[120..124].copy_from_slice(&1u32.to_le_bytes());
            big_img[124..128].copy_from_slice(&6u32.to_le_bytes());
            big_img[128..136].copy_from_slice(&0x1000u64.to_le_bytes());
            big_img[136..144].copy_from_slice(&0x0041_0000u64.to_le_bytes());
            big_img[144..152].copy_from_slice(&0x0041_0000u64.to_le_bytes());
            big_img[152..160].copy_from_slice(&0u64.to_le_bytes());
            big_img[160..168].copy_from_slice(&(16u64 * 4096).to_le_bytes());
            big_img[168..176].copy_from_slice(&0x1000u64.to_le_bytes());
            big_img[0x1000..0x1000 + stub_code.len()].copy_from_slice(stub_code);
            vfs::write_all_with_mode(big_elf_path, &big_img, 0o755)
                .expect("M14 P1-03 write big_elf");

            let audit_before_p13 = cap::audit_stats();
            let mut c = alloc::vec::Vec::<u8>::new();
            c.extend_from_slice(&[0x48, 0x83, 0xEC, 0x60]); // sub rsp, 96
            // [rsp+0] = 0 (NULL ptr for empty argv/envp)
            c.extend_from_slice(&[0x48, 0xC7, 0x04, 0x24, 0, 0, 0, 0]);
            // 1) open(big_elf_path, O_RDONLY|O_EXEC=0x10000, 0) -> r12
            c.push(0xBF);
            let patch_big_path = c.len();
            c.extend_from_slice(&[0, 0, 0, 0]);
            c.extend_from_slice(&[
                0xBE, 0x00, 0x00, 0x01, 0x00, 0x31, 0xD2, 0xB8, 2, 0, 0, 0, 0x0F, 0x05,
            ]);
            emit_fail_if_neg(&mut c, 1);
            c.extend_from_slice(&[0x49, 0x89, 0xC4]); // mov r12, rax
            // 2) SYS_SANDBOX_CTL(SANDBOX_OP_SET_MEM_QUOTA=3, 8, 0) == 8
            c.extend_from_slice(&[0xBF, 3, 0, 0, 0, 0xBE, 8, 0, 0, 0, 0x31, 0xD2]);
            c.extend_from_slice(&[0xB8, 204, 0, 0, 0, 0x0F, 0x05]);
            emit_cmp_rax_i32_or_exit(&mut c, 8, 2);
            // 3) SYS_CAP_ENTER() == 0 (nr=203)
            c.extend_from_slice(&[0xB8, 203, 0, 0, 0, 0x0F, 0x05]);
            emit_cmp_rax_i32_or_exit(&mut c, 0, 3);
            // 4) SYS_FEXECVE(r12, rsp, rsp) (nr=205) -> 必须返回 ENOMEM (-12) 且原沙箱完好存活
            c.extend_from_slice(&[0x4C, 0x89, 0xE7, 0x48, 0x89, 0xE6, 0x48, 0x89, 0xE2]);
            c.extend_from_slice(&[0xB8, 205, 0, 0, 0, 0x0F, 0x05]);
            emit_cmp_rax_i32_or_exit(&mut c, -12, 4);
            // 5) SYS_SANDBOX_CTL(SANDBOX_OP_GET_MEM_STAT=4, rsp+16, 0) == 0 -> used_pages([rsp+20]) == 0 && vm_pages([rsp+24]) == 0
            c.extend_from_slice(&[0xBF, 4, 0, 0, 0, 0x48, 0x8D, 0x74, 0x24, 0x10, 0x31, 0xD2]);
            c.extend_from_slice(&[0xB8, 204, 0, 0, 0, 0x0F, 0x05]);
            emit_cmp_rax_i32_or_exit(&mut c, 0, 5);
            c.extend_from_slice(&[0x83, 0x7C, 0x24, 0x14, 0]); // cmp dword [rsp+20], 0 (used_pages)
            emit_fail_if_ne(&mut c, 6);
            c.extend_from_slice(&[0x83, 0x7C, 0x24, 0x18, 0]); // cmp dword [rsp+24], 0 (vm_pages)
            emit_fail_if_ne(&mut c, 7);
            // close(r12), exit(0)
            c.extend_from_slice(&[0x4C, 0x89, 0xE7, 0xB8, 3, 0, 0, 0, 0x0F, 0x05]);
            c.extend_from_slice(&[0x31, 0xFF, 0xB8, 60, 0, 0, 0, 0x0F, 0x05, 0xEB, 0xFE]);

            let big_va = 0x0040_0000u32 + (c.len() as u32);
            c.extend_from_slice(b"/mnt/ext4/.m14_probe_big.elf\0");
            c[patch_big_path..patch_big_path + 4].copy_from_slice(&big_va.to_le_bytes());

            let p13_elf = build_synthetic_elf64(&c);
            let (_, p13_rc) = user::run_elf_bytes_and_wait("m14-p13-fexecve", &p13_elf)
                .expect("M14 P1-03 run m14-p13-fexecve");
            assert_eq!(
                p13_rc, 0,
                "M14 P1-03 finite-quota SYS_FEXECVE regression failed at step {}",
                p13_rc
            );
            let audit_after_p13 = cap::audit_stats();
            assert!(
                audit_after_p13.total_events > audit_before_p13.total_events,
                "M14 P1-03 SYS_FEXECVE quota denial must record MemQuotaDenied audit event"
            );
            vfs::unlink(big_elf_path).expect("M14 P1-03 cleanup big_elf");
        }

        // 2.5g [P2-02]: 多打开句柄交错分块读取同一 /proc/* 文件且中途提前关闭其中一个句柄时无串流撕裂且内核堆零滞留
        {
            sched::reap_exited();
            buddy::drain_deferred_refcount_releases();
            let slub_p22_before = slub::snapshot();

            // 1) Ring 3 多 FD 交错分块读取 /proc/slabinfo + 中途提前 close(fd2)/close(fd3)，校验 fd1 首尾完整无撕裂
            let mut c = alloc::vec::Vec::<u8>::new();
            c.extend_from_slice(&[0x48, 0x81, 0xEC, 0x80, 0x00, 0x00, 0x00]); // sub rsp, 128
            // fd1 = open("/proc/slabinfo", O_RDONLY=0) -> r12
            c.push(0xBF);
            let patch_proc1 = c.len();
            c.extend_from_slice(&[0, 0, 0, 0]);
            c.extend_from_slice(&[0x31, 0xF6, 0x31, 0xD2, 0xB8, 2, 0, 0, 0, 0x0F, 0x05]);
            emit_fail_if_neg(&mut c, 1);
            c.extend_from_slice(&[0x49, 0x89, 0xC4]); // r12 = fd1
            // fd2 = open("/proc/slabinfo", O_RDONLY=0) -> r13
            c.push(0xBF);
            let patch_proc2 = c.len();
            c.extend_from_slice(&[0, 0, 0, 0]);
            c.extend_from_slice(&[0x31, 0xF6, 0x31, 0xD2, 0xB8, 2, 0, 0, 0, 0x0F, 0x05]);
            emit_fail_if_neg(&mut c, 2);
            c.extend_from_slice(&[0x49, 0x89, 0xC5]); // r13 = fd2
            // fd3 = open("/proc/schedstat", O_RDONLY=0) -> r14
            c.push(0xBF);
            let patch_proc3 = c.len();
            c.extend_from_slice(&[0, 0, 0, 0]);
            c.extend_from_slice(&[0x31, 0xF6, 0x31, 0xD2, 0xB8, 2, 0, 0, 0, 0x0F, 0x05]);
            emit_fail_if_neg(&mut c, 3);
            c.extend_from_slice(&[0x49, 0x89, 0xC6]); // r14 = fd3

            // read(fd1, rsp, 23) == 23
            c.extend_from_slice(&[0x4C, 0x89, 0xE7, 0x48, 0x89, 0xE6, 0xBA, 23, 0, 0, 0]);
            c.extend_from_slice(&[0x31, 0xC0, 0x0F, 0x05]);
            emit_cmp_rax_i32_or_exit(&mut c, 23, 4);
            // read(fd2, rsp+32, 19) == 19, read(fd3, rsp+64, 31) == 31
            c.extend_from_slice(&[0x4C, 0x89, 0xEF, 0x48, 0x8D, 0x74, 0x24, 0x20, 0xBA, 19, 0, 0, 0]);
            c.extend_from_slice(&[0x31, 0xC0, 0x0F, 0x05]);
            emit_cmp_rax_i32_or_exit(&mut c, 19, 5);
            c.extend_from_slice(&[0x4C, 0x89, 0xF7, 0x48, 0x8D, 0x74, 0x24, 0x40, 0xBA, 31, 0, 0, 0]);
            c.extend_from_slice(&[0x31, 0xC0, 0x0F, 0x05]);
            emit_cmp_rax_i32_or_exit(&mut c, 31, 6);
            // 中途提前关闭 fd2 与 fd3（未读到 EOF）！
            c.extend_from_slice(&[0x4C, 0x89, 0xEF, 0xB8, 3, 0, 0, 0, 0x0F, 0x05]);
            emit_cmp_rax_i32_or_exit(&mut c, 0, 7);
            c.extend_from_slice(&[0x4C, 0x89, 0xF7, 0xB8, 3, 0, 0, 0, 0x0F, 0x05]);
            emit_cmp_rax_i32_or_exit(&mut c, 0, 8);
            // 继续读取 fd1 第 2 块 (read(fd1, rsp+23, 9) == 9)，拼出前 32 字节必须精确等于 "slabinfo - version: 2.1 (VexelOS"
            c.extend_from_slice(&[0x4C, 0x89, 0xE7, 0x48, 0x8D, 0x74, 0x24, 23, 0xBA, 9, 0, 0, 0]);
            c.extend_from_slice(&[0x31, 0xC0, 0x0F, 0x05]);
            emit_cmp_rax_i32_or_exit(&mut c, 9, 9);
            c.extend_from_slice(&[0x81, 0x7C, 0x24, 24, b'(', b'V', b'e', b'x']);
            emit_fail_if_ne(&mut c, 10);
            // 中途也直接提前关闭 fd1 并退出，验证零堆滞留！
            c.extend_from_slice(&[0x4C, 0x89, 0xE7, 0xB8, 3, 0, 0, 0, 0x0F, 0x05]);
            c.extend_from_slice(&[0x31, 0xFF, 0xB8, 60, 0, 0, 0, 0x0F, 0x05, 0xEB, 0xFE]);

            let va_slab = 0x0040_0000u32 + (c.len() as u32);
            c.extend_from_slice(b"/proc/slabinfo\0");
            let va_sched = 0x0040_0000u32 + (c.len() as u32);
            c.extend_from_slice(b"/proc/schedstat\0");
            c[patch_proc1..patch_proc1 + 4].copy_from_slice(&va_slab.to_le_bytes());
            c[patch_proc2..patch_proc2 + 4].copy_from_slice(&va_slab.to_le_bytes());
            c[patch_proc3..patch_proc3 + 4].copy_from_slice(&va_sched.to_le_bytes());

            let p22_elf = build_synthetic_elf64(&c);
            let (_, p22_rc) = user::run_elf_bytes_and_wait("m14-p22-procfs", &p22_elf)
                .expect("M14 P2-02 run m14-p22-procfs");
            drop(p22_elf);
            drop(c);
            assert_eq!(
                p22_rc, 0,
                "M14 P2-02 Ring 3 multi-FD /proc interleaved read failed at step {}",
                p22_rc
            );

            // 2) 内核侧双 OpenFileInner 交错逐 17 字节分块读完整 /proc/schedstat + 中途提前 drop 句柄 B，验证全流零撕裂
            {
                let r = vfs::resolve_from("/", "/proc/schedstat").expect("resolve /proc/schedstat");
                let m = r.fs.lookup(&r.rel_path).expect("lookup /proc/schedstat");
                let mut h_a = cap::OpenFileInner {
                    fs: alloc::sync::Arc::clone(&r.fs),
                    mountpoint: r.mountpoint.clone(),
                    rel_path: r.rel_path.clone(),
                    ino: m.ino,
                    file_type: m.file_type,
                    offset: 0,
                    open_flags: 0,
                    proc_snapshot: None,
                };
                let mut h_b = cap::OpenFileInner {
                    fs: r.fs,
                    mountpoint: r.mountpoint,
                    rel_path: r.rel_path,
                    ino: m.ino,
                    file_type: m.file_type,
                    offset: 0,
                    open_flags: 0,
                    proc_snapshot: None,
                };
                let mut stream_a = alloc::vec::Vec::<u8>::new();
                let mut tmp_a = [0u8; 17];
                let mut tmp_b = [0u8; 13];

                let na0 = h_a
                    .fs
                    .read_bound_with_snapshot(
                        &h_a.rel_path,
                        h_a.ino,
                        h_a.offset,
                        &mut tmp_a,
                        &mut h_a.proc_snapshot,
                    )
                    .expect("P2-02 h_a chunk 0");
                h_a.offset += na0 as u64;
                stream_a.extend_from_slice(&tmp_a[..na0]);
                let expected_full = alloc::string::String::from(
                    h_a.proc_snapshot
                        .as_deref()
                        .expect("P2-02 h_a must retain its own snapshot"),
                );

                // 主动让出 CPU 推进调度器统计，随后用 h_b 从 offset=0 生成新快照并中途提前 drop(h_b)
                sched::yield_now();
                let nb0 = h_b
                    .fs
                    .read_bound_with_snapshot(
                        &h_b.rel_path,
                        h_b.ino,
                        h_b.offset,
                        &mut tmp_b,
                        &mut h_b.proc_snapshot,
                    )
                    .expect("P2-02 h_b chunk 0");
                assert_eq!(nb0, tmp_b.len());
                assert!(h_b.proc_snapshot.is_some());
                drop(h_b); // 中途提前关闭句柄 B！

                // h_a 继续逐 17 字节分块读至 EOF：必须与 h_a 首次捕获快照逐字节 100% 一致，绝不受 h_b 覆盖或窃取！
                loop {
                    let n = h_a
                        .fs
                        .read_bound_with_snapshot(
                            &h_a.rel_path,
                            h_a.ino,
                            h_a.offset,
                            &mut tmp_a,
                            &mut h_a.proc_snapshot,
                        )
                        .expect("P2-02 h_a continuation");
                    if n == 0 {
                        break;
                    }
                    h_a.offset += n as u64;
                    stream_a.extend_from_slice(&tmp_a[..n]);
                }
                assert!(
                    h_a.proc_snapshot.is_none(),
                    "P2-02 h_a snapshot must auto-clear on EOF"
                );
                assert_eq!(
                    stream_a.as_slice(),
                    expected_full.as_bytes(),
                    "P2-02 interleaved /proc/schedstat stream tore across concurrent handles!"
                );
            }

            sched::reap_exited();
            buddy::drain_deferred_refcount_releases();
            let slub_p22_after = slub::snapshot();
            assert_eq!(
                slub_p22_after.total_active_objects, slub_p22_before.total_active_objects,
                "M14 P2-02 early-closed /proc FDs retained SLUB objects ({} -> {})",
                slub_p22_before.total_active_objects, slub_p22_after.total_active_objects
            );
            assert_eq!(
                slub_p22_after.large_active_pages, slub_p22_before.large_active_pages,
                "M14 P2-02 early-closed /proc FDs retained large Buddy pages ({} -> {})",
                slub_p22_before.large_active_pages, slub_p22_after.large_active_pages
            );
        }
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
