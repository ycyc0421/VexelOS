//! Groups 4-5 of the 5-group single-factor ablation suite (`[BENCH][ABLATION_G4..G5]`):
//! - Group 4: 4-core SMP Coordinator wakeup tail latency 2x2 ablation (RR / EEVDF / QoS / Transitive PIP);
//! - Group 5: 4-core `AgentDomain` cross-core orphan-tree atomic reap + layered security overhead breakdown.

use alloc::format;
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use crate::agent::branch::{self, BranchContext};
use crate::agent::checkout::{self, PathClass};
use crate::agent::domain;
use crate::agent::receipt::ExecutionReceipt;
use crate::arch::{cpu, pit, smp};
use crate::fs::vfs;
use crate::sched;
use crate::sched::task::{AgentRole, SpawnConfig};
use crate::sched::trace::SchedPolicy;
use crate::sync::{IrqSpinLock, RtMutex, Semaphore};
use crate::user;
use crate::user::cap::{self, CapRights};

use super::{
    CapTokenGuard, CheckoutCleanupGuard, Ext4TreeGuard, remove_ext4_tree, stats_med_p95_avg,
};

/// Group 4: 4-core SMP Coordinator wakeup tail latency 2x2 single-factor ablation.
#[derive(Clone, Copy, Debug)]
pub struct AblationG4Report {
    pub cpus: usize,
    pub samples: usize,
    pub rr_med: u64,
    pub rr_p95: u64,
    pub eevdf_eq_med: u64,
    pub eevdf_eq_p95: u64,
    pub eevdf_qos_nopip_med: u64,
    pub eevdf_qos_nopip_p95: u64,
    pub eevdf_qos_pip_med: u64,
    pub eevdf_qos_pip_p95: u64,
    pub pip_inherits: u64,
}

/// Group 5: 4-core `AgentDomain` orphan-tree atomic reap & layered security overhead breakdown.
#[derive(Clone, Copy, Debug)]
pub struct AblationG5Report {
    pub cpus: usize,
    pub rounds: usize,
    pub naive_survivors: u32,
    pub domain_survivors: u32,
    pub reap_med: u64,
    pub reap_p95: u64,
    pub receipt_bytes: usize,
    pub orphans_reaped_total: u64,
    pub sec_rounds: usize,
    pub bare_med: u64,
    pub bare_p95: u64,
    pub cap_med: u64,
    pub cap_p95: u64,
    pub fence_med: u64,
    pub fence_p95: u64,
    pub occ_med: u64,
    pub occ_p95: u64,
}

/// Group 4: 4-core SMP Coordinator wakeup tail latency 2x2 single-factor ablation.
#[inline(never)]
pub(super) fn run_g4_smp_pip_ablation() -> Result<AblationG4Report, &'static str> {
    const SAMPLES: usize = 15;
    if !pit::is_calibrated() {
        return Err("G4 requires calibrated PIT 100Hz");
    }

    let online_cpus = smp::online_cpu_count().max(1);
    let saved_policy = sched::current_policy();
    let saved_pip = crate::sync::pip_enabled();

    struct G4RestoreGuard {
        policy: SchedPolicy,
        pip: bool,
    }
    impl Drop for G4RestoreGuard {
        fn drop(&mut self) {
            let _ = sched::set_policy(self.policy);
            crate::sync::set_pip_enabled(self.pip);
        }
    }
    let _restore = G4RestoreGuard {
        policy: saved_policy,
        pip: saved_pip,
    };

    struct G4WorkersGuard {
        stop: Arc<AtomicBool>,
        tids: Vec<u32>,
    }
    impl Drop for G4WorkersGuard {
        fn drop(&mut self) {
            self.stop.store(true, Ordering::Release);
            for tid in self.tids.drain(..) {
                sched::join(tid);
            }
            sched::reap_exited();
        }
    }

    #[inline(never)]
    fn run_point(
        policy: SchedPolicy,
        coord_role: AgentRole,
        pip_on: bool,
        online_cpus: usize,
    ) -> Result<(u64, u64, u64), &'static str> {
        let _pin = sched::CpuPinGuard::pin_to_cpu(0);
        let _ = sched::set_policy(policy);
        crate::sync::set_pip_enabled(pip_on);

        let stop = Arc::new(AtomicBool::new(false));
        let mut guard = G4WorkersGuard {
            stop: Arc::clone(&stop),
            tids: Vec::with_capacity(online_cpus + 3),
        };

        let lock_a = Arc::new(RtMutex::new(()));
        let lock_b = Arc::new(RtMutex::new(()));
        let wake_sem = Arc::new(Semaphore::new(0));
        let done_sem = Arc::new(Semaphore::new(0));
        let wake_tsc = Arc::new(AtomicU64::new(0));
        let samples = Arc::new(IrqSpinLock::new(vec![0u64; SAMPLES]));

        let pip_before = sched::status().trace.pip_inherits;

        {
            let stop_c = Arc::clone(&stop);
            let lb = Arc::clone(&lock_b);
            let cfg = SpawnConfig::for_role(AgentRole::Worker);
            let tid = sched::spawn_with_config_on_cpu("g4-hold-b", cfg, 1u16 << 0, move || {
                let mut acc = 0u64;
                while !stop_c.load(Ordering::Acquire) {
                    {
                        let _gb = lb.lock();
                        for _ in 0..1500 {
                            acc = acc.wrapping_add(1);
                            core::hint::spin_loop();
                        }
                        sched::yield_now();
                        for _ in 0..800 {
                            acc = acc.wrapping_add(1);
                            core::hint::spin_loop();
                        }
                    }
                    for _ in 0..800 {
                        acc = acc.wrapping_add(1);
                        core::hint::spin_loop();
                    }
                    core::hint::black_box(acc);
                }
            })
            .map_err(|_| "G4 spawn hold-b")?;
            guard.tids.push(tid);
        }

        {
            let stop_c = Arc::clone(&stop);
            let la = Arc::clone(&lock_a);
            let lb = Arc::clone(&lock_b);
            let cfg = SpawnConfig::for_role(AgentRole::Worker);
            let tid = sched::spawn_with_config_on_cpu("g4-hold-a", cfg, 1u16 << 0, move || {
                let mut acc = 0u64;
                while !stop_c.load(Ordering::Acquire) {
                    {
                        let _ga = la.lock();
                        {
                            let _gb = lb.lock();
                            sched::yield_now();
                            for _ in 0..600 {
                                acc = acc.wrapping_add(1);
                                core::hint::spin_loop();
                            }
                        }
                    }
                    for _ in 0..800 {
                        acc = acc.wrapping_add(1);
                        core::hint::spin_loop();
                    }
                    core::hint::black_box(acc);
                }
            })
            .map_err(|_| "G4 spawn hold-a")?;
            guard.tids.push(tid);
        }

        {
            let stop_c = Arc::clone(&stop);
            let cfg = SpawnConfig::for_role(AgentRole::Worker);
            let tid = sched::spawn_with_config_on_cpu("g4-hog-0", cfg, 1u16 << 0, move || {
                let mut acc = 0u64;
                while !stop_c.load(Ordering::Acquire) {
                    for _ in 0..4000 {
                        acc = acc.wrapping_add(1);
                        core::hint::spin_loop();
                    }
                    core::hint::black_box(acc);
                }
            })
            .map_err(|_| "G4 spawn hog-0")?;
            guard.tids.push(tid);
        }

        for c in 1..online_cpus.min(4) {
            let stop_c = Arc::clone(&stop);
            let cfg = SpawnConfig::for_role(AgentRole::Worker);
            let name = match c {
                1 => "g4-smp-1",
                2 => "g4-smp-2",
                _ => "g4-smp-3",
            };
            let tid = sched::spawn_with_config_on_cpu(name, cfg, 1u16 << c, move || {
                let mut acc = 0u64;
                while !stop_c.load(Ordering::Acquire) {
                    for _ in 0..2000 {
                        acc = acc.wrapping_add(1);
                        core::hint::spin_loop();
                    }
                    core::hint::black_box(acc);
                    sched::yield_now();
                }
            })
            .map_err(|_| "G4 spawn smp hog")?;
            guard.tids.push(tid);
        }

        let coord_cfg = SpawnConfig::for_role(coord_role);
        let wsem = Arc::clone(&wake_sem);
        let dsem = Arc::clone(&done_sem);
        let wtsc = Arc::clone(&wake_tsc);
        let la_c = Arc::clone(&lock_a);
        let samp_c = Arc::clone(&samples);
        let coord_tid = sched::spawn_with_config_on_cpu("g4-coord", coord_cfg, 1u16 << 0, move || {
            for s in 0..SAMPLES {
                wsem.down();
                {
                    let _g = la_c.lock();
                    core::hint::black_box(s);
                }
                let elapsed = cpu::rdtsc_end().saturating_sub(wtsc.load(Ordering::Acquire));
                samp_c.lock()[s] = elapsed;
                dsem.up();
            }
        })
        .map_err(|_| "G4 spawn coord")?;

        sched::sleep_ticks(2);
        for _ in 0..SAMPLES {
            while wake_sem.stats().waiting == 0 {
                sched::yield_now();
            }
            sched::sleep_ticks(1);
            wake_tsc.store(cpu::rdtsc_start(), Ordering::Release);
            wake_sem.up();
            done_sem.down();
        }

        sched::join(coord_tid);
        drop(guard);
        let pip_delta = sched::status().trace.pip_inherits.saturating_sub(pip_before);
        let mut vec_copy = samples.lock().clone();
        let (med, p95, _) = stats_med_p95_avg(&mut vec_copy);
        Ok((med, p95, pip_delta))
    }

    let (rr_med, rr_p95, _) = run_point(SchedPolicy::Rr, AgentRole::Worker, false, online_cpus)?;
    let (eevdf_eq_med, eevdf_eq_p95, _) =
        run_point(SchedPolicy::Eevdf, AgentRole::Worker, false, online_cpus)?;
    let (eevdf_qos_nopip_med, eevdf_qos_nopip_p95, _) =
        run_point(SchedPolicy::Eevdf, AgentRole::Coordinator, false, online_cpus)?;
    let (eevdf_qos_pip_med, eevdf_qos_pip_p95, pip_inherits) =
        run_point(SchedPolicy::Eevdf, AgentRole::Coordinator, true, online_cpus)?;

    Ok(AblationG4Report {
        cpus: online_cpus,
        samples: SAMPLES,
        rr_med,
        rr_p95,
        eevdf_eq_med,
        eevdf_eq_p95,
        eevdf_qos_nopip_med,
        eevdf_qos_nopip_p95,
        eevdf_qos_pip_med,
        eevdf_qos_pip_p95,
        pip_inherits,
    })
}

/// Builds a minimal static `ET_EXEC` Ring 3 ELF64 probe that creates an `AgentDomain`,
/// double-forks a detached grandchild orphan, waits for the direct child (proving the
/// orphan survives naive direct-child reap), times `DOMAIN_OP_CLOSE` atomic reaping with
/// serialized `lfence; rdtsc; lfence`, verifies the 72-byte `ExecutionReceipt`, and writes
/// `(reap_cycles: u64, orphans_reaped: u64)` to `/wt/ab_g5_out/r.bin`.
#[cfg(target_arch = "x86_64")]
#[inline(never)]
fn build_g5_orphan_elf() -> Vec<u8> {
    const OUT_PATH: &[u8] = b"/mnt/ext4/var/.ab_g5_r\0";
    let mut code = Vec::with_capacity(256);
    let mut fail_patches: Vec<usize> = Vec::with_capacity(8);

    // sub rsp, 96  (rsp+0..72 = ExecutionReceipt, rsp+72..88 = [reap_cycles, orphans_reaped])
    code.extend_from_slice(&[0x48, 0x83, 0xEC, 96]);

    // 1. SYS_AGENT_DOMAIN(CREATE=1, branch=0, quota=16, flags=0, 0) -> r12 = dom_id
    code.extend_from_slice(&[0xBF, 1, 0, 0, 0]); // mov edi, 1
    code.extend_from_slice(&[0x31, 0xF6]); // xor esi, esi
    code.extend_from_slice(&[0xBA, 16, 0, 0, 0]); // mov edx, 16
    code.extend_from_slice(&[0x45, 0x31, 0xD2]); // xor r10d, r10d
    code.extend_from_slice(&[0x45, 0x31, 0xC0]); // xor r8d, r8d
    code.extend_from_slice(&[0xB8, 212, 0, 0, 0, 0x0F, 0x05]); // syscall 212
    code.extend_from_slice(&[0x48, 0x85, 0xC0, 0x0F, 0x8E, 0, 0, 0, 0]); // test rax,rax; jle fail
    fail_patches.push(code.len() - 4);
    code.extend_from_slice(&[0x49, 0x89, 0xC4]); // mov r12, rax

    // 2. SYS_FORK() -> child enters domain, forks grandchild orphan, and exits 0
    code.extend_from_slice(&[0xB8, 57, 0, 0, 0, 0x0F, 0x05]); // syscall 57
    code.extend_from_slice(&[0x48, 0x85, 0xC0, 0x0F, 0x88, 0, 0, 0, 0]); // test rax,rax; js fail
    fail_patches.push(code.len() - 4);
    code.extend_from_slice(&[0x0F, 0x85, 0, 0, 0, 0]); // jnz parent
    let jnz_parent_patch = code.len() - 4;

    // --- Direct child ---
    // SYS_AGENT_DOMAIN(ENTER=2, r12, 0, 0, 0)
    code.extend_from_slice(&[0xBF, 2, 0, 0, 0]); // mov edi, 2
    code.extend_from_slice(&[0x4C, 0x89, 0xE6]); // mov rsi, r12
    code.extend_from_slice(&[0x31, 0xD2, 0x45, 0x31, 0xD2, 0x45, 0x31, 0xC0]);
    code.extend_from_slice(&[0xB8, 212, 0, 0, 0, 0x0F, 0x05]);
    code.extend_from_slice(&[0x48, 0x85, 0xC0, 0x0F, 0x85, 0, 0, 0, 0]); // jnz fail
    fail_patches.push(code.len() - 4);
    // Second fork -> detached grandchild orphan
    code.extend_from_slice(&[0xB8, 57, 0, 0, 0, 0x0F, 0x05]);
    code.extend_from_slice(&[0x48, 0x85, 0xC0, 0x0F, 0x88, 0, 0, 0, 0]); // js fail
    fail_patches.push(code.len() - 4);
    code.extend_from_slice(&[0x74, 0x0B]); // jz grandchild (+11)
    // Direct child exits 0 immediately
    code.extend_from_slice(&[0x31, 0xFF, 0xB8, 60, 0, 0, 0, 0x0F, 0x05, 0xEB, 0xFE]);
    // Grandchild loops SYS_YIELD() forever until reaped by AgentDomain
    code.extend_from_slice(&[0xB8, 24, 0, 0, 0, 0x0F, 0x05, 0xEB, 0xF7]);

    // --- Parent ---
    let parent_label = code.len();
    let rel_parent = (parent_label as i32) - ((jnz_parent_patch + 4) as i32);
    code[jnz_parent_patch..jnz_parent_patch + 4].copy_from_slice(&rel_parent.to_le_bytes());

    // waitpid(child_pid=rax, NULL)
    code.extend_from_slice(&[0x48, 0x89, 0xC7]); // mov rdi, rax
    code.extend_from_slice(&[0x31, 0xF6]); // xor esi, esi
    code.extend_from_slice(&[0xB8, 61, 0, 0, 0, 0x0F, 0x05]); // syscall 61
    // Yield once so detached grandchild schedules across SMP cores
    code.extend_from_slice(&[0xB8, 24, 0, 0, 0, 0x0F, 0x05]); // syscall 24

    // r14 = rdtsc_start()
    code.extend_from_slice(&[0x0F, 0xAE, 0xE8, 0x0F, 0x31, 0x0F, 0xAE, 0xE8]); // lfence; rdtsc; lfence
    code.extend_from_slice(&[0x48, 0xC1, 0xE2, 32, 0x48, 0x09, 0xC2, 0x49, 0x89, 0xD6]); // shl rdx,32; or rdx,rax; mov r14,rdx

    // SYS_AGENT_DOMAIN(CLOSE=3, r12, flags=0, rsp, 0)
    code.extend_from_slice(&[0xBF, 3, 0, 0, 0]); // mov edi, 3
    code.extend_from_slice(&[0x4C, 0x89, 0xE6]); // mov rsi, r12
    code.extend_from_slice(&[0x31, 0xD2]); // xor edx, edx
    code.extend_from_slice(&[0x49, 0x89, 0xE2]); // mov r10, rsp
    code.extend_from_slice(&[0x45, 0x31, 0xC0]); // xor r8d, r8d
    code.extend_from_slice(&[0xB8, 212, 0, 0, 0, 0x0F, 0x05]);

    // r15 = rdtsc_end() - r14 (save close_rc in r13 first)
    code.extend_from_slice(&[0x49, 0x89, 0xC5]); // mov r13, rax
    code.extend_from_slice(&[0x0F, 0xAE, 0xE8, 0x0F, 0x31, 0x0F, 0xAE, 0xE8]);
    code.extend_from_slice(&[0x48, 0xC1, 0xE2, 32, 0x48, 0x09, 0xC2, 0x4C, 0x29, 0xF2, 0x49, 0x89, 0xD7]); // sub rdx,r14; mov r15,rdx

    // SYS_AGENT_DOMAIN(DESTROY=5, r12, 0, 0, 0)
    code.extend_from_slice(&[0xBF, 5, 0, 0, 0]);
    code.extend_from_slice(&[0x4C, 0x89, 0xE6]);
    code.extend_from_slice(&[0x31, 0xD2, 0x45, 0x31, 0xD2, 0x45, 0x31, 0xC0]);
    code.extend_from_slice(&[0xB8, 212, 0, 0, 0, 0x0F, 0x05]);

    // Verify close_rc == 0 and rcpt.orphans_reaped ([rsp+60]) >= 1
    code.extend_from_slice(&[0x4D, 0x85, 0xED, 0x0F, 0x85, 0, 0, 0, 0]); // test r13,r13; jnz fail
    fail_patches.push(code.len() - 4);
    code.extend_from_slice(&[0x8B, 0x44, 0x24, 60]); // mov eax, dword ptr [rsp+60]
    code.extend_from_slice(&[0x85, 0xC0, 0x0F, 0x84, 0, 0, 0, 0]); // test eax,eax; jz fail
    fail_patches.push(code.len() - 4);

    // Store [reap_cycles (r15), orphans_reaped (rax)] at [rsp+72..88]
    code.extend_from_slice(&[0x4C, 0x89, 0x7C, 0x24, 72]); // mov [rsp+72], r15
    code.extend_from_slice(&[0x48, 0x89, 0x44, 0x24, 80]); // mov [rsp+80], rax

    // SYS_OPEN(OUT_PATH, O_WRONLY|O_CREAT|O_TRUNC=0x241, 0o644=0x1A4)
    code.push(0xBF); // mov edi, imm32 (patched to OUT_PATH VA)
    let path_patch = code.len();
    code.extend_from_slice(&[0, 0, 0, 0]);
    code.extend_from_slice(&[0xBE, 0x41, 0x02, 0x00, 0x00]); // mov esi, 0x241
    code.extend_from_slice(&[0xBA, 0xA4, 0x01, 0x00, 0x00]); // mov edx, 0o644
    code.extend_from_slice(&[0xB8, 2, 0, 0, 0, 0x0F, 0x05]); // syscall 2
    code.extend_from_slice(&[0x48, 0x85, 0xC0, 0x0F, 0x88, 0, 0, 0, 0]); // js fail
    fail_patches.push(code.len() - 4);
    code.extend_from_slice(&[0x49, 0x89, 0xC5]); // mov r13, rax (fd)

    // SYS_WRITE(fd=r13, rsp+72, 16)
    code.extend_from_slice(&[0x4C, 0x89, 0xEF]); // mov rdi, r13
    code.extend_from_slice(&[0x48, 0x8D, 0x74, 0x24, 72]); // lea rsi, [rsp+72]
    code.extend_from_slice(&[0xBA, 16, 0, 0, 0]); // mov edx, 16
    code.extend_from_slice(&[0xB8, 1, 0, 0, 0, 0x0F, 0x05]); // syscall 1

    // SYS_CLOSE(fd=r13)
    code.extend_from_slice(&[0x4C, 0x89, 0xEF]);
    code.extend_from_slice(&[0xB8, 3, 0, 0, 0, 0x0F, 0x05]); // syscall 3

    // SYS_EXIT(0)
    code.extend_from_slice(&[0x31, 0xFF, 0xB8, 60, 0, 0, 0, 0x0F, 0x05, 0xEB, 0xFE]);

    // fail: SYS_EXIT(10)
    let fail_label = code.len();
    code.extend_from_slice(&[0xBF, 10, 0, 0, 0, 0xB8, 60, 0, 0, 0, 0x0F, 0x05, 0xEB, 0xFE]);

    for p in fail_patches {
        let rel = (fail_label as i32) - ((p + 4) as i32);
        code[p..p + 4].copy_from_slice(&rel.to_le_bytes());
    }
    let path_va = 0x0040_0000u32 + (code.len() as u32);
    code[path_patch..path_patch + 4].copy_from_slice(&path_va.to_le_bytes());
    code.extend_from_slice(OUT_PATH);

    let mut img = vec![0u8; 0x1000 + code.len()];
    img[0..4].copy_from_slice(&[0x7F, b'E', b'L', b'F']);
    img[4] = 2;
    img[5] = 1;
    img[6] = 1;
    img[16..18].copy_from_slice(&2u16.to_le_bytes());
    img[18..20].copy_from_slice(&62u16.to_le_bytes());
    img[20..24].copy_from_slice(&1u32.to_le_bytes());
    img[24..32].copy_from_slice(&0x0040_0000u64.to_le_bytes());
    img[32..40].copy_from_slice(&64u64.to_le_bytes());
    img[52..54].copy_from_slice(&64u16.to_le_bytes());
    img[54..56].copy_from_slice(&56u16.to_le_bytes());
    img[56..58].copy_from_slice(&2u16.to_le_bytes());
    img[64..68].copy_from_slice(&1u32.to_le_bytes());
    img[68..72].copy_from_slice(&5u32.to_le_bytes());
    img[72..80].copy_from_slice(&0x1000u64.to_le_bytes());
    img[80..88].copy_from_slice(&0x0040_0000u64.to_le_bytes());
    img[88..96].copy_from_slice(&0x0040_0000u64.to_le_bytes());
    img[96..104].copy_from_slice(&(code.len() as u64).to_le_bytes());
    img[104..112].copy_from_slice(&(code.len() as u64).to_le_bytes());
    img[112..120].copy_from_slice(&0x1000u64.to_le_bytes());
    // PT_NOTE @ 0x200: VexelOS native ABI note
    img[120..124].copy_from_slice(&4u32.to_le_bytes());
    img[124..128].copy_from_slice(&4u32.to_le_bytes());
    img[128..136].copy_from_slice(&0x200u64.to_le_bytes());
    img[152..160].copy_from_slice(&24u64.to_le_bytes());
    img[160..168].copy_from_slice(&24u64.to_le_bytes());
    img[168..176].copy_from_slice(&4u64.to_le_bytes());
    img[0x200..0x204].copy_from_slice(&8u32.to_le_bytes());
    img[0x204..0x208].copy_from_slice(&4u32.to_le_bytes());
    img[0x208..0x20c].copy_from_slice(&1u32.to_le_bytes());
    img[0x20c..0x214].copy_from_slice(b"VexelOS\0");
    img[0x214..0x218].copy_from_slice(&1u32.to_le_bytes());
    img[0x1000..0x1000 + code.len()].copy_from_slice(&code);
    img
}

#[cfg(target_arch = "riscv64")]
#[inline(never)]
fn build_g5_orphan_elf() -> Vec<u8> {
    const OUT_PATH: &[u8] = b"/mnt/ext4/var/.ab_g5_r\0";
    let mut code = Vec::with_capacity(384);
    let emit = |buf: &mut Vec<u8>, insn: u32| buf.extend_from_slice(&insn.to_le_bytes());
    let addi = |rd: u32, rs1: u32, imm: i32| (((imm as u32) & 0xFFF) << 20) | (rs1 << 15) | (rd << 7) | 0x13;
    let br = |funct3: u32, rs1: u32, rs2: u32, imm: i32| -> u32 {
        let u = imm as u32;
        (((u >> 12) & 1) << 31)
            | (((u >> 5) & 0x3F) << 25)
            | (rs2 << 20)
            | (rs1 << 15)
            | (funct3 << 12)
            | (((u >> 1) & 0xF) << 8)
            | (((u >> 11) & 1) << 7)
            | 0x63
    };
    let jal_enc = |imm: i32| -> u32 {
        let u = imm as u32;
        (((u >> 20) & 1) << 31)
            | (((u >> 1) & 0x3FF) << 21)
            | (((u >> 11) & 1) << 20)
            | (((u >> 12) & 0xFF) << 12)
            | 0x6F
    };
    let mut fail_jals: Vec<usize> = Vec::with_capacity(8);
    let push_fail_if = |buf: &mut Vec<u8>, patches: &mut Vec<usize>, ok_funct3: u32, rs1: u32, rs2: u32| {
        // if (ok) skip jal fail
        emit(buf, br(ok_funct3, rs1, rs2, 8));
        patches.push(buf.len());
        emit(buf, 0x0000_006F);
    };

    // sub sp, 96
    emit(&mut code, addi(2, 2, -96));

    // 1. SYS_AGENT_DOMAIN(CREATE=1, branch=0, quota=16, flags=0, 0) -> s2(18) = dom_id
    emit(&mut code, addi(10, 0, 1));
    emit(&mut code, addi(11, 0, 0));
    emit(&mut code, addi(12, 0, 16));
    emit(&mut code, addi(13, 0, 0));
    emit(&mut code, addi(14, 0, 0));
    emit(&mut code, addi(17, 0, 212));
    emit(&mut code, 0x0000_0073);
    push_fail_if(&mut code, &mut fail_jals, 0b100, 0, 10); // ok if 0 < a0
    emit(&mut code, addi(18, 10, 0)); // s2 = dom_id

    // 2. SYS_FORK()
    emit(&mut code, addi(17, 0, 57));
    emit(&mut code, 0x0000_0073);
    push_fail_if(&mut code, &mut fail_jals, 0b101, 10, 0); // ok if a0 >= 0
    emit(&mut code, br(0b000, 10, 0, 8)); // beq a0, x0, +8 (child)
    let parent_jal = code.len();
    emit(&mut code, 0x0000_006F);

    // --- Direct child ---
    emit(&mut code, addi(10, 0, 2)); // ENTER
    emit(&mut code, addi(11, 18, 0)); // dom_id
    emit(&mut code, addi(12, 0, 0));
    emit(&mut code, addi(13, 0, 0));
    emit(&mut code, addi(14, 0, 0));
    emit(&mut code, addi(17, 0, 212));
    emit(&mut code, 0x0000_0073);
    push_fail_if(&mut code, &mut fail_jals, 0b000, 10, 0); // ok if a0 == 0
    // Second fork -> grandchild
    emit(&mut code, addi(17, 0, 57));
    emit(&mut code, 0x0000_0073);
    push_fail_if(&mut code, &mut fail_jals, 0b101, 10, 0);
    emit(&mut code, br(0b000, 10, 0, 20)); // beq a0, x0, +20 -> grandchild
    // Direct child exits 0
    emit(&mut code, addi(10, 0, 0));
    emit(&mut code, addi(17, 0, 60));
    emit(&mut code, 0x0000_0073);
    emit(&mut code, 0x0000_006F);
    // Grandchild loops SYS_YIELD(24) forever
    emit(&mut code, addi(17, 0, 24));
    emit(&mut code, 0x0000_0073);
    emit(&mut code, jal_enc(-8));

    // --- Parent ---
    let parent_off = code.len();
    let j_parent = jal_enc((parent_off as i32) - (parent_jal as i32));
    code[parent_jal..parent_jal + 4].copy_from_slice(&j_parent.to_le_bytes());

    // waitpid(child_pid=a0, NULL)
    emit(&mut code, addi(11, 0, 0));
    emit(&mut code, addi(17, 0, 61));
    emit(&mut code, 0x0000_0073);
    // yield once
    emit(&mut code, addi(17, 0, 24));
    emit(&mut code, 0x0000_0073);

    // s4(20) = rdcycle
    emit(&mut code, 0x0330_000F); // fence rw, rw
    emit(&mut code, 0xC000_2A73); // csrr s4(20), cycle
    emit(&mut code, 0x0330_000F);

    // SYS_AGENT_DOMAIN(CLOSE=3, s2, flags=0, sp, 0)
    emit(&mut code, addi(10, 0, 3));
    emit(&mut code, addi(11, 18, 0));
    emit(&mut code, addi(12, 0, 0));
    emit(&mut code, addi(13, 2, 0));
    emit(&mut code, addi(14, 0, 0));
    emit(&mut code, addi(17, 0, 212));
    emit(&mut code, 0x0000_0073);
    emit(&mut code, addi(19, 10, 0)); // s3(19) = close_rc

    // s5(21) = rdcycle - s4
    emit(&mut code, 0x0330_000F);
    emit(&mut code, 0xC000_2AF3); // csrr s5(21), cycle
    emit(&mut code, 0x0330_000F);
    emit(&mut code, (0x20u32 << 25) | (20u32 << 20) | (21u32 << 15) | (21u32 << 7) | 0x33); // sub s5, s5, s4

    // SYS_AGENT_DOMAIN(DESTROY=5, s2, 0, 0, 0)
    emit(&mut code, addi(10, 0, 5));
    emit(&mut code, addi(11, 18, 0));
    emit(&mut code, addi(12, 0, 0));
    emit(&mut code, addi(13, 0, 0));
    emit(&mut code, addi(14, 0, 0));
    emit(&mut code, addi(17, 0, 212));
    emit(&mut code, 0x0000_0073);

    // Verify close_rc (s3) == 0 and orphans_reaped (lwu a0, 60(sp)) > 0
    push_fail_if(&mut code, &mut fail_jals, 0b000, 19, 0);
    emit(&mut code, (60u32 << 20) | (2u32 << 15) | (0b110 << 12) | (10u32 << 7) | 0x03); // lwu a0, 60(sp)
    push_fail_if(&mut code, &mut fail_jals, 0b001, 10, 0); // ok if a0 != 0

    // sd s5(21), 72(sp); sd a0(10), 80(sp)
    let sd = |rs2: u32, rs1: u32, imm: i32| -> u32 {
        let u = imm as u32;
        (((u >> 5) & 0x7F) << 25) | (rs2 << 20) | (rs1 << 15) | (0b011 << 12) | ((u & 0x1F) << 7) | 0x23
    };
    emit(&mut code, sd(21, 2, 72));
    emit(&mut code, sd(10, 2, 80));

    // SYS_OPEN(OUT_PATH, 0x241, 0x1A4)
    let path_patch = code.len();
    emit(&mut code, (10u32 << 7) | 0x37); // lui a0, hi
    emit(&mut code, addi(10, 10, 0));     // addi a0, a0, lo
    emit(&mut code, addi(11, 0, 0x241));
    emit(&mut code, addi(12, 0, 0x1A4));
    emit(&mut code, addi(17, 0, 2));
    emit(&mut code, 0x0000_0073);
    push_fail_if(&mut code, &mut fail_jals, 0b101, 10, 0);
    emit(&mut code, addi(19, 10, 0)); // s3 = fd

    // SYS_WRITE(s3, sp+72, 16)
    emit(&mut code, addi(10, 19, 0));
    emit(&mut code, addi(11, 2, 72));
    emit(&mut code, addi(12, 0, 16));
    emit(&mut code, addi(17, 0, 1));
    emit(&mut code, 0x0000_0073);

    // SYS_CLOSE(s3)
    emit(&mut code, addi(10, 19, 0));
    emit(&mut code, addi(17, 0, 3));
    emit(&mut code, 0x0000_0073);

    // SYS_EXIT(0)
    emit(&mut code, addi(10, 0, 0));
    emit(&mut code, addi(17, 0, 60));
    emit(&mut code, 0x0000_0073);
    emit(&mut code, 0x0000_006F);

    // fail: SYS_EXIT(10)
    let fail_off = code.len();
    emit(&mut code, addi(10, 0, 10));
    emit(&mut code, addi(17, 0, 60));
    emit(&mut code, 0x0000_0073);
    emit(&mut code, 0x0000_006F);

    for p in fail_jals {
        let j = jal_enc((fail_off as i32) - (p as i32));
        code[p..p + 4].copy_from_slice(&j.to_le_bytes());
    }
    let path_va = (0x0040_0000u32 + (code.len() as u32)) as i32;
    let lo = (path_va << 20) >> 20;
    let hi = (path_va - lo) as u32;
    let lui = (hi & 0xFFFF_F000) | (10u32 << 7) | 0x37;
    let add_lo = addi(10, 10, lo);
    code[path_patch..path_patch + 4].copy_from_slice(&lui.to_le_bytes());
    code[path_patch + 4..path_patch + 8].copy_from_slice(&add_lo.to_le_bytes());
    code.extend_from_slice(OUT_PATH);

    let mut img = vec![0u8; 0x1000 + code.len()];
    img[0..4].copy_from_slice(&[0x7F, b'E', b'L', b'F']);
    img[4] = 2;
    img[5] = 1;
    img[6] = 1;
    img[16..18].copy_from_slice(&2u16.to_le_bytes());
    img[18..20].copy_from_slice(&243u16.to_le_bytes()); // EM_RISCV
    img[20..24].copy_from_slice(&1u32.to_le_bytes());
    img[24..32].copy_from_slice(&0x0040_0000u64.to_le_bytes());
    img[32..40].copy_from_slice(&64u64.to_le_bytes());
    img[52..54].copy_from_slice(&64u16.to_le_bytes());
    img[54..56].copy_from_slice(&56u16.to_le_bytes());
    img[56..58].copy_from_slice(&2u16.to_le_bytes());
    img[64..68].copy_from_slice(&1u32.to_le_bytes());
    img[68..72].copy_from_slice(&5u32.to_le_bytes());
    img[72..80].copy_from_slice(&0x1000u64.to_le_bytes());
    img[80..88].copy_from_slice(&0x0040_0000u64.to_le_bytes());
    img[88..96].copy_from_slice(&0x0040_0000u64.to_le_bytes());
    img[96..104].copy_from_slice(&(code.len() as u64).to_le_bytes());
    img[104..112].copy_from_slice(&(code.len() as u64).to_le_bytes());
    img[112..120].copy_from_slice(&0x1000u64.to_le_bytes());
    // PT_NOTE @ 0x200: VexelOS native ABI note
    img[120..124].copy_from_slice(&4u32.to_le_bytes());
    img[124..128].copy_from_slice(&4u32.to_le_bytes());
    img[128..136].copy_from_slice(&0x200u64.to_le_bytes());
    img[152..160].copy_from_slice(&24u64.to_le_bytes());
    img[160..168].copy_from_slice(&24u64.to_le_bytes());
    img[168..176].copy_from_slice(&4u64.to_le_bytes());
    img[0x200..0x204].copy_from_slice(&8u32.to_le_bytes());
    img[0x204..0x208].copy_from_slice(&4u32.to_le_bytes());
    img[0x208..0x20c].copy_from_slice(&1u32.to_le_bytes());
    img[0x20c..0x214].copy_from_slice(b"VexelOS\0");
    img[0x214..0x218].copy_from_slice(&1u32.to_le_bytes());
    img[0x1000..0x1000 + code.len()].copy_from_slice(&code);
    img
}

#[inline(never)]
fn run_elf_bytes_sync(name: &str, raw: &[u8]) -> Result<(u32, i32), &'static str> {
    let parent = sched::current_tid();
    let pid = user::exec_elf_from_bytes(name, raw)?;
    let (waited, code) = user::waitpid_peek_for_parent(parent, pid as i64, None)
        .map_err(|_| "G5 waitpid failed")?;
    user::consume_zombie(parent, waited, None);
    Ok((waited, code))
}

/// Group 5: 4-core `AgentDomain` cross-core orphan-tree atomic reap + layered security overhead breakdown.
#[inline(never)]
pub(super) fn run_g5_domain_reap_and_sec_layers() -> Result<AblationG5Report, &'static str> {
    const REAP_ROUNDS: usize = 9;
    const SEC_ROUNDS: usize = 15;
    const SEC_ITERS: usize = 64;

    let online_cpus = smp::online_cpu_count().max(1);
    const RES_FILE: &str = "/mnt/ext4/var/.ab_g5_r";
    let _ = vfs::unlink(RES_FILE);
    struct FileCleanup(&'static str);
    impl Drop for FileCleanup {
        fn drop(&mut self) {
            let _ = vfs::unlink(self.0);
            let _ = vfs::sync_all();
        }
    }
    let _res_guard = FileCleanup(RES_FILE);

    let elf = build_g5_orphan_elf();
    let mut reap_cycles = vec![0u64; REAP_ROUNDS];
    let mut orphans_reaped_total = 0u64;
    let mut naive_survivors = 0u32;

    for r in 0..=REAP_ROUNDS {
        let (_, exit_code) = run_elf_bytes_sync("ab-g5-orphan", &elf)?;
        if exit_code != 0 {
            return Err("G5 orphan reap probe failed");
        }
        let raw = vfs::read_to_vec(RES_FILE).map_err(|_| "G5 read probe result")?;
        if raw.len() != 16 {
            return Err("G5 probe result length mismatch");
        }
        let cyc = u64::from_le_bytes(raw[0..8].try_into().unwrap());
        let reaped = u64::from_le_bytes(raw[8..16].try_into().unwrap());
        if reaped == 0 {
            return Err("G5 orphan reap count zero");
        }
        if r > 0 {
            reap_cycles[r - 1] = cyc;
            orphans_reaped_total += reaped;
            naive_survivors = reaped as u32;
        }
    }
    drop(elf);
    drop(_res_guard);
    sched::reap_exited();
    let domain_survivors = domain::active_domain_count() as u32;

    let base = "/mnt/ext4/.ab_g5_base";
    remove_ext4_tree(base);
    let _g_base = Ext4TreeGuard(base);
    vfs::mkdir(base, 0o755).map_err(|_| "G5 mkdir base")?;
    vfs::mkdir(&format!("{}/cache", base), 0o755).map_err(|_| "G5 mkdir cache")?;
    vfs::write_all(&format!("{}/cache/item.o", base), b"G5-SEC-ITEM\n")
        .map_err(|_| "G5 seed cache")?;
    let _ = vfs::sync_all();

    let wt_id = checkout::create_checkout("ab_g5_wt", base, None).map_err(|_| "G5 wt create")?;
    let _wt_g = CheckoutCleanupGuard(Some(wt_id));
    let bctx = BranchContext::from_wt_id(wt_id).map_err(|_| "G5 branch ctx")?;
    let tok = cap::create_root_token(CapRights::READ | CapRights::STAT)
        .map_err(|_| "G5 cap token")?;
    let _tok_g = CapTokenGuard(Some(tok));

    let host_file = format!("{}/cache/item.o", base);
    let wt_file = "/wt/ab_g5_wt/cache/item.o";

    let mut bare_v = vec![0u64; SEC_ROUNDS];
    let mut cap_v = vec![0u64; SEC_ROUNDS];
    let mut fence_v = vec![0u64; SEC_ROUNDS];
    let mut occ_v = vec![0u64; SEC_ROUNDS];

    for r in 0..=SEC_ROUNDS {
        let t0 = cpu::rdtsc_start();
        for _ in 0..SEC_ITERS {
            let _ = core::hint::black_box(vfs::stat(&host_file));
        }
        let c0 = cpu::rdtsc_end().saturating_sub(t0) / (SEC_ITERS as u64);

        let t1 = cpu::rdtsc_start();
        for _ in 0..SEC_ITERS {
            let _ = core::hint::black_box(cap::check_rights(tok, CapRights::READ));
            let _ = core::hint::black_box(vfs::stat(&host_file));
        }
        let c1 = cpu::rdtsc_end().saturating_sub(t1) / (SEC_ITERS as u64);

        let t2 = cpu::rdtsc_start();
        for _ in 0..SEC_ITERS {
            let _ = core::hint::black_box(cap::check_rights(tok, CapRights::READ));
            let _ = core::hint::black_box(branch::route_posix_path(&bctx, "cache/item.o", false));
            let _ = core::hint::black_box(checkout::classify_path("cache/item.o") == PathClass::Cache);
            let _ = core::hint::black_box(vfs::stat(wt_file));
        }
        let c2 = cpu::rdtsc_end().saturating_sub(t2) / (SEC_ITERS as u64);

        let t3 = cpu::rdtsc_start();
        for _ in 0..SEC_ITERS {
            let _ = core::hint::black_box(cap::check_rights(tok, CapRights::READ));
            let _ = core::hint::black_box(branch::route_posix_path(&bctx, "cache/item.o", false));
            let _ = core::hint::black_box(checkout::classify_path("cache/item.o") == PathClass::Cache);
            let _ = core::hint::black_box(vfs::stat(wt_file));
            let _ = core::hint::black_box(branch::get_gen(wt_id, "cache/item.o"));
        }
        let c3 = cpu::rdtsc_end().saturating_sub(t3) / (SEC_ITERS as u64);

        if r > 0 {
            bare_v[r - 1] = c0;
            cap_v[r - 1] = c1;
            fence_v[r - 1] = c2;
            occ_v[r - 1] = c3;
        }
    }

    drop(_tok_g);
    drop(_wt_g);
    drop(_g_base);

    let (reap_med, reap_p95, _) = stats_med_p95_avg(&mut reap_cycles);
    let (bare_med, bare_p95, _) = stats_med_p95_avg(&mut bare_v);
    let (cap_med, cap_p95, _) = stats_med_p95_avg(&mut cap_v);
    let (fence_med, fence_p95, _) = stats_med_p95_avg(&mut fence_v);
    let (occ_med, occ_p95, _) = stats_med_p95_avg(&mut occ_v);

    Ok(AblationG5Report {
        cpus: online_cpus,
        rounds: REAP_ROUNDS,
        naive_survivors,
        domain_survivors,
        reap_med,
        reap_p95,
        receipt_bytes: core::mem::size_of::<ExecutionReceipt>(),
        orphans_reaped_total,
        sec_rounds: SEC_ROUNDS,
        bare_med,
        bare_p95,
        cap_med,
        cap_p95,
        fence_med,
        fence_p95,
        occ_med,
        occ_p95,
    })
}
