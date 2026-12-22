//! M13b 内核密码学熵池与 ChaCha20 Fast-Key-Erasure CSPRNG 子系统。
//!
//! 关键设计要点：
//! - **纯整数、零浮点/SIMD、零外部依赖**：基于 RFC 8439 ChaCha20 20 轮块混合与 DJB Fast-Key-Erasure
//!   前向保密棘轮，满足 `xmm=0 x87=0 crc32=0` 内核指令卫生不变量；
//! - **多源启动与运行时播种**：
//!   - 硬件 `RDRAND`（按 Intel SDM 规范每 64-bit 字最多重试 10 次）与 `RDSEED`（若 CPUID 支持）；
//!   - `RDTSC` + PIT/LAPIC 时钟计数 + BSP/AP LAPIC ID + Limine 物理内存映射/模块地址 + `e1000` MAC 地址；
//!   - 4 通道无锁原子中断熵累积器（[`mix_entropy`]），由 PIT/LAPIC/PS2/AHCI/e1000 IRQ 与 AP 启动零锁注入；
//! - **SMP 安全与 O(1) 锁持有**：`IrqSpinLock` 保护核心密钥与计数器，每次 [`fill_bytes`] 仅在锁内混入新鲜熵并
//!   完成一次密钥棘轮后立即释锁，在栈上局部副本生成密钥流并在返回前以 `write_volatile` 强制清零所有临时缓冲。

use core::ptr::write_volatile;
use core::sync::atomic::{AtomicU64, Ordering, compiler_fence};

use crate::arch::{self, percpu};
use crate::boot::BootInfo;
use crate::serial_println;
use crate::sync::IrqSpinLock;

/// Intel SDM Vol. 1 §7.3.17.1 建议的 `RDRAND` / `RDSEED` 单字最大重试次数。
#[cfg(target_arch = "x86_64")]
const RDRAND_MAX_RETRIES: usize = 10;

/// RFC 8439 ChaCha20 常量 `"expand 32-byte k"`。
const CHACHA_SIGMA: [u32; 4] = [0x6170_7865, 0x3320_646E, 0x7962_2D32, 0x6B20_6574];

/// 域分离常量：熵吸收阶段 vs 密钥流生成阶段。
const DOMAIN_MIX: u64 = 0x4D49_585F_454E_5452; // "MIX_ENTR"
const DOMAIN_GEN: u64 = 0x4745_4E5F_4B45_5953; // "GEN_KEYS"

/// 256-bit 无锁中断熵累积器（4 × 64-bit 通道，供 IRQ 上半部与 AP 核零锁并发注入）。
static ENTROPY_ACCUM: [AtomicU64; 4] = [
    AtomicU64::new(0x243F_6A88_85A3_08D3),
    AtomicU64::new(0x1319_8A2E_0370_7344),
    AtomicU64::new(0xA409_3822_299F_31D0),
    AtomicU64::new(0x082E_FA98_EC4E_6C89),
];
static ENTROPY_MIX_COUNT: AtomicU64 = AtomicU64::new(0);
static BYTES_GENERATED: AtomicU64 = AtomicU64::new(0);

/// 内核 CSPRNG 状态（32 字节密钥 + 单调 64-bit 块计数器）。
struct KernelCsprng {
    key: [u8; 32],
    counter: u64,
    seeded: bool,
}

impl KernelCsprng {
    const fn new() -> Self {
        Self {
            key: [0u8; 32],
            counter: 0,
            seeded: false,
        }
    }

    /// 通过单向 ChaCha20 块（Davies-Meyer 前馈）吸收 64-bit 熵字并棘轮更新 256-bit 密钥。
    fn absorb_u64(&mut self, word: u64) {
        let mut blk = chacha20_block(&self.key, self.counter, word ^ DOMAIN_MIX);
        self.counter = self.counter.wrapping_add(1);
        for i in 0..32 {
            self.key[i] = blk[i] ^ blk[i + 32];
        }
        zeroize_bytes(&mut blk);
    }

    /// 吸收硬件随机数、时间戳与无锁中断熵累积器快照。
    fn mix_runtime_entropy(&mut self) {
        if let Some(s) = try_rdseed64() {
            self.absorb_u64(s);
        }
        if let Some(r) = try_rdrand64() {
            self.absorb_u64(r);
        }
        let tsc = arch::read_cycles();
        let ticks = arch::mono_ticks();
        let cpu_id = if percpu::is_ready() {
            percpu::current_cpu_id() as u64
        } else {
            0
        };
        let mix_cnt = ENTROPY_MIX_COUNT.load(Ordering::Relaxed);

        let mut lane_fold = tsc ^ ticks.rotate_left(23) ^ (cpu_id << 48) ^ mix_cnt.rotate_left(7);
        for (idx, lane) in ENTROPY_ACCUM.iter().enumerate() {
            let v = lane.swap(
                tsc.wrapping_add((idx as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15)),
                Ordering::Relaxed,
            );
            lane_fold ^= v.rotate_left((idx as u32) * 13);
        }
        self.absorb_u64(lane_fold);
        self.absorb_u64(arch::read_cycles().wrapping_mul(0xBF58_476D_1CE4_E5B9));
    }
}

static CSPRNG: IrqSpinLock<KernelCsprng> = IrqSpinLock::new(KernelCsprng::new());

/// SplitMix64 整数雪崩混合器（纯整数，零查表，零浮点/SIMD）。
#[inline]
fn splitmix64(mut x: u64) -> u64 {
    x = x.wrapping_add(0x9E37_79B9_7F4A_7C15);
    x = (x ^ (x >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    x = (x ^ (x >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    x ^ (x >> 31)
}

/// 强制以 `write_volatile` 清零字节切片并插入 `SeqCst` 编译器屏障，防止 LLVM 死存储消除。
#[inline(never)]
pub fn zeroize_bytes(buf: &mut [u8]) {
    for b in buf.iter_mut() {
        unsafe {
            write_volatile(b, 0);
        }
    }
    compiler_fence(Ordering::SeqCst);
}

#[inline(never)]
fn zeroize_u32s(buf: &mut [u32]) {
    for w in buf.iter_mut() {
        unsafe {
            write_volatile(w, 0);
        }
    }
    compiler_fence(Ordering::SeqCst);
}

#[inline(always)]
fn quarter_round(s: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize) {
    s[a] = s[a].wrapping_add(s[b]);
    s[d] = (s[d] ^ s[a]).rotate_left(16);
    s[c] = s[c].wrapping_add(s[d]);
    s[b] = (s[b] ^ s[c]).rotate_left(12);
    s[a] = s[a].wrapping_add(s[b]);
    s[d] = (s[d] ^ s[a]).rotate_left(8);
    s[c] = s[c].wrapping_add(s[d]);
    s[b] = (s[b] ^ s[c]).rotate_left(7);
}

/// 纯整数 RFC 8439 ChaCha20 20 轮块函数（生成 64 字节伪随机输出）。
fn chacha20_block(key: &[u8; 32], counter: u64, nonce: u64) -> [u8; 64] {
    let mut init = [0u32; 16];
    init[0] = CHACHA_SIGMA[0];
    init[1] = CHACHA_SIGMA[1];
    init[2] = CHACHA_SIGMA[2];
    init[3] = CHACHA_SIGMA[3];
    for i in 0..8 {
        let o = i * 4;
        init[4 + i] = u32::from_le_bytes([key[o], key[o + 1], key[o + 2], key[o + 3]]);
    }
    init[12] = counter as u32;
    init[13] = (counter >> 32) as u32;
    init[14] = nonce as u32;
    init[15] = (nonce >> 32) as u32;

    let mut work = init;
    for _ in 0..10 {
        // Column rounds
        quarter_round(&mut work, 0, 4, 8, 12);
        quarter_round(&mut work, 1, 5, 9, 13);
        quarter_round(&mut work, 2, 6, 10, 14);
        quarter_round(&mut work, 3, 7, 11, 15);
        // Diagonal rounds
        quarter_round(&mut work, 0, 5, 10, 15);
        quarter_round(&mut work, 1, 6, 11, 12);
        quarter_round(&mut work, 2, 7, 8, 13);
        quarter_round(&mut work, 3, 4, 9, 14);
    }

    let mut out = [0u8; 64];
    for i in 0..16 {
        let word = work[i].wrapping_add(init[i]).to_le_bytes();
        let o = i * 4;
        out[o..o + 4].copy_from_slice(&word);
    }
    zeroize_u32s(&mut work);
    zeroize_u32s(&mut init);
    out
}

/// 若 CPUID 支持 `RDRAND`，按 Intel SDM 规范最多重试 10 次读取 64-bit 硬件随机数。
#[cfg(target_arch = "x86_64")]
#[inline]
fn try_rdrand64() -> Option<u64> {
    if !arch::x86_64::cpu::has_rdrand() {
        return None;
    }
    for _ in 0..RDRAND_MAX_RETRIES {
        let mut val: u64 = 0;
        let ok: u8;
        unsafe {
            core::arch::asm!(
                "rdrand {val}",
                "setc {ok}",
                val = inout(reg) val,
                ok = out(reg_byte) ok,
                options(nomem, nostack)
            );
        }
        if ok != 0 {
            return Some(val);
        }
        core::hint::spin_loop();
    }
    None
}

#[cfg(not(target_arch = "x86_64"))]
#[inline]
fn try_rdrand64() -> Option<u64> {
    None
}

/// 若 CPUID 支持 `RDSEED`，最多重试 10 次读取 64-bit 硬件真熵种子。
#[cfg(target_arch = "x86_64")]
#[inline]
fn try_rdseed64() -> Option<u64> {
    if !arch::x86_64::cpu::has_rdseed() {
        return None;
    }
    for _ in 0..RDRAND_MAX_RETRIES {
        let mut val: u64 = 0;
        let ok: u8;
        unsafe {
            core::arch::asm!(
                "rdseed {val}",
                "setc {ok}",
                val = inout(reg) val,
                ok = out(reg_byte) ok,
                options(nomem, nostack)
            );
        }
        if ok != 0 {
            return Some(val);
        }
        core::hint::spin_loop();
    }
    None
}

#[cfg(not(target_arch = "x86_64"))]
#[inline]
fn try_rdseed64() -> Option<u64> {
    None
}

/// 启动早期播种内核 CSPRNG：混入 `RDRAND`/`RDSEED`、`RDTSC`、BSP LAPIC ID、Limine 内存映射与模块地址。
pub fn init(info: &BootInfo<'_>, bsp_lapic_id: u32) {
    let mut g = CSPRNG.lock();

    // 1. 硬件真随机源（若支持，最多采样 4 个 64-bit 字 = 256-bit 原始硬件熵）
    let mut rdrand_ok = 0usize;
    let mut rdseed_ok = 0usize;
    for _ in 0..4 {
        if let Some(s) = try_rdseed64() {
            g.absorb_u64(s);
            rdseed_ok += 1;
        }
        if let Some(r) = try_rdrand64() {
            g.absorb_u64(r);
            rdrand_ok += 1;
        }
    }

    // 2. 启动期系统唯一物理布局熵：时钟周期、BSP 硬件 ID、HHDM、内核加载地址、内存映射与模块地址
    g.absorb_u64(arch::read_cycles());
    g.absorb_u64((bsp_lapic_id as u64) | (info.usable_bytes().rotate_left(17)));
    g.absorb_u64(info.hhdm_offset ^ info.kernel_phys_base.rotate_left(11));
    g.absorb_u64(info.kernel_virt_base ^ (info.memory_map.total_entries as u64));

    let mut map_acc: u64 = 0x517C_C1B7_2722_0A95;
    for r in info.memory_regions() {
        let k = r.kind as u64;
        map_acc = splitmix64(map_acc ^ r.base ^ r.length.rotate_left(19) ^ (k << 56));
    }
    g.absorb_u64(map_acc);

    let mut mod_acc: u64 = 0x9E37_79B9_7F4A_7C15;
    for m in info.modules() {
        mod_acc = splitmix64(mod_acc ^ m.addr() ^ (m.size() as u64).rotate_left(29));
    }
    g.absorb_u64(mod_acc);
    g.absorb_u64(arch::read_cycles());
    g.seeded = true;
    drop(g);

    serial_println!(
        "[VexelOS] Random: ChaCha20 CSPRNG seeded (rdrand={} words={}, rdseed={} words={})",
        has_rdrand(),
        rdrand_ok,
        has_rdseed(),
        rdseed_ok,
    );
}

/// 在 SMP AP 上线与 PIT/LAPIC 标定后追加一轮硬件与时钟/AP 熵重播。
pub fn reseed_from_hw() {
    let mut g = CSPRNG.lock();
    g.mix_runtime_entropy();
    g.seeded = true;
}

/// 网卡探测成功后将 `e1000` 6 字节 MAC 地址与当前 `RDTSC` 混入 CSPRNG 状态。
pub fn mix_mac(mac: &[u8; 6]) {
    let packed = u64::from_le_bytes([mac[0], mac[1], mac[2], mac[3], mac[4], mac[5], 0xE1, 0x00]);
    let mut g = CSPRNG.lock();
    g.absorb_u64(packed ^ arch::read_cycles());
    g.mix_runtime_entropy();
}

/// 无锁原子熵注入钩子（安全供中断上半部与 AP 启动并发调用）。
#[inline]
pub fn mix_entropy(val: u64) {
    let tsc = arch::read_cycles();
    let count = ENTROPY_MIX_COUNT.fetch_add(1, Ordering::Relaxed);
    let mixed = splitmix64(val ^ tsc.rotate_left(17) ^ count.wrapping_mul(0x9E37_79B9_7F4A_7C15));
    let lane = (count as usize) & 3;
    ENTROPY_ACCUM[lane].fetch_xor(mixed.rotate_left((count & 63) as u32), Ordering::Relaxed);
    ENTROPY_ACCUM[(lane + 1) & 3].fetch_add(mixed, Ordering::Relaxed);
}

/// 填充密码学安全随机字节（每次调用混入新鲜 `RDRAND`/`RDTSC`/IRQ 熵并执行 Fast-Key-Erasure 棘轮）。
pub fn fill_bytes(out: &mut [u8]) {
    if out.is_empty() {
        return;
    }

    // 1. O(1) 锁内：混入新鲜熵、生成块 0、立即用前 32 字节棘轮覆盖全局密钥并推进计数器
    let blocks_needed = (out.len().saturating_add(63)) / 64;
    let (mut gen_key, base_ctr, mut blk0) = {
        let mut g = CSPRNG.lock();
        g.mix_runtime_entropy();
        let gen_key = g.key;
        let base_ctr = g.counter;
        let blk0 = chacha20_block(&gen_key, base_ctr, DOMAIN_GEN);
        // Fast-Key-Erasure：立即以 blk0[0..32] 覆盖持久状态密钥，保证严格前向保密
        g.key.copy_from_slice(&blk0[0..32]);
        g.counter = g.counter.wrapping_add(1 + blocks_needed as u64);
        g.seeded = true;
        (gen_key, base_ctr, blk0)
    };

    // 2. 锁外使用 blk0[32..64] 与局部 gen_key 生成剩余密钥流，最后强制清零所有临时缓冲
    let first = out.len().min(32);
    out[..first].copy_from_slice(&blk0[32..32 + first]);
    zeroize_bytes(&mut blk0);

    let mut off = first;
    let mut block_idx = 1u64;
    while off < out.len() {
        let mut blk = chacha20_block(&gen_key, base_ctr.wrapping_add(block_idx), DOMAIN_GEN);
        let take = (out.len() - off).min(64);
        out[off..off + take].copy_from_slice(&blk[..take]);
        zeroize_bytes(&mut blk);
        off += take;
        block_idx = block_idx.wrapping_add(1);
    }

    zeroize_bytes(&mut gen_key);
    BYTES_GENERATED.fetch_add(out.len() as u64, Ordering::Relaxed);
}

/// 返回硬件是否支持 `RDRAND` 指令。
#[inline]
pub fn has_rdrand() -> bool {
    #[cfg(target_arch = "x86_64")]
    {
        arch::x86_64::cpu::has_rdrand()
    }
    #[cfg(not(target_arch = "x86_64"))]
    {
        false
    }
}

/// 返回硬件是否支持 `RDSEED` 指令。
#[inline]
pub fn has_rdseed() -> bool {
    #[cfg(target_arch = "x86_64")]
    {
        arch::x86_64::cpu::has_rdseed()
    }
    #[cfg(not(target_arch = "x86_64"))]
    {
        false
    }
}

/// 返回内核 CSPRNG 累计生成的随机字节总数。
#[inline]
#[allow(dead_code)]
pub fn bytes_generated() -> u64 {
    BYTES_GENERATED.load(Ordering::Acquire)
}
