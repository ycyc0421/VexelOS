//! 真实 Agent 工具调用分布静态表与确定性置换生成器（零浮点、零堆分配、`no_std`）。
//!
//! 诚实口径标注：**基于真实工具调用分布的合成负载（Real-Distribution-Driven Synthetic Workload）**。
//! 本模块不包含任何原始 100 MB 数据集或本机原始会话、路径、提示文本，仅编译经过校验的聚合静态分布数组：
//! - **TraceLab (`n = 1..=15`)**：数据取自 UW SyFi TraceLab v0.0.2（CC BY 4.0，
//!   `SHA-256: 11ce51ec0a25e3d1d95b025bca2f7d1647e47571eb7cc968acd5fc64d4b4fb65`），经成功 Read 轮次筛选、
//!   批次直方图聚合和匿名测试文件映射（45,850 轮 / 55,347 次读取），可由 `scripts/extract_tracelab_dist.py` 独立复算；
//! - **Pi (`n = 1..=15`)**：本机 20 个相关会话中 160 个完整成功纯读取批次聚合统计（841 次读取）及
//!   附录 B 批内重复请求数联合分布（68 个含重复路径批次 / 132 次重复请求）。

/// 最大批次宽度（`n = 1..=15`）。
pub const MAX_BATCH_WIDTH: usize = 15;

/// Pi 完整分布批次数（160 批，841 次读取）。
pub const PI_TOTAL_BATCHES: usize = 160;
pub const PI_TOTAL_READS: usize = 841;
pub const PI_DUP_BATCHES: usize = 68;
pub const PI_DUP_REQUESTS: usize = 132;

/// TraceLab v0.0.2 完整纯 Read 轮次分布（45,850 轮，55,347 次读取）。
pub const TRACELAB_TOTAL_BATCHES: usize = 45_850;
pub const TRACELAB_TOTAL_READS: usize = 55_347;

/// TraceLab v0.0.2 纯 Read 批次宽度分布（下标 `i` 对应宽度 `n = i + 1`，保留 `n=11, 15` 两处零值）。
pub const TRACELAB_WIDTH_COUNTS: [u32; MAX_BATCH_WIDTH] = [
    39977, 3622, 1423, 575, 128, 64, 26, 12, 3, 11, 0, 3, 2, 4, 0,
];

/// 本机 Pi 纯 Read 批次宽度分布（下标 `i` 对应宽度 `n = i + 1`）。
pub const PI_WIDTH_COUNTS: [u32; MAX_BATCH_WIDTH] = [
    16, 19, 15, 15, 21, 19, 20, 19, 8, 2, 1, 1, 1, 2, 1,
];

/// 附录 B：本机 Pi 批内重复请求联合分布表项 `(width n, dup_count, batch_count)`。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PiDupEntry {
    pub width: u8,
    pub dup_count: u8,
    pub batches: u8,
}

pub const PI_JOINT_DUP_TABLE: &[PiDupEntry] = &[
    PiDupEntry { width: 1, dup_count: 0, batches: 16 },
    PiDupEntry { width: 2, dup_count: 0, batches: 17 },
    PiDupEntry { width: 2, dup_count: 1, batches: 2 },
    PiDupEntry { width: 3, dup_count: 0, batches: 11 },
    PiDupEntry { width: 3, dup_count: 1, batches: 3 },
    PiDupEntry { width: 3, dup_count: 2, batches: 1 },
    PiDupEntry { width: 4, dup_count: 0, batches: 11 },
    PiDupEntry { width: 4, dup_count: 1, batches: 3 },
    PiDupEntry { width: 4, dup_count: 2, batches: 1 },
    PiDupEntry { width: 5, dup_count: 0, batches: 10 },
    PiDupEntry { width: 5, dup_count: 1, batches: 4 },
    PiDupEntry { width: 5, dup_count: 2, batches: 4 },
    PiDupEntry { width: 5, dup_count: 3, batches: 2 },
    PiDupEntry { width: 5, dup_count: 4, batches: 1 },
    PiDupEntry { width: 6, dup_count: 0, batches: 6 },
    PiDupEntry { width: 6, dup_count: 1, batches: 8 },
    PiDupEntry { width: 6, dup_count: 2, batches: 4 },
    PiDupEntry { width: 6, dup_count: 4, batches: 1 },
    PiDupEntry { width: 7, dup_count: 0, batches: 9 },
    PiDupEntry { width: 7, dup_count: 1, batches: 6 },
    PiDupEntry { width: 7, dup_count: 2, batches: 4 },
    PiDupEntry { width: 7, dup_count: 3, batches: 1 },
    PiDupEntry { width: 8, dup_count: 0, batches: 5 },
    PiDupEntry { width: 8, dup_count: 1, batches: 5 },
    PiDupEntry { width: 8, dup_count: 2, batches: 5 },
    PiDupEntry { width: 8, dup_count: 3, batches: 2 },
    PiDupEntry { width: 8, dup_count: 4, batches: 1 },
    PiDupEntry { width: 8, dup_count: 5, batches: 1 },
    PiDupEntry { width: 9, dup_count: 0, batches: 3 },
    PiDupEntry { width: 9, dup_count: 1, batches: 1 },
    PiDupEntry { width: 9, dup_count: 2, batches: 1 },
    PiDupEntry { width: 9, dup_count: 4, batches: 1 },
    PiDupEntry { width: 9, dup_count: 5, batches: 1 },
    PiDupEntry { width: 9, dup_count: 6, batches: 1 },
    PiDupEntry { width: 10, dup_count: 0, batches: 1 },
    PiDupEntry { width: 10, dup_count: 5, batches: 1 },
    PiDupEntry { width: 11, dup_count: 3, batches: 1 },
    PiDupEntry { width: 12, dup_count: 1, batches: 1 },
    PiDupEntry { width: 13, dup_count: 4, batches: 1 },
    PiDupEntry { width: 14, dup_count: 0, batches: 2 },
    PiDupEntry { width: 15, dup_count: 0, batches: 1 },
];

/// 单批工作负载描述：批次宽度 `width (1..=15)` 与批内重复请求数 `dup_count (< width)`。
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct BatchSpec {
    pub width: u8,
    pub dup_count: u8,
}

/// 分布配置来源。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WorkloadProfile {
    Pi,
    TraceLab,
}

impl WorkloadProfile {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pi => "pi",
            Self::TraceLab => "tracelab",
        }
    }
}

/// 计算直方图在并发上限 `w` 下的理论波数 `sum_{n=1..15} count[n] * ceil(n / w)`。
pub const fn theoretical_waves_hist(counts: &[u32; MAX_BATCH_WIDTH], w: usize) -> usize {
    let mut total = 0usize;
    let mut i = 0usize;
    while i < MAX_BATCH_WIDTH {
        let n = i + 1;
        let waves_per_batch = (n + w - 1) / w;
        total += (counts[i] as usize) * waves_per_batch;
        i += 1;
    }
    total
}

/// 计算展开批次序列在并发上限 `w` 下的理论波数 `sum ceil(batch.width / w)` 与总请求数。
pub fn sequence_totals(seq: &[BatchSpec], w: usize) -> (usize, usize) {
    let w_eff = if w == 0 { 1 } else { w };
    let mut total_reqs = 0usize;
    let mut total_waves = 0usize;
    let mut i = 0usize;
    while i < seq.len() {
        let n = seq[i].width as usize;
        total_reqs += n;
        total_waves += (n + w_eff - 1) / w_eff;
        i += 1;
    }
    (total_reqs, total_waves)
}

// 编译期静态自检断言：确保编译进 ELF 的分布数组与规范书完全一致
const fn sum_counts(counts: &[u32; MAX_BATCH_WIDTH]) -> usize {
    let mut s = 0usize;
    let mut i = 0usize;
    while i < MAX_BATCH_WIDTH {
        s += counts[i] as usize;
        i += 1;
    }
    s
}

const fn sum_reads(counts: &[u32; MAX_BATCH_WIDTH]) -> usize {
    let mut s = 0usize;
    let mut i = 0usize;
    while i < MAX_BATCH_WIDTH {
        s += (i + 1) * (counts[i] as usize);
        i += 1;
    }
    s
}

const fn check_pi_joint_table() -> bool {
    let mut per_width = [0u32; MAX_BATCH_WIDTH];
    let mut dup_batches = 0usize;
    let mut dup_reqs = 0usize;
    let mut i = 0usize;
    while i < PI_JOINT_DUP_TABLE.len() {
        let e = PI_JOINT_DUP_TABLE[i];
        if e.width < 1 || e.width as usize > MAX_BATCH_WIDTH || e.dup_count >= e.width {
            return false;
        }
        per_width[(e.width - 1) as usize] += e.batches as u32;
        if e.dup_count > 0 {
            dup_batches += e.batches as usize;
            dup_reqs += (e.dup_count as usize) * (e.batches as usize);
        }
        i += 1;
    }
    let mut w = 0usize;
    while w < MAX_BATCH_WIDTH {
        if per_width[w] != PI_WIDTH_COUNTS[w] {
            return false;
        }
        w += 1;
    }
    dup_batches == PI_DUP_BATCHES && dup_reqs == PI_DUP_REQUESTS
}

const _: () = {
    assert!(sum_counts(&TRACELAB_WIDTH_COUNTS) == TRACELAB_TOTAL_BATCHES);
    assert!(sum_reads(&TRACELAB_WIDTH_COUNTS) == TRACELAB_TOTAL_READS);
    assert!(theoretical_waves_hist(&TRACELAB_WIDTH_COUNTS, 1) == 55_347);
    assert!(theoretical_waves_hist(&TRACELAB_WIDTH_COUNTS, 2) == 48_453);
    assert!(theoretical_waves_hist(&TRACELAB_WIDTH_COUNTS, 4) == 46_132);

    assert!(sum_counts(&PI_WIDTH_COUNTS) == PI_TOTAL_BATCHES);
    assert!(sum_reads(&PI_WIDTH_COUNTS) == PI_TOTAL_READS);
    assert!(theoretical_waves_hist(&PI_WIDTH_COUNTS, 1) == 841);
    assert!(theoretical_waves_hist(&PI_WIDTH_COUNTS, 2) == 462);
    assert!(theoretical_waves_hist(&PI_WIDTH_COUNTS, 4) == 275);

    assert!(check_pi_joint_table());
};

/// 确定性 64 位纯整数 PRNG（SplitMix64，零浮点，可完全跨架构复现）。
#[derive(Clone, Copy)]
pub struct SplitMix64 {
    state: u64,
}

impl SplitMix64 {
    pub const fn new(seed: u64) -> Self {
        Self { state: seed }
    }

    #[inline]
    pub fn next_u64(&mut self) -> u64 {
        self.state = self.state.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.state;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    #[inline]
    pub fn next_bounded(&mut self, bound: usize) -> usize {
        if bound <= 1 {
            return 0;
        }
        (self.next_u64() % (bound as u64)) as usize
    }
}

/// 对任意切片执行确定性 Fisher-Yates 置换（避免批次宽度随时间单调递增污染热态）。
pub fn shuffle_batches(seq: &mut [BatchSpec], seed: u64) {
    let mut rng = SplitMix64::new(seed ^ 0xA5A5_5A5A_1234_5678);
    let mut i = seq.len();
    while i > 1 {
        i -= 1;
        let j = rng.next_bounded(i + 1);
        seq.swap(i, j);
    }
}

/// 展开完整 Pi 联合分布（160 批 / 841 次读取 / 68 重复批 / 132 重复请求）并按 `seed` 确定性打散。
///
/// 返回写入的批次数（恒为 160，要求 `out.len() >= PI_TOTAL_BATCHES`）。
pub fn build_pi_sequence(out: &mut [BatchSpec], seed: u64) -> usize {
    if out.len() < PI_TOTAL_BATCHES {
        return 0;
    }
    let mut idx = 0usize;
    let mut i = 0usize;
    while i < PI_JOINT_DUP_TABLE.len() {
        let e = PI_JOINT_DUP_TABLE[i];
        let mut b = 0u8;
        while b < e.batches {
            out[idx] = BatchSpec {
                width: e.width,
                dup_count: e.dup_count,
            };
            idx += 1;
            b += 1;
        }
        i += 1;
    }
    shuffle_batches(&mut out[..idx], seed);
    idx
}

/// 按 TraceLab v0.0.2 真实直方图 CDF 确定性抽取 `count` 批（如 160 批）并打散，
/// 一次抽样后在全部调度配置上重用同一输入序列。
pub fn build_tracelab_sample_sequence(out: &mut [BatchSpec], count: usize, seed: u64) -> usize {
    let n_out = count.min(out.len());
    if n_out == 0 {
        return 0;
    }
    let mut rng = SplitMix64::new(seed ^ 0x5452_4143_454C_4142);
    let mut i = 0usize;
    while i < n_out {
        let r = rng.next_bounded(TRACELAB_TOTAL_BATCHES) as u32;
        let mut acc = 0u32;
        let mut width = 1u8;
        let mut k = 0usize;
        while k < MAX_BATCH_WIDTH {
            acc += TRACELAB_WIDTH_COUNTS[k];
            if r < acc {
                width = (k + 1) as u8;
                break;
            }
            k += 1;
        }
        out[i] = BatchSpec {
            width,
            dup_count: 0,
        };
        i += 1;
    }
    shuffle_batches(&mut out[..n_out], seed.wrapping_add(1));
    n_out
}

/// 根据 `BatchSpec` 与批内序号 `batch_idx` 合成匿名测试文件下标序列（保留批内重复路径局部性）。
///
/// 在 `num_files` 个匿名文件上：先生成 `unique = width - dup_count` 个互异文件槽（按 `batch_idx` 轮转），
/// 再将余下 `dup_count` 项确定性映射回本批已出现的文件槽。
pub fn synthesize_batch_file_indices(
    spec: BatchSpec,
    batch_idx: usize,
    num_files: usize,
    seed: u64,
    out_indices: &mut [u8; MAX_BATCH_WIDTH],
) -> usize {
    let width = (spec.width as usize).min(MAX_BATCH_WIDTH);
    if width == 0 || num_files == 0 {
        return 0;
    }
    let dup = (spec.dup_count as usize).min(width.saturating_sub(1));
    let unique = width - dup;
    let mut rng = SplitMix64::new(
        seed ^ ((batch_idx as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15)),
    );
    let base_off = rng.next_bounded(num_files);

    let mut i = 0usize;
    while i < unique {
        out_indices[i] = ((base_off + i) % num_files) as u8;
        i += 1;
    }
    while i < width {
        let pick = rng.next_bounded(unique);
        out_indices[i] = out_indices[pick];
        i += 1;
    }
    width
}

/// 运行期分布自检：校验 TraceLab 与 Pi 静态数组、理论波数和展开序列的一致性。
pub fn verify_distributions_runtime() -> bool {
    if theoretical_waves_hist(&TRACELAB_WIDTH_COUNTS, 1) != 55_347
        || theoretical_waves_hist(&TRACELAB_WIDTH_COUNTS, 2) != 48_453
        || theoretical_waves_hist(&TRACELAB_WIDTH_COUNTS, 4) != 46_132
    {
        return false;
    }
    if theoretical_waves_hist(&PI_WIDTH_COUNTS, 1) != 841
        || theoretical_waves_hist(&PI_WIDTH_COUNTS, 2) != 462
        || theoretical_waves_hist(&PI_WIDTH_COUNTS, 4) != 275
    {
        return false;
    }
    let mut buf = [BatchSpec::default(); PI_TOTAL_BATCHES];
    let n = build_pi_sequence(&mut buf, 20261223);
    if n != PI_TOTAL_BATCHES {
        return false;
    }
    let (r1, w1) = sequence_totals(&buf[..n], 1);
    let (r2, w2) = sequence_totals(&buf[..n], 2);
    let (r4, w4) = sequence_totals(&buf[..n], 4);
    r1 == 841 && r2 == 841 && r4 == 841 && w1 == 841 && w2 == 462 && w4 == 275
}
