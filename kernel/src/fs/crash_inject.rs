//! 确定性块设备掉电与 4 KiB 跨扇区撕裂写（Torn-Write）故障注入器。
//!
//! 封装任意底层 [`BlockDevice`]（通常为临时 [`OverlayBlockDevice`]），提供三种确定性模式：
//! - `PassThrough`：透明透传读写与刷盘（用于基准预置或掉电重启后的 JBD2 恢复挂载）；
//! - `Record`：完整记录工作负载发出的每一次 `write_sectors` 与 `flush` 操作轨迹；
//! - `Inject { cut_after_writes, tear_sectors_on_cut }`：放行前 `cut_after_writes` 次完整写，
//!   在第 `cut_after_writes` 次写入时可选仅落盘前 `tear_sectors_on_cut` 个 512B 扇区（模拟真实
//!   硬件 4 KiB 块写到一半突发掉电的跨扇区撕裂写），随后锁存 `power_lost = true` 并拒绝一切后续写入与刷盘。

use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;

use crate::drivers::block::{BlockDevice, BlockError, SECTOR_SIZE, validate_sector_io};
use crate::sync::TaskMutex;

/// 单条块层写/刷盘跟踪记录。
#[derive(Clone, Copy, Debug)]
pub struct IoTraceOp {
    pub op_idx: usize,
    pub lba: u64,
    pub sectors: u64,
    pub is_flush: bool,
}

/// 故障注入器运行模式。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FaultMode {
    /// 透明透传，不记录也不注入故障（用于恢复重启阶段）。
    PassThrough,
    /// 记录所有 `write_sectors` 与 `flush` 轨迹。
    Record,
    /// 在第 `cut_after_writes` 次 `write_sectors` 处触发掉电（若 `tear_sectors_on_cut > 0` 则先写入部分 512B 扇区）。
    Inject {
        cut_after_writes: usize,
        tear_sectors_on_cut: usize,
    },
}

struct FaultState {
    mode: FaultMode,
    write_count: usize,
    flush_count: usize,
    power_lost: bool,
    torn_triggered: bool,
    trace: Vec<IoTraceOp>,
}

/// 确定性掉电/撕裂写故障注入块设备封装。
pub struct FaultInjectBlockDevice {
    name: String,
    lower: Arc<dyn BlockDevice>,
    state: TaskMutex<FaultState>,
}

impl FaultInjectBlockDevice {
    /// 以透明透传模式构造故障注入器（可在后续通过 [`Self::arm_inject`] 随时上膛）。
    pub fn new_passthrough(name: &str, lower: Arc<dyn BlockDevice>) -> Self {
        Self {
            name: String::from(name),
            lower,
            state: TaskMutex::new(FaultState {
                mode: FaultMode::PassThrough,
                write_count: 0,
                flush_count: 0,
                power_lost: false,
                torn_triggered: false,
                trace: Vec::new(),
            }),
        }
    }

    /// 以轨迹录制模式构造故障注入器，用于干跑测绘真实工作负载的块写与刷盘总数。
    pub fn new_record(name: &str, lower: Arc<dyn BlockDevice>) -> Self {
        Self {
            name: String::from(name),
            lower,
            state: TaskMutex::new(FaultState {
                mode: FaultMode::Record,
                write_count: 0,
                flush_count: 0,
                power_lost: false,
                torn_triggered: false,
                trace: Vec::new(),
            }),
        }
    }

    /// 以确定性掉电/撕裂写模式构造故障注入器。
    pub fn new_inject(
        name: &str,
        lower: Arc<dyn BlockDevice>,
        cut_after_writes: usize,
        tear_sectors_on_cut: usize,
    ) -> Self {
        Self {
            name: String::from(name),
            lower,
            state: TaskMutex::new(FaultState {
                mode: FaultMode::Inject {
                    cut_after_writes,
                    tear_sectors_on_cut,
                },
                write_count: 0,
                flush_count: 0,
                power_lost: false,
                torn_triggered: false,
                trace: Vec::new(),
            }),
        }
    }

    /// 运行期上膛故障注入（清零写计数与掉电锁存，进入 `Inject` 模式）。
    pub fn arm_inject(&self, cut_after_writes: usize, tear_sectors_on_cut: usize) {
        let mut st = self.state.lock();
        st.mode = FaultMode::Inject {
            cut_after_writes,
            tear_sectors_on_cut,
        };
        st.write_count = 0;
        st.flush_count = 0;
        st.power_lost = false;
        st.torn_triggered = false;
    }

    /// 模拟重新上电重启：清除 `power_lost` 锁存并切回 `PassThrough`，允许新挂载的 `Ext4Fs` 执行崩溃恢复。
    pub fn power_restore(&self) {
        let mut st = self.state.lock();
        st.power_lost = false;
        st.mode = FaultMode::PassThrough;
    }

    /// 导出当前已记录的 `(write_count, flush_count, trace)` 快照。
    pub fn trace_snapshot(&self) -> (usize, usize, Vec<IoTraceOp>) {
        let st = self.state.lock();
        (st.write_count, st.flush_count, st.trace.clone())
    }

    /// 查询本次运行是否已触发模拟掉电。
    #[allow(dead_code)]
    pub fn power_was_lost(&self) -> bool {
        self.state.lock().power_lost
    }

    /// 查询本次运行是否已实际落盘了部分 512B 扇区的 4 KiB 撕裂写。
    #[allow(dead_code)]
    pub fn torn_was_triggered(&self) -> bool {
        self.state.lock().torn_triggered
    }
}

impl BlockDevice for FaultInjectBlockDevice {
    fn name(&self) -> &str {
        &self.name
    }

    fn sector_count(&self) -> u64 {
        self.lower.sector_count()
    }

    fn read_only(&self) -> bool {
        self.lower.read_only()
    }

    fn read_sectors(&self, lba: u64, buf: &mut [u8]) -> Result<(), BlockError> {
        self.lower.read_sectors(lba, buf)
    }

    fn write_sectors(&self, lba: u64, buf: &[u8]) -> Result<(), BlockError> {
        if self.lower.read_only() {
            return Err(BlockError::ReadOnly);
        }
        let count = validate_sector_io(self.lower.sector_count(), lba, buf.len())?;
        let mut st = self.state.lock();
        if st.power_lost {
            return Err(BlockError::IoError);
        }
        match st.mode {
            FaultMode::PassThrough => self.lower.write_sectors(lba, buf),
            FaultMode::Record => {
                let op_idx = st.write_count;
                st.write_count = st.write_count.saturating_add(1);
                st.trace.push(IoTraceOp {
                    op_idx,
                    lba,
                    sectors: count,
                    is_flush: false,
                });
                self.lower.write_sectors(lba, buf)
            }
            FaultMode::Inject {
                cut_after_writes,
                tear_sectors_on_cut,
            } => {
                if st.write_count < cut_after_writes {
                    st.write_count = st.write_count.saturating_add(1);
                    self.lower.write_sectors(lba, buf)
                } else {
                    if tear_sectors_on_cut > 0 {
                        let partial_secs = (tear_sectors_on_cut as u64).min(count) as usize;
                        if partial_secs > 0 {
                            let partial_bytes = partial_secs * SECTOR_SIZE;
                            let _ = self.lower.write_sectors(lba, &buf[..partial_bytes]);
                            st.torn_triggered = true;
                        }
                    }
                    st.power_lost = true;
                    Err(BlockError::IoError)
                }
            }
        }
    }

    fn flush(&self) -> Result<(), BlockError> {
        let mut st = self.state.lock();
        if st.power_lost {
            return Err(BlockError::IoError);
        }
        if st.mode == FaultMode::Record {
            st.flush_count = st.flush_count.saturating_add(1);
            let op_idx = st.write_count;
            st.trace.push(IoTraceOp {
                op_idx,
                lba: 0,
                sectors: 0,
                is_flush: true,
            });
        }
        self.lower.flush()
    }
}
