//! VexelOS 验证、压测与教学演示模块（自检套件、微基准、AI-Native 基准与调度演示）。
//!
//! 集中收敛内核白盒自检、性能压测与教学演示桩，严格保留全部 `#[cfg(feature = "qemu-test")]`
//! 条件编译门禁，确保生产内核二进制零冒烟桩与零 `0xf4` 指令。

pub mod bench_agent;
pub mod bench_micro;
pub mod sched_demo;
pub mod selftest;
