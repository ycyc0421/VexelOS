//! 纯标量 Castagnoli CRC32C 校验实现（零 SSE4.2 / 零 XMM 浮点指令）。
//!
//! 采用编译期生成的 256 项查表（反向多项式 `0x82F6_3B78`，对应标准 `0x1EDC_6F41`），
//! 与 Linux Btrfs（`csum_type = 0`）及 ext4/JBD2 CRC32C 校验完全一致。

/// Castagnoli CRC32C 反向多项式。
const CRC32C_POLY_REV: u32 = 0x82F6_3B78;

/// 编译期预计算 256 项 CRC32C 查找表。
const CRC32C_TABLE: [u32; 256] = {
    let mut table = [0u32; 256];
    let mut i = 0usize;
    while i < 256 {
        let mut crc = i as u32;
        let mut bit = 0usize;
        while bit < 8 {
            if (crc & 1) != 0 {
                crc = (crc >> 1) ^ CRC32C_POLY_REV;
            } else {
                crc >>= 1;
            }
            bit += 1;
        }
        table[i] = crc;
        i += 1;
    }
    table
};

/// 原始增量 CRC32C 更新（不执行最终按位取反）。
#[inline]
pub fn crc32c_raw(mut crc: u32, data: &[u8]) -> u32 {
    for &byte in data {
        let idx = ((crc ^ (byte as u32)) & 0xFF) as usize;
        crc = (crc >> 8) ^ CRC32C_TABLE[idx];
    }
    crc
}

/// 标准 Castagnoli CRC32C（初值 `0xFFFF_FFFF`，最终异或 `0xFFFF_FFFF`）。
///
/// 与 Linux Btrfs 超级块及 B-Tree 节点头前 4 字节小端校验和严格逐位一致。
#[inline]
pub fn crc32c(data: &[u8]) -> u32 {
    crc32c_raw(0xFFFF_FFFF, data) ^ 0xFFFF_FFFF
}
