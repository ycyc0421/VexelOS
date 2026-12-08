//! POSIX USTAR (`tar`) InitRD 只读根文件系统（挂载于 `/`）。
//!
//! 直接零拷贝解析 Limine 启动模块 `/boot/initrd.tar`：
//! - 校验标准 512 字节 USTAR 魔数（`"ustar\0"` / `"ustar "`）与头部校验和；
//! - 解析八进制文件大小、权限、类型标志（常规文件/目录/符号链接）及 `prefix + name` 路径；
//! - 自动补全隐式父目录，为 `/README.txt`、`/etc/*`、`/bin/`（M3b Ring 3 占位）提供 VFS 访问。

use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec::Vec;

use crate::fs::vfs::{DirEntry, FileType, Filesystem, Metadata, StatFs, VfsError};

const TAR_BLOCK: usize = 512;

struct InitrdNode {
    ino: u64,
    file_type: FileType,
    mode: u16,
    data: &'static [u8],
}

/// POSIX USTAR InitRD 根文件系统实例。
pub struct InitrdFs {
    nodes: BTreeMap<String, InitrdNode>,
    total_bytes: usize,
}

impl InitrdFs {
    /// 解析静态 USTAR 字节镜像构建只读内存目录树（零文件数据拷贝）。
    pub fn from_tar(raw: &'static [u8]) -> Result<Self, VfsError> {
        let mut nodes: BTreeMap<String, InitrdNode> = BTreeMap::new();
        let mut next_ino = 1u64;

        nodes.insert(
            String::new(),
            InitrdNode {
                ino: next_ino,
                file_type: FileType::Dir,
                mode: 0o755,
                data: &[],
            },
        );
        next_ino += 1;

        let mut offset = 0usize;
        while offset + TAR_BLOCK <= raw.len() {
            let hdr = &raw[offset..offset + TAR_BLOCK];
            // 连续全零块标志 tar 归档结束
            if hdr.iter().all(|&b| b == 0) {
                break;
            }

            // 校验 USTAR 魔数（兼容 GNU tar "ustar " 与 POSIX "ustar\0"）
            let magic = &hdr[257..263];
            if magic != b"ustar\0" && magic != b"ustar " {
                return Err(VfsError::Corrupt("invalid USTAR magic"));
            }

            // 校验头部校验和（将 [148..156] 视为空格 0x20）
            let expected_sum = parse_octal(&hdr[148..156])?;
            let mut calc_sum: u64 = 0;
            for (i, &b) in hdr.iter().enumerate() {
                calc_sum += if (148..156).contains(&i) {
                    b' ' as u64
                } else {
                    b as u64
                };
            }
            if calc_sum != expected_sum {
                return Err(VfsError::Corrupt("USTAR header checksum mismatch"));
            }

            let name_part = cstr_from_field(&hdr[0..100]);
            let prefix_part = cstr_from_field(&hdr[345..500]);
            let full_raw = if prefix_part.is_empty() {
                String::from(name_part)
            } else {
                let mut s = String::from(prefix_part);
                s.push('/');
                s.push_str(name_part);
                s
            };

            let mode = (parse_octal(&hdr[100..108])? & 0o7777) as u16;
            let size = parse_octal(&hdr[124..136])? as usize;
            let typeflag = hdr[156];

            let data_start = offset + TAR_BLOCK;
            let data_end = data_start
                .checked_add(size)
                .ok_or(VfsError::Corrupt("USTAR entry size overflow"))?;
            if data_end > raw.len() {
                return Err(VfsError::Corrupt("USTAR entry truncated"));
            }

            let norm_rel = normalize_tar_path(&full_raw);
            if !norm_rel.is_empty() {
                // 确保所有父目录存在
                ensure_parent_dirs(&mut nodes, &norm_rel, &mut next_ino);

                let file_type = match typeflag {
                    b'5' => FileType::Dir,
                    b'2' => FileType::Symlink,
                    b'0' | 0 => FileType::File,
                    _ => FileType::File,
                };
                let data: &'static [u8] = if file_type == FileType::File {
                    &raw[data_start..data_end]
                } else {
                    &[]
                };
                let ino = nodes.get(&norm_rel).map(|n| n.ino).unwrap_or_else(|| {
                    let id = next_ino;
                    next_ino += 1;
                    id
                });
                nodes.insert(
                    norm_rel,
                    InitrdNode {
                        ino,
                        file_type,
                        mode,
                        data,
                    },
                );
            }

            let padded = size.div_ceil(TAR_BLOCK) * TAR_BLOCK;
            offset = data_start + padded;
        }

        Ok(Self {
            nodes,
            total_bytes: raw.len(),
        })
    }

    /// 返回空 InitRD 回退实例（当引导器未附加 initrd 模块时保证 `/` 仍可挂载）。
    pub fn empty() -> Self {
        let mut nodes = BTreeMap::new();
        nodes.insert(
            String::new(),
            InitrdNode {
                ino: 1,
                file_type: FileType::Dir,
                mode: 0o755,
                data: &[],
            },
        );
        Self {
            nodes,
            total_bytes: 0,
        }
    }

    /// 返回归档中包含的节点总数。
    pub fn entry_count(&self) -> usize {
        self.nodes.len()
    }
}

fn cstr_from_field(bytes: &[u8]) -> &str {
    let end = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
    core::str::from_utf8(&bytes[..end]).unwrap_or("")
}

fn parse_octal(field: &[u8]) -> Result<u64, VfsError> {
    let s = cstr_from_field(field).trim();
    if s.is_empty() {
        return Ok(0);
    }
    let mut val = 0u64;
    for b in s.bytes() {
        if !(b'0'..=b'7').contains(&b) {
            return Err(VfsError::Corrupt("invalid octal field in USTAR header"));
        }
        val = val
            .checked_mul(8)
            .and_then(|v| v.checked_add((b - b'0') as u64))
            .ok_or(VfsError::Corrupt("octal overflow in USTAR header"))?;
    }
    Ok(val)
}

fn normalize_tar_path(raw: &str) -> String {
    let mut parts: Vec<&str> = Vec::new();
    for seg in raw.split('/') {
        match seg {
            "" | "." => continue,
            ".." => {
                let _ = parts.pop();
            }
            s => parts.push(s),
        }
    }
    parts.join("/")
}

fn ensure_parent_dirs(nodes: &mut BTreeMap<String, InitrdNode>, rel: &str, next_ino: &mut u64) {
    let mut cur = String::new();
    let segs: Vec<&str> = rel.split('/').collect();
    if segs.len() <= 1 {
        return;
    }
    for seg in &segs[..segs.len() - 1] {
        if !cur.is_empty() {
            cur.push('/');
        }
        cur.push_str(seg);
        if !nodes.contains_key(&cur) {
            let ino = *next_ino;
            *next_ino += 1;
            nodes.insert(
                cur.clone(),
                InitrdNode {
                    ino,
                    file_type: FileType::Dir,
                    mode: 0o755,
                    data: &[],
                },
            );
        }
    }
}

impl Filesystem for InitrdFs {
    fn fs_type(&self) -> &'static str {
        "initrd"
    }

    fn read_only(&self) -> bool {
        true
    }

    fn statfs(&self) -> Result<StatFs, VfsError> {
        Ok(StatFs {
            fs_type: "initrd",
            block_size: TAR_BLOCK as u32,
            total_blocks: (self.total_bytes / TAR_BLOCK) as u64,
            free_blocks: 0,
            total_inodes: self.nodes.len() as u64,
            free_inodes: 0,
            read_only: true,
        })
    }

    fn lookup(&self, rel_path: &str) -> Result<Metadata, VfsError> {
        let key = rel_path.trim_matches('/');
        let node = self.nodes.get(key).ok_or(VfsError::NotFound)?;
        Ok(Metadata {
            ino: node.ino,
            file_type: node.file_type,
            size: node.data.len() as u64,
            mode: node.mode,
            nlink: if node.file_type == FileType::Dir { 2 } else { 1 },
            fs_type: "initrd",
        })
    }

    fn readdir(&self, rel_path: &str) -> Result<Vec<DirEntry>, VfsError> {
        let key = rel_path.trim_matches('/');
        let dir = self.nodes.get(key).ok_or(VfsError::NotFound)?;
        if dir.file_type != FileType::Dir {
            return Err(VfsError::NotDir);
        }

        let mut out = Vec::new();
        for (path, node) in &self.nodes {
            if path.is_empty() {
                continue;
            }
            let child_name = if key.is_empty() {
                if !path.contains('/') {
                    Some(path.as_str())
                } else {
                    None
                }
            } else if let Some(rest) = path.strip_prefix(key).and_then(|s| s.strip_prefix('/')) {
                if !rest.contains('/') {
                    Some(rest)
                } else {
                    None
                }
            } else {
                None
            };
            if let Some(name) = child_name {
                out.push(DirEntry {
                    name: String::from(name),
                    ino: node.ino,
                    file_type: node.file_type,
                });
            }
        }
        Ok(out)
    }

    fn read_at(&self, rel_path: &str, offset: u64, buf: &mut [u8]) -> Result<usize, VfsError> {
        let key = rel_path.trim_matches('/');
        let node = self.nodes.get(key).ok_or(VfsError::NotFound)?;
        if node.file_type == FileType::Dir {
            return Err(VfsError::IsDir);
        }
        let off = offset as usize;
        if off >= node.data.len() {
            return Ok(0);
        }
        let n = (node.data.len() - off).min(buf.len());
        buf[..n].copy_from_slice(&node.data[off..off + n]);
        Ok(n)
    }
}
