//! 统一虚拟文件系统（VFS）抽象层与全局挂载表（Mount Table）。
//!
//! 设计遵循 Linux VFS 语义：
//! - 强类型 [`FileType`]、[`Metadata`]、[`DirEntry`]、[`StatFs`]、[`VfsNode`] 与 [`Filesystem`] trait；
//! - 全局挂载表支持按最长路径前缀解析 `/` (`initrd`)、`/proc` (`procfs`)、`/mnt/ext4` (`ext4`)、
//!   `/mnt/btrfs` (`btrfs`)，并完整实现 POSIX 路径规范化（`.` / `..` / 多余 `/` 折叠）；
//! - 向上层 Shell 与未来 M3b Ring 3 系统调用（`open`/`read`/`write`/`stat`/`getdents`）提供统一入口。

use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::fmt;

use crate::drivers::block::BlockError;
use crate::sync::IrqSpinLock;

/// VFS 统一错误码。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VfsError {
    NotFound,
    AlreadyExists,
    NotDir,
    IsDir,
    NotEmpty,
    InvalidPath,
    ReadOnly,
    NoSpace,
    IoError,
    Unsupported,
    Corrupt(&'static str),
}

impl From<BlockError> for VfsError {
    fn from(err: BlockError) -> Self {
        match err {
            BlockError::ReadOnly => Self::ReadOnly,
            _ => Self::IoError,
        }
    }
}

impl fmt::Display for VfsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotFound => write!(f, "no such file or directory"),
            Self::AlreadyExists => write!(f, "file already exists"),
            Self::NotDir => write!(f, "not a directory"),
            Self::IsDir => write!(f, "is a directory"),
            Self::NotEmpty => write!(f, "directory not empty"),
            Self::InvalidPath => write!(f, "invalid path"),
            Self::ReadOnly => write!(f, "read-only filesystem"),
            Self::NoSpace => write!(f, "no space left on device"),
            Self::IoError => write!(f, "I/O error"),
            Self::Unsupported => write!(f, "operation not supported"),
            Self::Corrupt(msg) => write!(f, "corrupt filesystem: {}", msg),
        }
    }
}

/// VFS 节点类型。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FileType {
    File,
    Dir,
    Symlink,
    #[allow(dead_code)]
    CharDev,
}

impl FileType {
    pub fn short_tag(self) -> &'static str {
        match self {
            Self::File => "FILE",
            Self::Dir => "DIR ",
            Self::Symlink => "LINK",
            Self::CharDev => "CHAR",
        }
    }

    pub fn mode_char(self) -> char {
        match self {
            Self::File => '-',
            Self::Dir => 'd',
            Self::Symlink => 'l',
            Self::CharDev => 'c',
        }
    }
}

/// 统一文件元数据（类比 Linux `struct stat` / `struct inode` 摘要）。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Metadata {
    pub ino: u64,
    pub file_type: FileType,
    pub size: u64,
    pub mode: u16,
    pub nlink: u32,
    pub fs_type: &'static str,
}

/// 目录项摘要。
#[derive(Clone, Debug)]
pub struct DirEntry {
    pub name: String,
    pub ino: u64,
    pub file_type: FileType,
}

/// 文件系统容量统计（类比 Linux `struct statfs`）。
#[derive(Clone, Copy, Debug)]
#[allow(dead_code)]
pub struct StatFs {
    pub fs_type: &'static str,
    pub block_size: u32,
    pub total_blocks: u64,
    pub free_blocks: u64,
    pub total_inodes: u64,
    pub free_inodes: u64,
    pub read_only: bool,
}

/// 已解析的 VFS 节点句柄（绑定路径与所属文件系统）。
#[allow(dead_code)]
pub struct VfsNode {
    pub path: String,
    pub meta: Metadata,
}

/// 底层具体文件系统必须实现的统一接口。
pub trait Filesystem: Send + Sync {
    /// 文件系统类型名称（如 `"initrd"`, `"procfs"`, `"ext4"`, `"btrfs"`）。
    fn fs_type(&self) -> &'static str;
    /// 是否以只读模式挂载。
    fn read_only(&self) -> bool;
    /// 返回文件系统容量与 Inode 统计。
    fn statfs(&self) -> Result<StatFs, VfsError>;
    /// 查询挂载点相对路径（如 `""` 表示根目录，`"docs/readme.txt"`）的元数据。
    fn lookup(&self, rel_path: &str) -> Result<Metadata, VfsError>;
    /// 列举目录项。
    fn readdir(&self, rel_path: &str) -> Result<Vec<DirEntry>, VfsError>;
    /// 从文件指定字节偏移读取数据。
    fn read_at(&self, rel_path: &str, offset: u64, buf: &mut [u8]) -> Result<usize, VfsError>;
    /// 向文件指定字节偏移写入数据。
    fn write_at(&self, _rel_path: &str, _offset: u64, _data: &[u8]) -> Result<usize, VfsError> {
        Err(VfsError::ReadOnly)
    }
    /// 创建常规文件。
    fn create(&self, _rel_path: &str, _mode: u16) -> Result<Metadata, VfsError> {
        Err(VfsError::ReadOnly)
    }
    /// 创建目录。
    fn mkdir(&self, _rel_path: &str, _mode: u16) -> Result<Metadata, VfsError> {
        Err(VfsError::ReadOnly)
    }
    /// 删除文件或空目录。
    fn unlink(&self, _rel_path: &str) -> Result<(), VfsError> {
        Err(VfsError::ReadOnly)
    }
    /// 截断或扩展文件长度。
    fn truncate(&self, _rel_path: &str, _new_size: u64) -> Result<(), VfsError> {
        Err(VfsError::ReadOnly)
    }
    /// 同步脏数据与元数据到底层介质。
    fn sync(&self) -> Result<(), VfsError> {
        Ok(())
    }
}

/// 挂载条目描述（用于 `/proc/mounts` 与 `mount` 命令）。
#[derive(Clone, Debug)]
pub struct MountInfo {
    pub mountpoint: String,
    pub source: String,
    pub fs_type: &'static str,
    pub read_only: bool,
}

struct MountEntry {
    mountpoint: String,
    source: String,
    fs: Arc<dyn Filesystem>,
}

static MOUNTS: IrqSpinLock<Vec<MountEntry>> = IrqSpinLock::new(Vec::new());

/// 将任意输入路径规范化为 POSIX 绝对路径（解析 `.` 与 `..`，合并连续 `/`）。
pub fn normalize_path(path: &str) -> Result<String, VfsError> {
    let trimmed = path.trim();
    if trimmed.is_empty() {
        return Err(VfsError::InvalidPath);
    }
    let mut parts: Vec<&str> = Vec::new();
    for seg in trimmed.split('/') {
        match seg {
            "" | "." => continue,
            ".." => {
                let _ = parts.pop();
            }
            other => parts.push(other),
        }
    }
    if parts.is_empty() {
        Ok(String::from("/"))
    } else {
        let mut out = String::new();
        for p in parts {
            out.push('/');
            out.push_str(p);
        }
        Ok(out)
    }
}

/// 拆分父目录与文件名（输入需为非空相对或绝对规范路径）。
pub fn split_parent_name(rel_path: &str) -> Result<(&str, &str), VfsError> {
    let trimmed = rel_path.trim_matches('/');
    if trimmed.is_empty() {
        return Err(VfsError::InvalidPath);
    }
    match trimmed.rfind('/') {
        Some(idx) => {
            let parent = &trimmed[..idx];
            let name = &trimmed[idx + 1..];
            if name.is_empty() || name == "." || name == ".." {
                return Err(VfsError::InvalidPath);
            }
            Ok((parent, name))
        }
        None => {
            if trimmed == "." || trimmed == ".." {
                return Err(VfsError::InvalidPath);
            }
            Ok(("", trimmed))
        }
    }
}

/// 注册或替换挂载点。
pub fn mount(mountpoint: &str, source: &str, fs: Arc<dyn Filesystem>) -> Result<(), VfsError> {
    let norm = normalize_path(mountpoint)?;
    let mut table = MOUNTS.lock();
    table.retain(|m| m.mountpoint != norm);
    table.push(MountEntry {
        mountpoint: norm,
        source: String::from(source),
        fs,
    });
    // 按路径长度降序排列，确保最长前缀匹配 O(N) 首次即命中
    table.sort_by(|a, b| b.mountpoint.len().cmp(&a.mountpoint.len()));
    Ok(())
}

/// 获取当前所有挂载点快照（按路径字典序输出）。
pub fn list_mounts() -> Vec<MountInfo> {
    let mut list: Vec<MountInfo> = MOUNTS
        .lock()
        .iter()
        .map(|m| MountInfo {
            mountpoint: m.mountpoint.clone(),
            source: m.source.clone(),
            fs_type: m.fs.fs_type(),
            read_only: m.fs.read_only(),
        })
        .collect();
    list.sort_by(|a, b| a.mountpoint.cmp(&b.mountpoint));
    list
}

/// 根据规范化绝对路径匹配最长挂载点，返回 `(Filesystem, rel_path)`。
fn resolve_mount(abs_path: &str) -> Result<(Arc<dyn Filesystem>, String), VfsError> {
    let table = MOUNTS.lock();
    for entry in table.iter() {
        if entry.mountpoint == "/" {
            let rel = abs_path.trim_start_matches('/');
            return Ok((Arc::clone(&entry.fs), String::from(rel)));
        }
        if abs_path == entry.mountpoint {
            return Ok((Arc::clone(&entry.fs), String::new()));
        }
        if let Some(rest) = abs_path.strip_prefix(entry.mountpoint.as_str())
            && let Some(rel) = rest.strip_prefix('/')
        {
            return Ok((Arc::clone(&entry.fs), String::from(rel)));
        }
    }
    Err(VfsError::NotFound)
}

/// 收集某绝对目录下作为直接子目录挂载的虚拟挂载点名称（防止 InitRD 缺失空目录时 `ls /` 看不到挂载点）。
fn child_mount_dirs(abs_dir: &str) -> Vec<String> {
    let table = MOUNTS.lock();
    let mut names = Vec::new();
    for entry in table.iter() {
        if entry.mountpoint == "/" {
            continue;
        }
        let rest = if abs_dir == "/" {
            entry.mountpoint.strip_prefix('/')
        } else {
            entry
                .mountpoint
                .strip_prefix(abs_dir)
                .and_then(|s| s.strip_prefix('/'))
        };
        if let Some(rem) = rest
            && let Some(first) = rem.split('/').next()
            && !first.is_empty()
            && !names.iter().any(|n| n == first)
        {
            names.push(String::from(first));
        }
    }
    names
}

/// 查询路径元数据。
pub fn stat(path: &str) -> Result<Metadata, VfsError> {
    let norm = normalize_path(path)?;
    let (fs, rel) = resolve_mount(&norm)?;
    match fs.lookup(&rel) {
        Ok(meta) => Ok(meta),
        Err(VfsError::NotFound) if !child_mount_dirs(&norm).is_empty() => Ok(Metadata {
            ino: 0,
            file_type: FileType::Dir,
            size: 0,
            mode: 0o755,
            nlink: 2,
            fs_type: "vfs",
        }),
        Err(e) => Err(e),
    }
}

/// 打开并解析为 [`VfsNode`]。
#[allow(dead_code)]
pub fn open(path: &str) -> Result<VfsNode, VfsError> {
    let norm = normalize_path(path)?;
    let meta = stat(&norm)?;
    Ok(VfsNode { path: norm, meta })
}

/// 列举目录项（自动合并挂接于此目录之下的挂载点目录名）。
pub fn readdir(path: &str) -> Result<Vec<DirEntry>, VfsError> {
    let norm = normalize_path(path)?;
    let (fs, rel) = resolve_mount(&norm)?;
    let mut entries = match fs.readdir(&rel) {
        Ok(list) => list,
        Err(VfsError::NotFound) if !child_mount_dirs(&norm).is_empty() => Vec::new(),
        Err(e) => return Err(e),
    };
    for mdir in child_mount_dirs(&norm) {
        if !entries.iter().any(|e| e.name == mdir) {
            entries.push(DirEntry {
                name: mdir,
                ino: 0,
                file_type: FileType::Dir,
            });
        }
    }
    entries.sort_by(|a, b| a.name.cmp(&b.name));
    Ok(entries)
}

/// 查询挂载点所在文件系统的容量与 Inode 统计。
pub fn statfs(path: &str) -> Result<StatFs, VfsError> {
    let norm = normalize_path(path)?;
    let (fs, _) = resolve_mount(&norm)?;
    fs.statfs()
}

/// 从文件指定偏移读取字节。
pub fn read_at(path: &str, offset: u64, buf: &mut [u8]) -> Result<usize, VfsError> {
    let norm = normalize_path(path)?;
    let (fs, rel) = resolve_mount(&norm)?;
    fs.read_at(&rel, offset, buf)
}

/// 读取完整文件内容到 `Vec<u8>`（支持 `/proc` 动态生成文件与常规磁盘文件）。
pub fn read_to_vec(path: &str) -> Result<Vec<u8>, VfsError> {
    let norm = normalize_path(path)?;
    let (fs, rel) = resolve_mount(&norm)?;
    let meta = fs.lookup(&rel)?;
    if meta.file_type == FileType::Dir {
        return Err(VfsError::IsDir);
    }
    let mut out = Vec::with_capacity(meta.size.min(1024 * 1024) as usize);
    let mut chunk = alloc::vec![0u8; 4096];
    let mut off = 0u64;
    loop {
        let n = fs.read_at(&rel, off, &mut chunk)?;
        if n == 0 {
            break;
        }
        out.extend_from_slice(&chunk[..n]);
        off += n as u64;
        if out.len() >= 16 * 1024 * 1024 {
            break;
        }
    }
    Ok(out)
}

/// 向文件指定偏移写入字节。
pub fn write_at(path: &str, offset: u64, data: &[u8]) -> Result<usize, VfsError> {
    let norm = normalize_path(path)?;
    let (fs, rel) = resolve_mount(&norm)?;
    fs.write_at(&rel, offset, data)
}

/// 创建文件（若不存在）并覆写全部内容。
pub fn write_all(path: &str, data: &[u8]) -> Result<usize, VfsError> {
    let norm = normalize_path(path)?;
    let (fs, rel) = resolve_mount(&norm)?;
    match fs.lookup(&rel) {
        Ok(meta) => {
            if meta.file_type == FileType::Dir {
                return Err(VfsError::IsDir);
            }
            fs.truncate(&rel, 0)?;
        }
        Err(VfsError::NotFound) => {
            fs.create(&rel, 0o644)?;
        }
        Err(e) => return Err(e),
    }
    if data.is_empty() {
        return Ok(0);
    }
    fs.write_at(&rel, 0, data)
}

/// 创建空文件。
pub fn create(path: &str, mode: u16) -> Result<Metadata, VfsError> {
    let norm = normalize_path(path)?;
    let (fs, rel) = resolve_mount(&norm)?;
    fs.create(&rel, mode)
}

/// 创建目录。
pub fn mkdir(path: &str, mode: u16) -> Result<Metadata, VfsError> {
    let norm = normalize_path(path)?;
    let (fs, rel) = resolve_mount(&norm)?;
    fs.mkdir(&rel, mode)
}

/// 删除文件或空目录。
pub fn unlink(path: &str) -> Result<(), VfsError> {
    let norm = normalize_path(path)?;
    let (fs, rel) = resolve_mount(&norm)?;
    fs.unlink(&rel)
}

/// 截断文件大小。
pub fn truncate(path: &str, new_size: u64) -> Result<(), VfsError> {
    let norm = normalize_path(path)?;
    let (fs, rel) = resolve_mount(&norm)?;
    fs.truncate(&rel, new_size)
}

/// 同步全部已挂载文件系统并刷回页缓存脏页。
pub fn sync_all() -> Result<(), VfsError> {
    let fses: Vec<Arc<dyn Filesystem>> = MOUNTS.lock().iter().map(|m| Arc::clone(&m.fs)).collect();
    for fs in fses {
        fs.sync()?;
    }
    let _ = crate::fs::page_cache::sync_all()?;
    Ok(())
}
