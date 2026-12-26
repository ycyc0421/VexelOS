//! 统一虚拟文件系统（VFS）抽象层与全局挂载表（Mount Table）。
//!
//! 设计遵循 Linux VFS 语义：
//! - 强类型 [`FileType`]、[`Metadata`]、[`DirEntry`]、[`StatFs`]、[`VfsNode`] 与 [`Filesystem`] trait；
//! - 全局挂载表支持按最长路径前缀解析 `/` (`initrd`)、`/proc` (`procfs`)、`/mnt/ext4` (`ext4`) 与
//!   `/wt` (`checkout`)，并完整实现 POSIX 路径规范化（`.` / `..` / 多余 `/` 折叠）；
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
    QuotaExceeded,
    PermissionDenied,
    Stale,
    Busy,
    IoError,
    Unsupported,
    Corrupt(&'static str),
}

impl From<BlockError> for VfsError {
    fn from(err: BlockError) -> Self {
        match err {
            BlockError::ReadOnly => Self::ReadOnly,
            BlockError::QuotaExceeded => Self::QuotaExceeded,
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
            Self::QuotaExceeded => write!(f, "memory quota exceeded"),
            Self::PermissionDenied => write!(f, "permission denied"),
            Self::Stale => write!(f, "stale file handle"),
            Self::Busy => write!(f, "device or resource busy"),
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
    /// 文件系统类型名称（如 `"initrd"`, `"procfs"`, `"ext4"`, `"checkout"`）。
    fn fs_type(&self) -> &'static str;
    /// 是否以只读模式挂载。
    fn read_only(&self) -> bool;
    /// 返回文件系统容量与 Inode 统计。
    #[cfg_attr(not(feature = "qemu-test"), allow(dead_code))]
    fn statfs(&self) -> Result<StatFs, VfsError>;
    /// 查询挂载点相对路径（如 `""` 表示根目录，`"docs/readme.txt"`）的元数据。
    fn lookup(&self, rel_path: &str) -> Result<Metadata, VfsError>;
    /// 列举目录项。
    fn readdir(&self, rel_path: &str) -> Result<Vec<DirEntry>, VfsError>;
    /// 按回调流式遍历目录项，回调返回 `Ok(true)` 继续、`Ok(false)` 提前停止（零全量 `Vec<DirEntry>` 预分配）。
    fn readdir_visit(
        &self,
        rel_path: &str,
        visitor: &mut dyn FnMut(&str, u64, FileType) -> Result<bool, VfsError>,
    ) -> Result<(), VfsError> {
        for entry in self.readdir(rel_path)? {
            if !visitor(&entry.name, entry.ino, entry.file_type)? {
                break;
            }
        }
        Ok(())
    }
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
    /// 修改文件或目录的权限位（`mode & 0o7777`）。
    fn set_mode(&self, _rel_path: &str, _mode: u16) -> Result<(), VfsError> {
        Err(VfsError::Unsupported)
    }
    /// 同步脏数据与元数据到底层介质。
    fn sync(&self) -> Result<(), VfsError> {
        Ok(())
    }
    /// 按已绑定的稳定 `(rel_path, expected_ino)` 查询元数据（拒绝路径替换重定向）。
    fn stat_bound(&self, rel_path: &str, expected_ino: u64) -> Result<Metadata, VfsError> {
        let meta = self.lookup(rel_path)?;
        if meta.ino != expected_ino {
            return Err(VfsError::NotFound);
        }
        Ok(meta)
    }
    /// 按已绑定的稳定 `(rel_path, expected_ino)` 读取数据（拒绝路径替换重定向）。
    fn read_bound(
        &self,
        rel_path: &str,
        expected_ino: u64,
        offset: u64,
        buf: &mut [u8],
    ) -> Result<usize, VfsError> {
        let meta = self.lookup(rel_path)?;
        if meta.ino != expected_ino {
            return Err(VfsError::NotFound);
        }
        self.read_at(rel_path, offset, buf)
    }
    /// 支持每打开句柄专属动态快照的绑定读取（默认转发至 [`Filesystem::read_bound`]；
    /// `ProcFs` 覆写此方法将动态遥测快照存入每句柄专属 `snapshot`，零全局状态、零并发撕裂、关 FD 自动释放）。
    fn read_bound_with_snapshot(
        &self,
        rel_path: &str,
        expected_ino: u64,
        offset: u64,
        buf: &mut [u8],
        _snapshot: &mut Option<String>,
    ) -> Result<usize, VfsError> {
        self.read_bound(rel_path, expected_ino, offset, buf)
    }
    /// 按已绑定的稳定 `(rel_path, expected_ino)` 写入数据（拒绝路径替换重定向）。
    fn write_bound(
        &self,
        rel_path: &str,
        expected_ino: u64,
        offset: u64,
        data: &[u8],
    ) -> Result<usize, VfsError> {
        let meta = self.lookup(rel_path)?;
        if meta.ino != expected_ino {
            return Err(VfsError::NotFound);
        }
        self.write_at(rel_path, offset, data)
    }
    /// 按已绑定的稳定 `(rel_path, expected_ino)` 原子删除常规文件（拒绝路径替换或删错非目标 inode/目录）。
    fn unlink_bound(&self, _rel_path: &str, _expected_ino: u64) -> Result<(), VfsError> {
        Err(VfsError::ReadOnly)
    }
    /// 若底层文件系统由静态不可变只读内存镜像支撑（如 `InitrdFs`），直接返回零拷贝字节切片以避开大块连续堆分配。
    fn static_slice(&self, _rel_path: &str) -> Option<&'static [u8]> {
        None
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

/// 将任意输入路径规范化为 POSIX 绝对路径（解析 `.` 与 `..`，合并连续 `/`；保留合法首尾空格文件名）。
pub fn normalize_path(path: &str) -> Result<String, VfsError> {
    if path.is_empty() || path.bytes().any(|b| b == 0) {
        return Err(VfsError::InvalidPath);
    }
    let mut parts: Vec<&str> = Vec::new();
    for seg in path.split('/') {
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

/// 经逐分量目录校验与挂载点匹配解析后的 VFS 路径结果（面向 M3b 受限命名空间根路径解析）。
pub struct ResolvedVfsPath {
    pub abs_path: String,
    pub mountpoint: String,
    pub fs: Arc<dyn Filesystem>,
    pub rel_path: String,
    pub trailing_slash: bool,
    pub leaf_is_dot_or_dotdot: bool,
}

/// 获取当前所有挂载点快照（先克隆句柄释放 `MOUNTS` 锁后再调用文件系统回调，严禁持自旋锁重入）。
pub fn list_mounts() -> Vec<MountInfo> {
    let snapshot: Vec<(String, String, Arc<dyn Filesystem>)> = {
        MOUNTS
            .lock()
            .iter()
            .map(|m| (m.mountpoint.clone(), m.source.clone(), Arc::clone(&m.fs)))
            .collect()
    };
    let mut list: Vec<MountInfo> = snapshot
        .into_iter()
        .map(|(mountpoint, source, fs)| MountInfo {
            mountpoint,
            source,
            fs_type: fs.fs_type(),
            read_only: fs.read_only(),
        })
        .collect();
    list.sort_by(|a, b| a.mountpoint.cmp(&b.mountpoint));
    list
}

/// 根据规范化绝对路径匹配最长挂载点，返回 `(mountpoint, Filesystem, rel_path)`。
fn resolve_mount(abs_path: &str) -> Result<(String, Arc<dyn Filesystem>, String), VfsError> {
    let table = MOUNTS.lock();
    for entry in table.iter() {
        if entry.mountpoint == "/" {
            let rel = abs_path.trim_start_matches('/');
            return Ok((entry.mountpoint.clone(), Arc::clone(&entry.fs), String::from(rel)));
        }
        if abs_path == entry.mountpoint {
            return Ok((entry.mountpoint.clone(), Arc::clone(&entry.fs), String::new()));
        }
        if let Some(rest) = abs_path.strip_prefix(entry.mountpoint.as_str())
            && let Some(rel) = rest.strip_prefix('/')
        {
            return Ok((entry.mountpoint.clone(), Arc::clone(&entry.fs), String::from(rel)));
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

/// 校验规范化绝对路径 `abs_dir` 存在且为目录（兼容位于其下的虚拟挂载点前缀目录）。
fn ensure_is_dir_abs(abs_dir: &str) -> Result<(), VfsError> {
    let (_, fs, rel) = resolve_mount(abs_dir)?;
    match fs.lookup(&rel) {
        Ok(meta) => {
            if meta.file_type == FileType::Dir {
                Ok(())
            } else {
                Err(VfsError::NotDir)
            }
        }
        Err(VfsError::NotFound) if !child_mount_dirs(abs_dir).is_empty() => Ok(()),
        Err(e) => Err(e),
    }
}

fn join_root_and_parts(root: &str, parts: &[&str]) -> String {
    if parts.is_empty() {
        return String::from(root);
    }
    let mut out = if root == "/" {
        String::new()
    } else {
        String::from(root)
    };
    for p in parts {
        out.push('/');
        out.push_str(p);
    }
    out
}

/// 相对于受限命名空间根 `root`（如 `"/"` 或 M3b 隔离根）逐分量解析路径：
/// - 校验每一个中间分量均存在且为目录（拒绝 `/file/../x` 与 `/missing/../x`）；
/// - 将 `..` 严格钳制在 `root` 之内，防止路径穿越逃逸；
/// - 保留末尾 `/` 与 `.`/`..` 原始末段标记，供 `unlink`/`rmdir`/`create` 严格校验。
pub fn resolve_from(root: &str, path: &str) -> Result<ResolvedVfsPath, VfsError> {
    let norm_root = normalize_path(root)?;
    if path.is_empty() || path.bytes().any(|b| b == 0) {
        return Err(VfsError::InvalidPath);
    }
    let trailing_slash = path.len() > 1 && path.ends_with('/');
    let last_raw_seg = path.split('/').rfind(|s| !s.is_empty());
    let leaf_is_dot_or_dotdot = matches!(last_raw_seg, None | Some(".") | Some(".."));

    let mut rel_parts: Vec<&str> = Vec::new();
    for seg in path.split('/') {
        if seg.is_empty() {
            continue;
        }
        // 在越过当前路径进入下一分量（含 `.` / `..`）前，强制校验当前节点是真实目录
        let cur_abs = join_root_and_parts(&norm_root, &rel_parts);
        ensure_is_dir_abs(&cur_abs)?;

        match seg {
            "." => {}
            ".." => {
                let _ = rel_parts.pop();
            }
            other => rel_parts.push(other),
        }
    }

    let abs_path = join_root_and_parts(&norm_root, &rel_parts);
    let (mountpoint, fs, rel_path) = resolve_mount(&abs_path)?;
    Ok(ResolvedVfsPath {
        abs_path,
        mountpoint,
        fs,
        rel_path,
        trailing_slash,
        leaf_is_dot_or_dotdot,
    })
}

/// 查询路径元数据。
pub fn stat(path: &str) -> Result<Metadata, VfsError> {
    let r = resolve_from("/", path)?;
    match r.fs.lookup(&r.rel_path) {
        Ok(meta) => {
            if r.trailing_slash && meta.file_type != FileType::Dir {
                return Err(VfsError::NotDir);
            }
            Ok(meta)
        }
        Err(VfsError::NotFound) if !child_mount_dirs(&r.abs_path).is_empty() => Ok(Metadata {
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
    let r = resolve_from("/", path)?;
    let meta = stat(path)?;
    Ok(VfsNode {
        path: r.abs_path,
        meta,
    })
}

/// 列举目录项（自动合并挂接于此目录之下的挂载点目录名）。
pub fn readdir(path: &str) -> Result<Vec<DirEntry>, VfsError> {
    let r = resolve_from("/", path)?;
    let mut entries = match r.fs.readdir(&r.rel_path) {
        Ok(list) => list,
        Err(VfsError::NotFound) if !child_mount_dirs(&r.abs_path).is_empty() => Vec::new(),
        Err(e) => return Err(e),
    };
    for mdir in child_mount_dirs(&r.abs_path) {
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

/// 按回调流式遍历目录项（含子挂载点目录名），回调返回 `Ok(false)` 立即停止，避免对大目录预分配无界 `Vec`。
pub fn readdir_visit(
    path: &str,
    visitor: &mut dyn FnMut(&str, u64, FileType) -> Result<bool, VfsError>,
) -> Result<(), VfsError> {
    let r = resolve_from("/", path)?;
    let mut keep_going = true;
    match r.fs.readdir_visit(&r.rel_path, &mut |name, ino, ft| {
        let cont = visitor(name, ino, ft)?;
        if !cont {
            keep_going = false;
        }
        Ok(cont)
    }) {
        Ok(()) => {}
        Err(VfsError::NotFound) if !child_mount_dirs(&r.abs_path).is_empty() => {}
        Err(e) => return Err(e),
    }
    if keep_going {
        for mdir in child_mount_dirs(&r.abs_path) {
            if !visitor(&mdir, 0, FileType::Dir)? {
                break;
            }
        }
    }
    Ok(())
}

/// 查询挂载点所在文件系统的容量与 Inode 统计（先校验目标路径存在）。
#[cfg_attr(not(feature = "qemu-test"), allow(dead_code))]
pub fn statfs(path: &str) -> Result<StatFs, VfsError> {
    let _ = stat(path)?;
    let r = resolve_from("/", path)?;
    r.fs.statfs()
}

/// 从文件指定偏移读取字节。
pub fn read_at(path: &str, offset: u64, buf: &mut [u8]) -> Result<usize, VfsError> {
    let r = resolve_from("/", path)?;
    if r.trailing_slash {
        return Err(VfsError::NotDir);
    }
    r.fs.read_at(&r.rel_path, offset, buf)
}

/// 若路径位于只读零拷贝内存镜像（如 `InitrdFs`），直接返回静态字节切片（零堆分配）。
pub fn read_static_slice(path: &str) -> Option<&'static [u8]> {
    let r = resolve_from("/", path).ok()?;
    if r.trailing_slash || r.leaf_is_dot_or_dotdot {
        return None;
    }
    r.fs.static_slice(&r.rel_path)
}

/// 读取完整文件内容到 `Vec<u8>`（受限于内核单次 Buddy 连续分配上限，最大读取 4 MiB，优先精确预留容量防翻倍扩容）。
#[cfg_attr(not(feature = "qemu-test"), allow(dead_code))]
pub fn read_to_vec(path: &str) -> Result<Vec<u8>, VfsError> {
    const MAX_READ_TO_VEC_BYTES: usize = 4 * 1024 * 1024;
    let r = resolve_from("/", path)?;
    if r.trailing_slash {
        return Err(VfsError::NotDir);
    }
    let meta = r.fs.lookup(&r.rel_path)?;
    if meta.file_type == FileType::Dir {
        return Err(VfsError::IsDir);
    }
    if meta.size > MAX_READ_TO_VEC_BYTES as u64 {
        return Err(VfsError::NoSpace);
    }
    let mut out = Vec::new();
    let reserve_hint = (meta.size as usize).min(MAX_READ_TO_VEC_BYTES);
    if reserve_hint > 0 && out.try_reserve_exact(reserve_hint).is_err() {
        return Err(VfsError::QuotaExceeded);
    }
    let mut chunk = alloc::vec![0u8; 4096];
    let mut snap: Option<String> = None;
    let mut off = 0u64;
    loop {
        let n = r
            .fs
            .read_bound_with_snapshot(&r.rel_path, meta.ino, off, &mut chunk, &mut snap)?;
        if n == 0 {
            break;
        }
        if out.len().saturating_add(n) > MAX_READ_TO_VEC_BYTES {
            return Err(VfsError::NoSpace);
        }
        if out.capacity() < out.len() + n && out.try_reserve(n).is_err() {
            return Err(VfsError::QuotaExceeded);
        }
        out.extend_from_slice(&chunk[..n]);
        off = off.saturating_add(n as u64);
    }
    Ok(out)
}

/// 向文件指定偏移写入字节。
#[cfg_attr(not(feature = "qemu-test"), allow(dead_code))]
pub fn write_at(path: &str, offset: u64, data: &[u8]) -> Result<usize, VfsError> {
    let r = resolve_from("/", path)?;
    if r.trailing_slash {
        return Err(VfsError::NotDir);
    }
    let n = r.fs.write_at(&r.rel_path, offset, data)?;
    crate::agent::checkout::note_host_path_change(&r.abs_path);
    Ok(n)
}

/// 创建文件（若不存在）并覆写全部内容（新建默认权限 `0o644`，已存在文件保持原权限）。
pub fn write_all(path: &str, data: &[u8]) -> Result<usize, VfsError> {
    let r = resolve_from("/", path)?;
    if r.trailing_slash || r.leaf_is_dot_or_dotdot {
        return Err(VfsError::InvalidPath);
    }
    match r.fs.lookup(&r.rel_path) {
        Ok(meta) => {
            if meta.file_type == FileType::Dir {
                return Err(VfsError::IsDir);
            }
            r.fs.truncate(&r.rel_path, 0)?;
        }
        Err(VfsError::NotFound) => {
            r.fs.create(&r.rel_path, 0o644)?;
        }
        Err(e) => return Err(e),
    }
    let res = if data.is_empty() {
        Ok(0)
    } else {
        r.fs.write_at(&r.rel_path, 0, data)
    };
    crate::agent::checkout::note_host_path_change(&r.abs_path);
    res
}

/// 创建（或覆写）文件全部内容并确保其权限位为指定 `mode`（新建用 `create(mode)`，已存在且权限不同时同步调用 `set_mode`）。
pub fn write_all_with_mode(path: &str, data: &[u8], mode: u16) -> Result<usize, VfsError> {
    let r = resolve_from("/", path)?;
    if r.trailing_slash || r.leaf_is_dot_or_dotdot {
        return Err(VfsError::InvalidPath);
    }
    let clean_mode = mode & 0o7777;
    match r.fs.lookup(&r.rel_path) {
        Ok(meta) => {
            if meta.file_type == FileType::Dir {
                return Err(VfsError::IsDir);
            }
            r.fs.truncate(&r.rel_path, 0)?;
            if (meta.mode & 0o7777) != clean_mode {
                match r.fs.set_mode(&r.rel_path, clean_mode) {
                    Ok(()) | Err(VfsError::Unsupported) => {}
                    Err(e) => {
                        crate::agent::checkout::note_host_path_change(&r.abs_path);
                        return Err(e);
                    }
                }
            }
        }
        Err(VfsError::NotFound) => {
            r.fs.create(&r.rel_path, clean_mode)?;
        }
        Err(e) => return Err(e),
    }
    let res = if data.is_empty() {
        Ok(0)
    } else {
        r.fs.write_at(&r.rel_path, 0, data)
    };
    crate::agent::checkout::note_host_path_change(&r.abs_path);
    res
}

/// 创建空文件。
#[cfg_attr(not(feature = "qemu-test"), allow(dead_code))]
pub fn create(path: &str, mode: u16) -> Result<Metadata, VfsError> {
    let r = resolve_from("/", path)?;
    if r.trailing_slash || r.leaf_is_dot_or_dotdot {
        return Err(VfsError::InvalidPath);
    }
    let m = r.fs.create(&r.rel_path, mode)?;
    crate::agent::checkout::note_host_path_change(&r.abs_path);
    Ok(m)
}

/// 创建目录。
pub fn mkdir(path: &str, mode: u16) -> Result<Metadata, VfsError> {
    let r = resolve_from("/", path)?;
    if r.leaf_is_dot_or_dotdot {
        return Err(VfsError::InvalidPath);
    }
    let m = r.fs.mkdir(&r.rel_path, mode)?;
    crate::agent::checkout::note_host_path_change(&r.abs_path);
    Ok(m)
}

/// 删除文件或空目录（严格拒绝 `.`、`..`、根目录与对常规文件带尾斜杠删除）。
pub fn unlink(path: &str) -> Result<(), VfsError> {
    let r = resolve_from("/", path)?;
    if r.leaf_is_dot_or_dotdot || r.rel_path.is_empty() {
        return Err(VfsError::InvalidPath);
    }
    if r.trailing_slash {
        let meta = r.fs.lookup(&r.rel_path)?;
        if meta.file_type != FileType::Dir {
            return Err(VfsError::NotDir);
        }
    }
    r.fs.unlink(&r.rel_path)?;
    crate::agent::checkout::note_host_path_change(&r.abs_path);
    Ok(())
}

/// 按已绑定的稳定 `(path, expected_ino)` 查询元数据（拒绝路径替换重定向，仅对非目录拒绝尾斜杠）。
pub fn stat_bound(path: &str, expected_ino: u64) -> Result<Metadata, VfsError> {
    let r = resolve_from("/", path)?;
    let meta = r.fs.stat_bound(&r.rel_path, expected_ino)?;
    if r.trailing_slash && meta.file_type != FileType::Dir {
        return Err(VfsError::NotDir);
    }
    Ok(meta)
}

/// 按已绑定的稳定 `(path, expected_ino)` 从文件指定偏移读取字节（拒绝路径替换重定向）。
pub fn read_bound(
    path: &str,
    expected_ino: u64,
    offset: u64,
    buf: &mut [u8],
) -> Result<usize, VfsError> {
    let r = resolve_from("/", path)?;
    if r.trailing_slash {
        return Err(VfsError::NotDir);
    }
    r.fs.read_bound(&r.rel_path, expected_ino, offset, buf)
}

/// 按已绑定的稳定 `(path, expected_ino)` 向文件指定偏移写入字节（拒绝路径替换重定向）。
pub fn write_bound(
    path: &str,
    expected_ino: u64,
    offset: u64,
    data: &[u8],
) -> Result<usize, VfsError> {
    let r = resolve_from("/", path)?;
    if r.trailing_slash {
        return Err(VfsError::NotDir);
    }
    let n = r.fs.write_bound(&r.rel_path, expected_ino, offset, data)?;
    crate::agent::checkout::note_host_path_change(&r.abs_path);
    Ok(n)
}

/// 按已绑定的稳定 `(path, expected_ino)` 原子删除常规文件（单文件系统锁内校验 inode 与文件类型，消除 TOCTOU）。
pub fn unlink_bound(path: &str, expected_ino: u64) -> Result<(), VfsError> {
    let r = resolve_from("/", path)?;
    if r.trailing_slash || r.leaf_is_dot_or_dotdot || r.rel_path.is_empty() {
        return Err(VfsError::InvalidPath);
    }
    r.fs.unlink_bound(&r.rel_path, expected_ino)?;
    crate::agent::checkout::note_host_path_change(&r.abs_path);
    Ok(())
}

/// 截断文件大小。
#[cfg_attr(not(feature = "qemu-test"), allow(dead_code))]
pub fn truncate(path: &str, new_size: u64) -> Result<(), VfsError> {
    let r = resolve_from("/", path)?;
    if r.trailing_slash {
        return Err(VfsError::NotDir);
    }
    r.fs.truncate(&r.rel_path, new_size)?;
    crate::agent::checkout::note_host_path_change(&r.abs_path);
    Ok(())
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
