//! Linux 风格动态 `/proc` 伪文件系统（挂载于 `/proc`）。
//!
//! Linux 和受限域通过 scoped 模块读取会话视图。内核与未入域的原生诊断工具使用以下遥测：
//! - `/proc/meminfo`   ：物理总/空闲内存、Buddy 占用、SLUB 活跃对象与页缓存占用；
//! - `/proc/buddyinfo` ：Linux `Node 0, zone Normal` 0..=10 阶伙伴空闲块分布；
//! - `/proc/slabinfo`  ：SLUB 全部通用对象缓存（16B..2048B）实时统计；
//! - `/proc/schedstat` ：当前调度策略（EEVDF/MLFQ/RR）、任务数、切换次数与 PIP 继承计数；
//! - `/proc/mounts`    ：标准 Linux `/proc/mounts` 挂载表；
//! - `/proc/cacheinfo` ：页缓存策略（LRU/Clock）、命中率、脏页数、淘汰与回写统计。

mod scoped;
pub(crate) use scoped::link;

use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use core::fmt::Write;

use crate::arch::pit;
use crate::fs::page_cache;
use crate::fs::vfs::{self, DirEntry, FileType, Filesystem, Metadata, StatFs, VfsError};
use crate::mm::{buddy, slub};
use crate::sched;

const PROC_ENTRIES: [(&str, u64); 6] = [
    ("meminfo", 2),
    ("buddyinfo", 3),
    ("slabinfo", 4),
    ("schedstat", 5),
    ("mounts", 6),
    ("cacheinfo", 7),
];

/// 动态 `/proc` 文件系统实例（无任何全局快照缓存；分块读取快照严格下沉至每个打开文件句柄 `OpenFileInner` 生命周期内）。
pub struct ProcFs;

impl ProcFs {
    fn entry_index(name: &str) -> Option<(usize, u64)> {
        PROC_ENTRIES
            .iter()
            .enumerate()
            .find(|(_, (n, _))| *n == name)
            .map(|(i, (_, ino))| (i, *ino))
    }

    fn render_file(name: &str) -> Option<String> {
        match name {
            "meminfo" => Some(render_meminfo()),
            "buddyinfo" => Some(render_buddyinfo()),
            "slabinfo" => Some(render_slabinfo()),
            "schedstat" => Some(render_schedstat()),
            "mounts" => Some(render_mounts()),
            "cacheinfo" => Some(render_cacheinfo()),
            _ => None,
        }
    }

    fn read_entry_stateless(key: &str, offset: u64, buf: &mut [u8]) -> Result<usize, VfsError> {
        let content = Self::render_file(key).ok_or(VfsError::NotFound)?;
        let bytes = content.as_bytes();
        let Ok(off) = usize::try_from(offset) else {
            return Ok(0);
        };
        if off >= bytes.len() {
            return Ok(0);
        }
        let n = (bytes.len() - off).min(buf.len());
        buf[..n].copy_from_slice(&bytes[off..off + n]);
        Ok(n)
    }

    fn read_entry_with_handle_snapshot(
        key: &str,
        offset: u64,
        buf: &mut [u8],
        snapshot: &mut Option<String>,
    ) -> Result<usize, VfsError> {
        let Ok(off) = usize::try_from(offset) else {
            *snapshot = None;
            return Ok(0);
        };
        if off == 0 || snapshot.is_none() {
            let content = Self::render_file(key).ok_or(VfsError::NotFound)?;
            *snapshot = Some(content);
        }
        let bytes = snapshot
            .as_ref()
            .map(|s| s.as_bytes())
            .unwrap_or(&[]);
        if off >= bytes.len() {
            *snapshot = None;
            return Ok(0);
        }
        let n = (bytes.len() - off).min(buf.len());
        buf[..n].copy_from_slice(&bytes[off..off + n]);
        if off + n >= bytes.len() {
            *snapshot = None;
        }
        Ok(n)
    }
}

fn render_meminfo() -> String {
    let b = buddy::stats();
    let s = slub::snapshot();
    let pc = page_cache::stats();
    let total_kib = b.total_frames * 4;
    let free_kib = b.free_frames * 4;
    let used_kib = b.used_frames * 4;
    let slab_kib = s.total_slab_pages * 4;
    let cache_kib = pc.cached_pages * 4;
    let dirty_kib = pc.dirty_pages * 4;
    format!(
        "MemTotal:       {:8} kB\n\
         MemFree:        {:8} kB\n\
         MemUsed:        {:8} kB\n\
         Cached:         {:8} kB\n\
         Dirty:          {:8} kB\n\
         Slab:           {:8} kB\n\
         SlabActiveObjs: {:8}\n\
         MetaPages:      {:8} kB\n\
         UptimeTicks:    {:8}\n",
        total_kib,
        free_kib,
        used_kib,
        cache_kib,
        dirty_kib,
        slab_kib,
        s.total_active_objects,
        b.metadata_frames * 4,
        pit::ticks(),
    )
}

fn render_buddyinfo() -> String {
    let b = buddy::stats();
    let mut out = String::from("Node 0, zone   Normal ");
    for order in 0..buddy::NUM_ORDERS {
        let _ = write!(out, "{:6} ", b.free_blocks_by_order[order]);
    }
    out.push('\n');
    let _ = writeln!(
        out,
        "# frames: total={} free={} used={} splits={} coalesces={}",
        b.total_frames, b.free_frames, b.used_frames, b.split_count, b.coalesce_count
    );
    out
}

fn render_slabinfo() -> String {
    let snap = slub::snapshot();
    let mut out = String::from(
        "slabinfo - version: 2.1 (VexelOS SLUB)\n\
         # name            <active_objs> <num_objs> <objsize> <slabs> <pages> <allocs> <frees>\n",
    );
    for c in &snap.caches {
        let _ = writeln!(
            out,
            "{:<17} {:13} {:10} {:9} {:7} {:7} {:8} {:7}",
            c.name,
            c.active_objects,
            c.total_objects,
            c.object_size,
            c.active_slabs,
            c.pages,
            c.alloc_count,
            c.free_count
        );
    }
    let _ = writeln!(
        out,
        "# large_buddy(>2K): allocs={} frees={} active_pages={}",
        snap.large_alloc_count, snap.large_free_count, snap.large_active_pages
    );
    out
}

fn render_schedstat() -> String {
    let st = sched::status();
    let snaps = sched::task_snapshots();
    let mut out = format!(
        "version 15 (VexelOS M3a)\n\
         policy {} current_tid {} tasks {} switches {}\n\
         runqueues normal_ready {} rt_ready {} sleeping {}\n\
         eevdf avg_vruntime {} pip_enabled {} pip_inherits {} pip_restores {}\n",
        st.policy,
        st.current_tid,
        st.total_tasks,
        st.total_switches,
        st.runnable_normal,
        st.runnable_rt,
        st.sleeping,
        st.avg_vruntime,
        if st.pip_enabled { 1 } else { 0 },
        st.trace.pip_inherits,
        st.trace.pip_restores,
    );
    for t in &snaps {
        let _ = writeln!(
            out,
            "task tid={} name={} state={} prio={}/{} ticks={} switches={}",
            t.tid,
            t.name(),
            t.state.short_label(),
            t.base_prio,
            t.effective_prio,
            t.ticks_run,
            t.switches
        );
    }
    out
}

fn render_mounts() -> String {
    let mut out = String::new();
    for m in vfs::list_mounts() {
        let opts = if m.read_only { "ro" } else { "rw" };
        let _ = writeln!(out, "{} {} {} {} 0 0", m.source, m.mountpoint, m.fs_type, opts);
    }
    out
}

fn render_cacheinfo() -> String {
    let st = page_cache::stats();
    let permille = st.hit_rate_permille();
    format!(
        "Policy:         {}\n\
         CapacityPages:  {}\n\
         CachedPages:    {}\n\
         DirtyPages:     {}\n\
         Hits:           {}\n\
         Misses:         {}\n\
         HitRate:        {}.{}%\n\
         Evictions:      {}\n\
         Writebacks:     {}\n",
        st.policy,
        st.capacity,
        st.cached_pages,
        st.dirty_pages,
        st.hits,
        st.misses,
        permille / 10,
        permille % 10,
        st.evictions,
        st.writebacks,
    )
}

impl Filesystem for ProcFs {
    fn fs_type(&self) -> &'static str {
        "procfs"
    }

    fn read_only(&self) -> bool {
        true
    }

    fn statfs(&self) -> Result<StatFs, VfsError> {
        Ok(StatFs {
            fs_type: "procfs",
            block_size: 4096,
            total_blocks: 0,
            free_blocks: 0,
            total_inodes: (PROC_ENTRIES.len() + 1) as u64,
            free_inodes: 0,
            read_only: true,
        })
    }

    fn lookup(&self, rel_path: &str) -> Result<Metadata, VfsError> {
        let key = rel_path.trim_matches('/');
        if let Some(proc) = scoped::caller() {
            return scoped::lookup(&proc, key);
        }
        if key.is_empty() {
            return Ok(Metadata {
                ino: 1,
                file_type: FileType::Dir,
                size: 0,
                mode: 0o555,
                nlink: 2,
                fs_type: "procfs",
            });
        }
        let (_, ino) = PROC_ENTRIES
            .iter()
            .find(|(name, _)| *name == key)
            .ok_or(VfsError::NotFound)?;
        let content = Self::render_file(key).ok_or(VfsError::NotFound)?;
        Ok(Metadata {
            ino: *ino,
            file_type: FileType::File,
            size: content.len() as u64,
            mode: 0o444,
            nlink: 1,
            fs_type: "procfs",
        })
    }

    fn readdir(&self, rel_path: &str) -> Result<Vec<DirEntry>, VfsError> {
        let key = rel_path.trim_matches('/');
        if let Some(proc) = scoped::caller() {
            return scoped::list(&proc, key);
        }
        if !key.is_empty() {
            return if Self::entry_index(key).is_some() {
                Err(VfsError::NotDir)
            } else {
                Err(VfsError::NotFound)
            };
        }
        let mut out = vec![];
        for &(name, ino) in &PROC_ENTRIES {
            out.push(DirEntry {
                name: String::from(name),
                ino,
                file_type: FileType::File,
            });
        }
        Ok(out)
    }

    fn readdir_visit(
        &self,
        rel_path: &str,
        visitor: &mut dyn FnMut(&str, u64, FileType) -> Result<bool, VfsError>,
    ) -> Result<(), VfsError> {
        let key = rel_path.trim_matches('/');
        if let Some(proc) = scoped::caller() {
            for entry in scoped::list(&proc, key)? {
                if !visitor(&entry.name, entry.ino, entry.file_type)? {
                    break;
                }
            }
            return Ok(());
        }
        if !key.is_empty() {
            return if Self::entry_index(key).is_some() {
                Err(VfsError::NotDir)
            } else {
                Err(VfsError::NotFound)
            };
        }
        for &(name, ino) in &PROC_ENTRIES {
            if !visitor(name, ino, FileType::File)? {
                break;
            }
        }
        Ok(())
    }

    fn read_at(&self, rel_path: &str, offset: u64, buf: &mut [u8]) -> Result<usize, VfsError> {
        let key = rel_path.trim_matches('/');
        if let Some(proc) = scoped::caller() {
            return self.read_bound(key, scoped::lookup(&proc, key)?.ino, offset, buf);
        }
        if key.is_empty() {
            return Err(VfsError::IsDir);
        }
        let _ = Self::entry_index(key).ok_or(VfsError::NotFound)?;
        Self::read_entry_stateless(key, offset, buf)
    }

    fn read_bound(
        &self,
        rel_path: &str,
        expected_ino: u64,
        offset: u64,
        buf: &mut [u8],
    ) -> Result<usize, VfsError> {
        let key = rel_path.trim_matches('/');
        if scoped::caller().is_some() {
            return self.read_bound_with_snapshot(key, expected_ino, offset, buf, &mut None);
        }
        if key.is_empty() {
            return if expected_ino == 1 {
                Err(VfsError::IsDir)
            } else {
                Err(VfsError::NotFound)
            };
        }
        let (_, ino) = Self::entry_index(key).ok_or(VfsError::NotFound)?;
        if ino != expected_ino {
            return Err(VfsError::NotFound);
        }
        Self::read_entry_stateless(key, offset, buf)
    }

    fn read_bound_with_snapshot(
        &self,
        rel_path: &str,
        expected_ino: u64,
        offset: u64,
        buf: &mut [u8],
        snapshot: &mut Option<String>,
    ) -> Result<usize, VfsError> {
        let key = rel_path.trim_matches('/');
        if let Some(proc) = scoped::caller() {
            let meta = scoped::lookup(&proc, key)?;
            if meta.ino != expected_ino {
                return Err(VfsError::NotFound);
            }
            if meta.file_type == FileType::Dir {
                return Err(VfsError::IsDir);
            }
            if offset == 0 || snapshot.is_none() {
                *snapshot = Some(scoped::render(&proc, key)?);
            }
            let bytes = snapshot.as_deref().unwrap_or("").as_bytes();
            let rest = bytes.get(offset as usize..).unwrap_or_default();
            let n = rest.len().min(buf.len());
            buf[..n].copy_from_slice(&rest[..n]);
            return Ok(n);
        }
        if key.is_empty() {
            return if expected_ino == 1 {
                Err(VfsError::IsDir)
            } else {
                Err(VfsError::NotFound)
            };
        }
        let (_, ino) = Self::entry_index(key).ok_or(VfsError::NotFound)?;
        if ino != expected_ino {
            return Err(VfsError::NotFound);
        }
        Self::read_entry_with_handle_snapshot(key, offset, buf, snapshot)
    }
}
