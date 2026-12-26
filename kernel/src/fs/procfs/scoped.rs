//! The Linux view never falls back to the kernel telemetry tree.
use super::{DirEntry, FileType, Metadata, VfsError, pit, sched};
use crate::mm::vma::{VmaFlags, VmaKind};
use crate::user::{
    AbiPersonality, UserProcess,
    cap::{FdTarget, MAX_FDS, PseudoDevKind},
};
use alloc::sync::Arc;
use alloc::{format, string::String, vec::Vec};
use core::fmt::Write;
use core::sync::atomic::Ordering;

pub(super) fn caller() -> Option<Arc<UserProcess>> {
    sched::current_user_proc().filter(|p| {
        p.personality() == AbiPersonality::Linux || p.domain_id() != 0 || p.has_branch_ctx()
    })
}

fn target(proc: &UserProcess, id: &str) -> Result<Arc<UserProcess>, VfsError> {
    let pid = if id == "self" {
        proc.pid()
    } else {
        decimal(id).ok_or(VfsError::NotFound)?
    };
    sched::linux_process(proc, pid).ok_or(VfsError::NotFound)
}

fn decimal(s: &str) -> Option<u32> {
    if !s.bytes().all(|b| b.is_ascii_digit()) || (s.len() > 1 && s.starts_with('0')) {
        return None;
    }
    s.parse().ok()
}

// Disjoint from the diagnostic inodes, including on inherited handles.
fn inode(pid: u32, kind: u8) -> u64 {
    (1 << 48) | ((pid as u64) << 8) | kind as u64
}

const SYSTEM: [&str; 3] = ["meminfo", "cpuinfo", "uptime"];
const FILES: [&str; 4] = ["status", "stat", "cmdline", "maps"];

fn entry(name: &str, ino: u64, file_type: FileType) -> DirEntry {
    DirEntry {
        name: String::from(name),
        ino,
        file_type,
    }
}

pub(super) fn list(proc: &UserProcess, key: &str) -> Result<Vec<DirEntry>, VfsError> {
    use FileType::*;
    let mut entries = Vec::new();
    if key.is_empty() {
        entries.push(entry("self", inode(0, 1), Symlink));
        for (i, name) in SYSTEM.iter().enumerate() {
            entries.push(entry(name, inode(proc.pid(), 2 + i as u8), File));
        }
        for (pid, _, _) in sched::linux_targets(proc, false) {
            entries.push(entry(&format!("{pid}"), inode(pid, 0), Dir));
        }
        return Ok(entries);
    }
    let (id, rest) = key.split_once('/').unwrap_or((key, ""));
    let pid = target(proc, id)?.pid();
    if rest.is_empty() {
        for (i, name) in FILES.iter().enumerate() {
            entries.push(entry(name, inode(pid, 10 + i as u8), File));
        }
        if pid == proc.pid() {
            entries.push(entry("exe", inode(pid, 14), Symlink));
            entries.push(entry("fd", inode(pid, 15), Dir));
        }
    } else if rest == "fd" && pid == proc.pid() {
        let table = proc.cap_table.lock();
        for fd in 0..MAX_FDS {
            if table.get(fd).is_some() {
                entries.push(entry(&format!("{fd}"), inode(pid, 16 + fd as u8), Symlink));
            }
        }
    } else {
        return Err(VfsError::NotDir);
    }
    Ok(entries)
}

pub(super) fn lookup(proc: &UserProcess, key: &str) -> Result<Metadata, VfsError> {
    // Resolve just the requested node. A short read must not allocate an
    // entire directory or retain strong references to unrelated processes.
    let (ino, file_type) = if key.is_empty() {
        (inode(0, 0), FileType::Dir)
    } else if let Some(i) = SYSTEM.iter().position(|&name| name == key) {
        (inode(proc.pid(), 2 + i as u8), FileType::File)
    } else {
        let (id, file) = key.split_once('/').unwrap_or((key, ""));
        let pid = target(proc, id)?.pid();
        if file.is_empty() {
            (inode(pid, 0), FileType::Dir)
        } else if let Some(i) = FILES.iter().position(|&name| name == file) {
            (inode(pid, 10 + i as u8), FileType::File)
        } else if pid != proc.pid() {
            return Err(VfsError::NotFound);
        } else if file == "exe" {
            (inode(pid, 14), FileType::Symlink)
        } else if file == "fd" {
            (inode(pid, 15), FileType::Dir)
        } else {
            let fd = file
                .strip_prefix("fd/")
                .and_then(decimal)
                .ok_or(VfsError::NotFound)?;
            if proc.cap_table.lock().get(fd as usize).is_none() {
                return Err(VfsError::NotFound);
            }
            (inode(pid, 16 + fd as u8), FileType::Symlink)
        }
    };
    let dir = file_type == FileType::Dir;
    Ok(Metadata {
        ino,
        file_type,
        size: 0,
        mode: if dir { 0o555 } else { 0o444 },
        nlink: if dir { 2 } else { 1 },
        fs_type: "procfs",
    })
}

pub(crate) fn link(proc: &UserProcess, key: &str) -> Result<String, VfsError> {
    if key == "self" {
        return Ok(format!("{}", proc.pid()));
    }
    let meta = lookup(proc, key)?;
    if meta.file_type != FileType::Symlink {
        return Err(VfsError::InvalidPath);
    }
    if key.ends_with("/exe") {
        let exe = proc.exe_path();
        return if exe.is_empty() {
            Err(VfsError::NotFound)
        } else {
            Ok(exe)
        };
    }
    let fd = decimal(key.rsplit('/').next().unwrap_or("")).ok_or(VfsError::NotFound)?;
    let target = proc
        .cap_table
        .lock()
        .get(fd as usize)
        .ok_or(VfsError::NotFound)?
        .target
        .clone();
    // Never substitute a host-side path for a virtual checkout/input name.
    Ok(match target {
        FdTarget::VfsFile(file) => {
            let f = file.lock();
            if let Some(path) = &f.virtual_path {
                path.clone()
            } else if f.mountpoint == "/proc" {
                format!("/proc/{}", f.rel_path)
            } else if f.mountpoint == "/"
                && (f.rel_path.starts_with("bin/") || f.rel_path.starts_with("usr/bin/"))
            {
                format!("/{}", f.rel_path)
            } else {
                String::from("anon_inode:[file]")
            }
        }
        FdTarget::Pipe(_) => String::from("pipe:[0]"),
        FdTarget::TcpSocket(_) => String::from("socket:[0]"),
        FdTarget::PseudoDev(kind) => String::from(match kind {
            PseudoDevKind::Null => "/dev/null",
            PseudoDevKind::Zero => "/dev/zero",
            PseudoDevKind::Urandom => "/dev/urandom",
        }),
        FdTarget::ConsoleStdin | FdTarget::ConsoleStdout | FdTarget::ConsoleStderr => {
            String::from("/dev/console")
        }
        FdTarget::EventPoll(_) => String::from("anon_inode:[eventpoll]"),
        FdTarget::BrokerChannel(_) | FdTarget::IpcChannel(_) => String::from("anon_inode:[ipc]"),
    })
}

pub(super) fn render(proc: &UserProcess, key: &str) -> Result<String, VfsError> {
    match key {
        "meminfo" => {
            let account = proc.mem_account();
            // Without a finite quota report the local committed footprint.
            let used = account.used_pages() as usize;
            let total = account.effective_quota_pages().unwrap_or(used) * 4;
            let free = total.saturating_sub(used * 4);
            Ok(format!(
                "MemTotal: {total} kB\nMemFree: {free} kB\nMemAvailable: {free} kB\nSwapTotal: 0 kB\nSwapFree: 0 kB\n"
            ))
        }
        "cpuinfo" => {
            let mut out = String::new();
            let mask = sched::allowed_cpus();
            for cpu in 0..16 {
                if mask & (1 << cpu) != 0 {
                    let _ = writeln!(
                        out,
                        "processor\t: {cpu}\nmodel name\t: VexelOS virtual CPU\n"
                    );
                }
            }
            Ok(out)
        }
        "uptime" => {
            let ticks =
                pit::ticks().saturating_sub(proc.linux.session_start.load(Ordering::Acquire));
            Ok(format!("{}.{:02} 0.00\n", ticks / 100, ticks % 100))
        }
        _ => {
            let (id, file) = key.split_once('/').ok_or(VfsError::IsDir)?;
            let p = target(proc, id)?;
            match file {
                "cmdline" => Ok(p.linux.cmdline.lock().clone()),
                "maps" => Ok(maps(&p)),
                "stat" | "status" => Ok(status(&p, file == "stat")),
                "fd" => Err(VfsError::IsDir),
                _ => Err(VfsError::PermissionDenied),
            }
        }
    }
}

fn maps(p: &UserProcess) -> String {
    let exe = p.exe_path().replace('\n', "\\012");
    let areas: Vec<_> = p.address_space.lock().user_vmas().copied().collect();
    let mut out = String::new();
    for area in areas {
        let perm = |flag, letter| {
            if area.flags.contains(flag) {
                letter
            } else {
                '-'
            }
        };
        let shared = if area.kind == VmaKind::FileShared {
            's'
        } else {
            'p'
        };
        let name = match area.kind {
            VmaKind::UserCode | VmaKind::UserData => &exe,
            VmaKind::UserStack => "[stack]",
            VmaKind::UserHeap => "[heap]",
            _ => "",
        };
        let _ = writeln!(
            out,
            "{:08x}-{:08x} {}{}{}{shared} 00000000 00:00 0 {name}",
            area.start,
            area.end,
            perm(VmaFlags::READ, 'r'),
            perm(VmaFlags::WRITE, 'w'),
            perm(VmaFlags::EXEC, 'x')
        );
    }
    out
}

fn status(p: &UserProcess, stat: bool) -> String {
    let pid = p.pid();
    let visible = sched::linux_targets(p, false);
    let local_id = |id| {
        if visible.iter().any(|t| t.0 == id) {
            id
        } else {
            0
        }
    };
    let ppid = local_id(p.parent_pid());
    let session = local_id(p.linux.session.load(Ordering::Acquire));
    let group = local_id(p.linux.pgid.load(Ordering::Acquire));
    let (sleeping, ticks) = sched::linux_runtime(p);
    let (state, label) = if sleeping {
        ('S', "sleeping")
    } else {
        ('R', "running")
    };
    let threads = 1 + p.linux.workers.load(Ordering::Acquire);
    let exe = p.exe_path();
    let name = exe.rsplit('/').next().unwrap_or("").replace('\n', "\\n");
    let (size, rss) = {
        let space = p.address_space.lock();
        (
            space.user_vmas().map(|v| v.size()).sum::<u64>(),
            space.resident_pages(),
        )
    };
    if stat {
        // Fields 4..52. Unsupported accounting counters stay zero.
        let mut fields = [0u64; 49];
        fields[0] = ppid as u64;
        fields[1] = group as u64;
        fields[2] = session as u64;
        fields[10] = ticks;
        fields[16] = threads as u64;
        fields[19] = size;
        fields[20] = rss as u64;
        let mut out = format!("{pid} ({name}) {state}");
        for value in fields {
            let _ = write!(out, " {value}");
        }
        out.push('\n');
        return out;
    }
    format!(
        "Name:\t{name}\nState:\t{state} ({label})\nTgid:\t{pid}\nPid:\t{pid}\nPPid:\t{ppid}\nUid:\t0\t0\t0\t0\nGid:\t0\t0\t0\t0\nVmSize:\t{} kB\nVmRSS:\t{} kB\nThreads:\t{threads}\n",
        size / 1024,
        rss * 4
    )
}
