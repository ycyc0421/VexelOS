//! Workspace `wt` CLI and `domrun` isolated `AgentDomain` receipt runner for `/bin/sh.elf`.

use vexel_user::{
    DomainCpuStats, ExecutionReceipt, O_CREAT, O_RDWR, O_TRUNC, RECEIPT_FLAG_OOM_HIT,
    UserSandboxMemStat, UserWtLogEntry, WT_DISCARD_SYNC_FREE, sys_close, sys_domain_close,
    sys_domain_create, sys_domain_destroy, sys_domain_enter, sys_domain_stats_v1, sys_execve,
    sys_exit, sys_fork, sys_sandbox_get_mem_stat, sys_waitpid, sys_write, sys_wt_apply,
    sys_wt_commit, sys_wt_create, sys_wt_diff, sys_wt_discard, sys_wt_fork_at, sys_wt_gc_drain,
    sys_wt_log, sys_wt_open, sys_wt_rewind,
};

use crate::builtins::{is_stream_builtin, run_stream_builtin};
use crate::parse::{
    MAX_ARGS, MAX_LINE, MAX_PATH, Pipeline, make_nul_path, parse_u64, resolve_bin_path, write_all,
    write_i64, write_u64,
};

const MAX_WT_NAME: usize = 48;
const DEFAULT_DOMRUN_BASE: &[u8] = b"/mnt/ext4/var\0";

#[derive(Clone, Copy)]
struct WtEntry {
    name: [u8; MAX_WT_NAME],
    len: usize,
    wt_id: u64,
}

impl WtEntry {
    const fn empty() -> Self {
        Self {
            name: [0; MAX_WT_NAME],
            len: 0,
            wt_id: 0,
        }
    }
}

pub struct WtTable {
    slots: [WtEntry; 8],
}

impl WtTable {
    pub const fn new() -> Self {
        Self {
            slots: [WtEntry::empty(); 8],
        }
    }

    pub fn check_insertable(&self, name: &[u8]) -> Result<(), &'static [u8]> {
        if name.is_empty() || name.len() > MAX_WT_NAME {
            return Err(b"wt: workspace name must be 1..=48 bytes\n");
        }
        for s in &self.slots {
            if s.wt_id == 0 || (s.len == name.len() && &s.name[..s.len] == name) {
                return Ok(());
            }
        }
        Err(b"wt: shell workspace table full (max 8)\n")
    }

    pub fn insert(&mut self, name: &[u8], wt_id: u64) {
        if name.is_empty() || name.len() > MAX_WT_NAME {
            return;
        }
        for s in &mut self.slots {
            if s.wt_id != 0 && s.len == name.len() && &s.name[..s.len] == name {
                s.wt_id = wt_id;
                return;
            }
        }
        for s in &mut self.slots {
            if s.wt_id == 0 {
                s.name[..name.len()].copy_from_slice(name);
                s.len = name.len();
                s.wt_id = wt_id;
                return;
            }
        }
    }

    pub fn lookup(&self, key: &[u8]) -> Option<u64> {
        for s in &self.slots {
            if s.wt_id != 0 && s.len == key.len() && &s.name[..s.len] == key {
                return Some(s.wt_id);
            }
        }
        parse_u64(key).filter(|&id| id > 0)
    }

    pub fn remove(&mut self, key: &[u8], wt_id: u64) {
        for s in &mut self.slots {
            if s.wt_id == wt_id || (s.wt_id != 0 && s.len == key.len() && &s.name[..s.len] == key) {
                s.wt_id = 0;
                s.len = 0;
            }
        }
    }
}

fn write_hex4(fd: u64, bytes: &[u8; 16]) {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = [0u8; 8];
    let mut i = 0usize;
    while i < 4 {
        out[i * 2] = HEX[(bytes[i] >> 4) as usize];
        out[i * 2 + 1] = HEX[(bytes[i] & 0xF) as usize];
        i += 1;
    }
    write_all(fd, &out);
}

pub fn builtin_wt(pipe: &Pipeline, st_idx: usize, wts: &mut WtTable) -> i32 {
    let Some(sub) = pipe.arg(st_idx, 1) else {
        write_all(2, b"Usage: wt <create|write|commit|log|rewind|diff|branch|merge|discard> ...\n");
        return 2;
    };
    let mut p1 = [0u8; MAX_PATH];
    let mut p2 = [0u8; MAX_PATH];
    match sub {
        b"create" => {
            let (Some(name), Some(base)) = (pipe.arg(st_idx, 2), pipe.arg(st_idx, 3)) else {
                write_all(2, b"Usage: wt create <name> <base_path>\n");
                return 2;
            };
            if let Err(msg) = wts.check_insertable(name) {
                write_all(2, msg);
                return 2;
            }
            let (Some(n1), Some(n2)) = (make_nul_path(name, &mut p1), make_nul_path(base, &mut p2)) else {
                return 1;
            };
            let id = sys_wt_create(&p1[..n1], &p2[..n2]);
            if id <= 0 {
                write_all(2, b"wt create failed rc=");
                write_i64(2, id);
                write_all(2, b"\n");
                return 1;
            }
            wts.insert(name, id as u64);
            write_all(1, b"[wt] created ");
            write_all(1, name);
            write_all(1, b" id=");
            write_u64(1, id as u64);
            write_all(1, b"\n");
            0
        }
        b"write" => {
            let (Some(name), Some(rel), Some(text)) =
                (pipe.arg(st_idx, 2), pipe.arg(st_idx, 3), pipe.arg(st_idx, 4))
            else {
                write_all(2, b"Usage: wt write <name> <rel_path> <text>\n");
                return 2;
            };
            let Some(wt_id) = wts.lookup(name) else {
                write_all(2, b"wt: unknown workspace\n");
                return 1;
            };
            let Some(nr) = make_nul_path(rel, &mut p1) else { return 1; };
            let fd = sys_wt_open(wt_id, &p1[..nr], O_CREAT | O_RDWR | O_TRUNC, 0o644);
            if fd < 0 {
                write_all(2, b"wt write open failed rc=");
                write_i64(2, fd);
                write_all(2, b"\n");
                return 1;
            }
            let wn = sys_write(fd as u64, text);
            let _ = sys_close(fd as u64);
            if wn < 0 { return 1; }
            write_all(1, b"[wt] wrote ");
            write_u64(1, wn as u64);
            write_all(1, b"B to ");
            write_all(1, rel);
            write_all(1, b"\n");
            0
        }
        b"commit" => {
            let Some(name) = pipe.arg(st_idx, 2) else {
                write_all(2, b"Usage: wt commit <name>\n");
                return 2;
            };
            let Some(wt_id) = wts.lookup(name) else {
                write_all(2, b"wt: unknown workspace\n");
                return 1;
            };
            let mut ent = UserWtLogEntry::default();
            let cid = sys_wt_commit(wt_id, 0, Some(&mut ent));
            if cid <= 0 {
                write_all(2, b"wt commit failed rc=");
                write_i64(2, cid);
                write_all(2, b"\n");
                return 1;
            }
            write_all(1, b"[wt] commit #");
            write_u64(1, ent.commit_id);
            write_all(1, b" parent=#");
            write_u64(1, ent.parent_id);
            write_all(1, b" changed=");
            write_u64(1, ent.changed_entries as u64);
            write_all(1, b" pages=");
            write_u64(1, ent.blob_pages as u64);
            write_all(1, b" hash=");
            write_hex4(1, &ent.manifest_hash);
            write_all(1, b"\n");
            0
        }
        b"log" => {
            let Some(name) = pipe.arg(st_idx, 2) else {
                write_all(2, b"Usage: wt log <name>\n");
                return 2;
            };
            let Some(wt_id) = wts.lookup(name) else {
                write_all(2, b"wt: unknown workspace\n");
                return 1;
            };
            let mut entries = [UserWtLogEntry::default(); 16];
            let cnt = sys_wt_log(wt_id, &mut entries);
            if cnt < 0 {
                write_all(2, b"wt log failed rc=");
                write_i64(2, cnt);
                write_all(2, b"\n");
                return 1;
            }
            if cnt == 0 {
                write_all(1, b"[wt] log: (baseline C_0)\n");
                return 0;
            }
            let mut i = 0usize;
            while i < cnt as usize {
                let e = &entries[i];
                write_all(1, b"  #");
                write_u64(1, e.commit_id);
                write_all(1, b" parent=#");
                write_u64(1, e.parent_id);
                write_all(1, b" changed=");
                write_u64(1, e.changed_entries as u64);
                write_all(1, b" pages=");
                write_u64(1, e.blob_pages as u64);
                write_all(1, b" hash=");
                write_hex4(1, &e.manifest_hash);
                write_all(1, b"\n");
                i += 1;
            }
            0
        }
        b"rewind" => {
            let (Some(name), Some(cid_s)) = (pipe.arg(st_idx, 2), pipe.arg(st_idx, 3)) else {
                write_all(2, b"Usage: wt rewind <name> <commit_id>\n");
                return 2;
            };
            let Some(wt_id) = wts.lookup(name) else {
                write_all(2, b"wt: unknown workspace\n");
                return 1;
            };
            let Some(cid) = parse_u64(cid_s) else {
                write_all(2, b"wt rewind: invalid commit_id\n");
                return 2;
            };
            let rc = sys_wt_rewind(wt_id, cid);
            if rc != 0 {
                write_all(2, b"wt rewind failed rc=");
                write_i64(2, rc);
                write_all(2, b"\n");
                return 1;
            }
            write_all(1, b"[wt] rewound ");
            write_all(1, name);
            write_all(1, b" to #");
            write_u64(1, cid);
            write_all(1, b"\n");
            0
        }
        b"diff" => {
            let Some(name) = pipe.arg(st_idx, 2) else {
                write_all(2, b"Usage: wt diff <name>\n");
                return 2;
            };
            let Some(wt_id) = wts.lookup(name) else {
                write_all(2, b"wt: unknown workspace\n");
                return 1;
            };
            let mut dbuf = [0u8; 512];
            let cnt = sys_wt_diff(wt_id, &mut dbuf);
            if cnt < 0 {
                write_all(2, b"wt diff failed rc=");
                write_i64(2, cnt);
                write_all(2, b"\n");
                return 1;
            }
            if cnt == 0 {
                write_all(1, b"[wt] diff: (clean)\n");
            } else {
                let mut len = 0usize;
                while len < dbuf.len() && dbuf[len] != 0 { len += 1; }
                write_all(1, &dbuf[..len]);
            }
            0
        }
        b"branch" => {
            let (Some(src), Some(dst)) = (pipe.arg(st_idx, 2), pipe.arg(st_idx, 3)) else {
                write_all(2, b"Usage: wt branch <src> <new_name> [from_commit_id]\n");
                return 2;
            };
            let from_cid = match pipe.arg(st_idx, 4) {
                None => 0,
                Some(s) => match parse_u64(s) {
                    Some(v) => v,
                    None => {
                        write_all(2, b"wt branch: invalid from_commit_id\n");
                        return 2;
                    }
                },
            };
            if let Err(msg) = wts.check_insertable(dst) {
                write_all(2, msg);
                return 2;
            }
            let Some(src_id) = wts.lookup(src) else {
                write_all(2, b"wt: unknown source workspace\n");
                return 1;
            };
            let Some(nd) = make_nul_path(dst, &mut p1) else { return 1; };
            let cid = sys_wt_fork_at(src_id, &p1[..nd], from_cid);
            if cid <= 0 {
                write_all(2, b"wt branch failed rc=");
                write_i64(2, cid);
                write_all(2, b"\n");
                return 1;
            }
            wts.insert(dst, cid as u64);
            write_all(1, b"[wt] branched ");
            write_all(1, dst);
            write_all(1, b" id=");
            write_u64(1, cid as u64);
            write_all(1, b"\n");
            0
        }
        b"merge" => {
            let Some(name) = pipe.arg(st_idx, 2) else {
                write_all(2, b"Usage: wt merge <name>\n");
                return 2;
            };
            let Some(wt_id) = wts.lookup(name) else {
                write_all(2, b"wt: unknown workspace\n");
                return 1;
            };
            let n = sys_wt_apply(wt_id);
            if n < 0 {
                write_all(2, b"wt merge failed rc=");
                write_i64(2, n);
                write_all(2, b"\n");
                return 1;
            }
            write_all(1, b"[wt] merged ");
            write_all(1, name);
            write_all(1, b" applied=");
            write_u64(1, n as u64);
            write_all(1, b"\n");
            0
        }
        b"discard" => {
            let Some(name) = pipe.arg(st_idx, 2) else {
                write_all(2, b"Usage: wt discard <name>\n");
                return 2;
            };
            let Some(wt_id) = wts.lookup(name) else {
                write_all(2, b"wt: unknown workspace\n");
                return 1;
            };
            let rc = sys_wt_discard(wt_id, WT_DISCARD_SYNC_FREE, 0);
            let _ = sys_wt_gc_drain();
            if rc != 0 {
                write_all(2, b"wt discard failed rc=");
                write_i64(2, rc);
                write_all(2, b"\n");
                return 1;
            }
            wts.remove(name, wt_id);
            write_all(1, b"[wt] discarded ");
            write_all(1, name);
            write_all(1, b"\n");
            0
        }
        _ => {
            write_all(2, b"Usage: wt <create|write|commit|log|rewind|diff|branch|merge|discard> ...\n");
            2
        }
    }
}

#[inline(never)]
fn exec_domrun_stream_builtin(pipe: &Pipeline, st_idx: usize) -> ! {
    let mut sub_pipe = Pipeline::new();
    sub_pipe.populate_from_subargs(pipe, st_idx, 3);
    if sub_pipe.stage_count > 0 {
        let rc = run_stream_builtin(&sub_pipe, 0, None);
        sys_exit(rc);
    }
    sys_exit(126);
}

#[inline(never)]
fn exec_domrun_external(pipe: &Pipeline, st_idx: usize, cmd: &[u8]) -> ! {
    let argc = pipe.stages[st_idx].argc;
    let mut path_buf = [0u8; MAX_PATH];
    let Some(path_len) = resolve_bin_path(cmd, &mut path_buf) else {
        write_all(2, b"domrun: invalid command path\n");
        sys_exit(127);
    };
    let mut arg_storage = [0u8; MAX_LINE + MAX_ARGS + 2];
    let mut argv_ptrs: [*const u8; MAX_ARGS + 1] = [core::ptr::null(); MAX_ARGS + 1];
    let argv0_len = path_len - 1;
    arg_storage[..argv0_len].copy_from_slice(&path_buf[..argv0_len]);
    arg_storage[argv0_len] = 0;
    argv_ptrs[0] = arg_storage.as_ptr();
    let mut off = argv0_len + 1;
    let mut ptr_idx = 1usize;
    let mut i = 4usize;
    while i < argc && ptr_idx < MAX_ARGS {
        if let Some(a) = pipe.arg(st_idx, i) {
            if off + a.len() + 1 > arg_storage.len() {
                break;
            }
            arg_storage[off..off + a.len()].copy_from_slice(a);
            arg_storage[off + a.len()] = 0;
            argv_ptrs[ptr_idx] = unsafe { arg_storage.as_ptr().add(off) };
            off += a.len() + 1;
            ptr_idx += 1;
        }
        i += 1;
    }
    argv_ptrs[ptr_idx] = core::ptr::null();
    let envp: [*const u8; 1] = [core::ptr::null()];
    let rc = sys_execve(&path_buf[..path_len], argv_ptrs.as_ptr(), envp.as_ptr());
    write_all(2, b"domrun: exec failed (rc=");
    write_i64(2, rc);
    write_all(2, b")\n");
    sys_exit(127);
}

/// Runs a subcommand inside an isolated zero-network `AgentDomain` bound to `/wt/<branch>`
/// and prints the kernel-issued 72-byte `ExecutionReceipt`.
#[inline(never)]
pub fn builtin_domrun(pipe: &Pipeline, st_idx: usize, wts: &mut WtTable) -> i32 {
    let (Some(branch), Some(mem_kb_s), Some(cmd)) = (
        pipe.arg(st_idx, 1),
        pipe.arg(st_idx, 2),
        pipe.arg(st_idx, 3),
    ) else {
        write_all(2, b"Usage: domrun <branch> <mem_kb> <cmd> [args...]\n");
        return 2;
    };
    let Some(mem_kb) = parse_u64(mem_kb_s) else {
        write_all(2, b"domrun: invalid mem_kb\n");
        return 2;
    };
    if mem_kb == 0 {
        write_all(2, b"domrun: mem_kb must be > 0\n");
        return 2;
    }
    let pages_u64 = mem_kb.div_ceil(4).max(1);
    let Ok(mut tool_pages) = u32::try_from(pages_u64) else {
        write_all(2, b"domrun: mem_kb out of range\n");
        return 2;
    };
    let mut mem_st = UserSandboxMemStat::default();
    if sys_sandbox_get_mem_stat(&mut mem_st) == 0
        && mem_st.quota_pages != u32::MAX
        && tool_pages > mem_st.quota_pages
    {
        tool_pages = mem_st.quota_pages;
    }

    let (wt_id, auto_created) = if let Some(id) = wts.lookup(branch) {
        (id, false)
    } else {
        if let Err(msg) = wts.check_insertable(branch) {
            write_all(2, msg);
            return 2;
        }
        let mut name_buf = [0u8; MAX_PATH];
        let Some(nn) = make_nul_path(branch, &mut name_buf) else {
            write_all(2, b"domrun: invalid branch name\n");
            return 2;
        };
        let created = sys_wt_create(&name_buf[..nn], DEFAULT_DOMRUN_BASE);
        if created <= 0 {
            write_all(2, b"domrun: wt_create failed (rc=");
            write_i64(2, created);
            write_all(2, b")\n");
            return 1;
        }
        wts.insert(branch, created as u64);
        (created as u64, true)
    };

    let dom_id = sys_domain_create(wt_id, tool_pages, 0);
    if dom_id <= 0 {
        if auto_created {
            let _ = sys_wt_discard(wt_id, WT_DISCARD_SYNC_FREE, 0);
            let _ = sys_wt_gc_drain();
            wts.remove(branch, wt_id);
        }
        write_all(2, b"domrun: domain_create failed (rc=");
        write_i64(2, dom_id);
        write_all(2, b")\n");
        return 1;
    }

    let pid = sys_fork();
    if pid < 0 {
        let _ = sys_domain_close(dom_id as u64, 0, None);
        let _ = sys_domain_destroy(dom_id as u64);
        if auto_created {
            let _ = sys_wt_discard(wt_id, WT_DISCARD_SYNC_FREE, 0);
            let _ = sys_wt_gc_drain();
            wts.remove(branch, wt_id);
        }
        write_all(2, b"domrun: fork failed (rc=");
        write_i64(2, pid);
        write_all(2, b")\n");
        return 1;
    }

    if pid == 0 {
        if sys_domain_enter(dom_id as u64) != 0 {
            write_all(2, b"domrun: domain_enter failed\n");
            sys_exit(126);
        }
        if is_stream_builtin(cmd) {
            exec_domrun_stream_builtin(pipe, st_idx);
        }
        exec_domrun_external(pipe, st_idx, cmd);
    }

    let mut child_status = 0i32;
    let wait_rc = sys_waitpid(pid, &mut child_status);
    if wait_rc < 0 {
        write_all(2, b"domrun: waitpid failed (rc=");
        write_i64(2, wait_rc);
        write_all(2, b")\n");
    }
    let mut rcpt = ExecutionReceipt::default();
    let close_rc = sys_domain_close(dom_id as u64, 0, Some(&mut rcpt));
    let mut cpu_stats = DomainCpuStats::default();
    let stats_rc = if close_rc == 0 {
        let rc = sys_domain_stats_v1(dom_id as u64, &mut cpu_stats);
        if rc != 0 {
            write_all(2, b"domrun: domain_stats failed (rc=");
            write_i64(2, rc);
            write_all(2, b")\n");
        }
        rc
    } else {
        close_rc
    };
    let destroy_rc = sys_domain_destroy(dom_id as u64);
    if destroy_rc != 0 {
        write_all(2, b"domrun: domain_destroy failed (rc=");
        write_i64(2, destroy_rc);
        write_all(2, b")\n");
    }
    if close_rc != 0 {
        write_all(2, b"domrun: domain_close failed (rc=");
        write_i64(2, close_rc);
        write_all(2, b")\n");
        return 1;
    }

    let oom = u64::from((rcpt.flags & RECEIPT_FLAG_OOM_HIT) != 0);
    let diff_entries = (rcpt.files_created as u64)
        .saturating_add(rcpt.files_modified as u64)
        .saturating_add(rcpt.files_deleted as u64);
    write_all(1, b"[receipt] branch=");
    write_all(1, branch);
    write_all(1, b" domain=");
    write_u64(1, rcpt.domain_id);
    write_all(1, b" exit=");
    write_i64(1, rcpt.exit_code);
    write_all(1, b" oom=");
    write_u64(1, oom);
    write_all(1, b" reaped=");
    write_u64(1, rcpt.orphans_reaped as u64);
    write_all(1, b" peak_pages=");
    write_u64(1, rcpt.peak_pages);
    write_all(1, b" sec_denies=");
    write_u64(1, rcpt.sec_denies as u64);
    write_all(1, b" created=");
    write_u64(1, rcpt.files_created as u64);
    write_all(1, b" modified=");
    write_u64(1, rcpt.files_modified as u64);
    write_all(1, b" deleted=");
    write_u64(1, rcpt.files_deleted as u64);
    write_all(1, b" diff_entries=");
    write_u64(1, diff_entries);
    write_all(1, b" gen=");
    write_u64(1, rcpt.branch_gen);
    write_all(1, b" cycles=");
    write_u64(1, rcpt.cpu_cycles);
    if stats_rc == 0 {
        write_all(1, b" on_cpu_cyc=");
        write_u64(1, cpu_stats.runtime_cycles);
        write_all(1, b" ctx_sw=");
        write_u64(1, cpu_stats.context_switches);
        write_all(1, b" weight=");
        write_u64(1, cpu_stats.cpu_weight as u64);
    }
    write_all(1, b"\n");

    if wait_rc < 0 || destroy_rc != 0 {
        return 1;
    }
    child_status
}
