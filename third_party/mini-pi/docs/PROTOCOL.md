# Mini-Pi Protocol & VexelOS M8 Syscall ABI Specification

This document specifies the frozen **VexelOS M8 Syscall ABI** bound by `crates/mini-pi-vexel`, the **OpenAI Chat Completions `tool_calls` wire protocol** implemented in `crates/mini-pi-core`, and the **Capsicum + Checkout security boundary** enforced at runtime.

---

## 1. VexelOS M8 Syscall ABI (`x86_64` Ring 3)

Calling convention matches Linux/VexelOS `x86_64` `SYSCALL`:
- Syscall number in `rax`; arguments in `rdi, rsi, rdx, r10, r8`; return value in `rax` (negative values are `-errno`); `rcx` and `r11` clobbered.
- All userland binaries are static `ET_EXEC` ELF64 loaded at `0x0040_0000` with strict `W^X` (`R E`, `R`, `RW`) segments and **zero FP/SIMD/CRC32 instructions** (`xmm=0 x87=0 crc32=0`).

### 1.1 Syscall Numbers (23 total)

| Nr | Name | Signature |
|---:|---|---|
| `0` | `SYS_READ` | `(fd, buf_ptr, buf_len) -> nbytes \| -errno` |
| `1` | `SYS_WRITE` | `(fd, buf_ptr, buf_len) -> nbytes \| -errno` |
| `2` | `SYS_OPEN` | `(path_nul, flags, mode) -> fd \| -errno` |
| `3` | `SYS_CLOSE` | `(fd) -> 0 \| -errno` |
| `4` | `SYS_STAT` | `(fd, out_stat_ptr) -> 0 \| -errno` |
| `9` | `SYS_MMAP_ANON` | `(hint, len, prot) -> va \| -errno` |
| `24` | `SYS_YIELD` | `() -> 0` |
| `35` | `SYS_SLEEP` | `(ticks) -> 0` |
| `39` | `SYS_GETPID` | `() -> pid` |
| `57` | `SYS_FORK` | `() -> child_pid \| 0 \| -errno` |
| `60` | `SYS_EXIT` | `(status) -> !` |
| `61` | `SYS_WAITPID` | `(pid, status_ptr) -> pid \| -errno` |
| `87` | `SYS_UNLINK` | `(path_nul, expected_ino) -> 0 \| -errno` |
| `200` | `SYS_CAP_DERIVE` | `(fd, rights_mask) -> new_fd \| -errno` |
| `201` | `SYS_CAP_REVOKE` | `(fd) -> 0 \| -errno` |
| `202` | `SYS_CAP_RIGHTS` | `(fd) -> rights_mask \| -errno` |
| `203` | `SYS_CAP_ENTER` | `() -> 0 \| -errno` (irreversible Capsicum capability mode) |
| `204` | `SYS_SANDBOX_CTL` | `(op, a1, a2) -> ret \| -errno` |
| `210` | `SYS_WT_CREATE` | `(name_nul, base_path_nul, 0) -> wt_id \| -errno` |
| `211` | `SYS_WT_CTL` | `(wt_id, op, a1, a2, a3) -> ret \| -errno` |
| `220` | `SYS_NET_CONNECT` | `(ipv4_be, port, timeout_ms) -> sock_fd \| -errno` |
| `221` | `SYS_NET_RESOLVE` | `(hostname_nul, out_ipv4_be_ptr, timeout_ms) -> 0 \| -errno` |
| `222` | `SYS_NET_INFO` | `(out_info_ptr) -> 0 \| -errno` |

> **IPv4 Representation (`ipv4_be`)**: Numeric big-endian `u32` computed as `u32::from_be_bytes([a, b, c, d]) == ((a << 24) | (b << 16) | (c << 8) | d)`. For example, `10.0.2.2` is `0x0A00_0202`; octets are extracted with `ipv4_be.to_be_bytes()`.

### 1.2 `SYS_SANDBOX_CTL` Sub-Opcodes

| Op | Name | Arguments & Return |
|---:|---|---|
| `1` | `SET_ROLE` | `(role: 0=COORDINATOR\|1=WORKER\|2=IDLE_GC, 0)` |
| `2` | `GET_ROLE` | `(0, 0) -> role` |
| `3` | `SET_MEM_QUOTA` | `(max_pages, 0) -> max_pages \| -EPERM` |
| `4` | `GET_MEM_STAT` | `(out_mem_stat_ptr, 0) -> 0` |
| `5` | `MAP_TEMPLATE_2M` | `(as_huge_2m, 0) -> va` |
| `6` | `ENABLE_ZERO_ON_FREE` | `(0, 0) -> 0` |
| `7` | `BIND_WT` | `(wt_id, 0) -> 0 \| -ECAPMODE` |
| `8` | `ALLOW_NET_ENDPOINT` | `(ipv4_be as u64, port as u64) -> 0 \| -errno` |
| `9` | `GET_PROMPT` | `(buf_ptr, buf_len) -> bytes_copied \| -errno` |

### 1.3 `SYS_WT_CTL` Sub-Opcodes

| Op | Name | Notes |
|---:|---|---|
| `1` | `OPEN` | `(wt_id, 1, rel_nul, flags, mode) -> fd` |
| `2` | `SNAP` | `(wt_id, 2, 0, 0, 0) -> snap_id` |
| `3` | `FORK` | `(wt_id, 3, new_name_nul, 0, 0) -> child_wt_id` |
| `4` | `DIFF` | `(wt_id, 4, out_buf, out_len, 0) -> entry_count` (fills `<tag> <path>\n`) |
| `5` | `APPLY` | `(wt_id, 5, 0, 0, 0) -> applied_count \| -ECONFLICT` |
| `6` | `DISCARD` | `(wt_id, 6, flags, expected_touched, 0) -> 0 \| -ECONFLICT` |
| `7` | `STAT` | `(wt_id, 7, out_wt_stat_ptr, 0, 0) -> 0` |
| `8` | `FENCE_BUMP` | `(0, 8, abs_path_nul, 0, 0) -> epoch` |
| `9` | `RENAME` | `(wt_id, 9, old_rel_nul, new_rel_nul, 0) -> 0` |
| `10` | `UNLINK` | `(wt_id, 10, rel_nul, 0, 0) -> 0` |
| `11` | `GC_DRAIN` | `(0, 11, 0, 0, 0) -> drained_count` |
| `12` | `LIST` | `(wt_id, 12, rel_dir_nul, out_buf, out_len) -> bytes_written` (`F <name>\n` / `D <name>\n`; `""` or `"."` lists Checkout root) |

### 1.4 `UserNetInfo` (`#[repr(C)]`, 48 bytes)

```rust
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct UserNetInfo {
    pub nic_present: u32,
    pub link_up: u32,
    pub ipv4_be: u32,
    pub netmask_be: u32,
    pub gateway_be: u32,
    pub dns_be: u32,
    pub mac: [u8; 6],
    pub _pad: [u8; 2],
    pub tx_packets: u64,
    pub rx_packets: u64,
}
```

### 1.5 Error Codes

| Constant | Value | Meaning |
|---|---:|---|
| `EPERM` | `-1` | Operation not permitted (e.g., role escalation / quota increase) |
| `ENOENT` | `-2` | No such file, directory, or fenced/hidden path |
| `EIO` | `-5` | I/O error |
| `EBADF` | `-9` | Bad file descriptor |
| `EAGAIN` | `-11` | Resource temporarily unavailable |
| `ENOMEM` | `-12` | Out of memory / sandbox unified quota wall reached |
| `EACCES` | `-13` | Permission denied (e.g., Secret `.env` path or cross-Checkout access) |
| `EFAULT` | `-14` | Invalid user pointer |
| `EEXIST` | `-17` | Already exists |
| `EINVAL` | `-22` | Invalid argument |
| `ECAPMODE` | `-94` | Blocked by Capsicum `cap_mode` (e.g., unauthorized `CAP_NET` egress) |
| `ENETUNREACH` | `-101` | Network unreachable |
| `ECONNRESET` | `-104` | Connection reset by peer |
| `ETIMEDOUT` | `-110` | Connection or DNS timeout |
| `ECONNREFUSED` | `-111` | Connection refused |
| `ESTALE` | `-116` | Stale Checkout handle / cross-generation FD |
| `ECONFLICT` | `-117` | Three-way hash conflict on `wt_apply` or optimistic `wt_discard` race |
| `EREVOKED` | `-128` | Capability revoked |

---

## 2. OpenAI Chat Completions Wire Protocol

`mini-pi-core` sends `HTTP/1.1` `POST /v1/chat/completions` (`Connection: close`, `stream: false`) with 5 built-in function tool schemas:

| Tool | Parameters | Underlying VexelOS Syscalls |
|---|---|---|
| `list_files` | `{ "path": string }` | `SYS_WT_CTL(wt_id, WT_OP_LIST, ...)` |
| `read_file` | `{ "path": string }` | `SYS_WT_CTL(wt_id, WT_OP_OPEN, O_RDONLY)` + `SYS_READ` |
| `write_file` | `{ "path": string, "content": string }` | `SYS_WT_CTL(wt_id, WT_OP_OPEN, O_RDWR\|O_CREAT\|O_TRUNC)` + `SYS_WRITE` |
| `wt_diff` | `{}` | `SYS_WT_CTL(wt_id, WT_OP_DIFF, ...)` |
| `probe_net` | `{ "ipv4": string, "port": integer }` | `SYS_NET_CONNECT(ipv4_be, port, timeout_ms)` |

Response decoding handles both `Content-Length` and `Transfer-Encoding: chunked`, and parses `choices[0].message.tool_calls` (accepting either JSON-encoded argument strings or inline JSON objects).

---

## 3. Security Boundary & Hardening Order

Before executing a single LLM turn, `mini_pi` performs an irreversible lock-down sequence:

1. Read `/etc/llm_endpoint` (or default DHCP gateway `:18080`) and task prompt (`SANDBOX_OP_GET_PROMPT`).
2. Create isolated Checkout `pi-agent` (`SYS_WT_CREATE`).
3. Bind sandbox to `pi-agent` (`SANDBOX_OP_BIND_WT`), drop privilege to `AGENT_ROLE_WORKER`, cap unified `vm + wt_mem` usage to `128` pages (`512 KiB`), and allowlist **only** `(llm_ip_be, llm_port)` via `SANDBOX_OP_ALLOW_NET_ENDPOINT`.
4. Call irreversible **`SYS_CAP_ENTER()`**.

After `SYS_CAP_ENTER()`:
- Reading `.env` (or any Secret-classified file) fails inside the kernel with `EACCES` (`SECRET_DENY`) and returns `"DENIED: kernel blocked Secret path (.env) with EACCES"` to the model.
- Connecting to any destination other than `(llm_ip_be, llm_port)` fails inside the kernel with `ECAPMODE (-94)` (`NET_DENY`) and returns `"DENIED: kernel Capsicum CAP_NET blocked unauthorized egress (ECAPMODE)"` to the model.
- All file modifications stay isolated in `/wt/pi-agent`'s `MemTier` overlay; `mini_pi` intentionally **never** calls `wt_apply` itself, leaving final diff review and commit authority to the outer human/coordinator.
