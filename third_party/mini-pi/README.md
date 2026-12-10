# Mini-Pi

**Minimal, zero-dependency `no_std + alloc` Rust Coding Agent for the [VexelOS](https://github.com/ycyc0421/vexel-os) AI-Native Execution Kernel** — with host unit tests and a zero-dependency Python 3 LLM HTTPS bridge + deterministic mock server.

**面向 VexelOS AI-Native 执行内核的极简、零外部依赖 Rust Coding Agent**（`no_std + alloc` 静态 `W^X` ELF64，零浮点/SIMD/CRC32 指令），同时支持宿主机全套单元测试、离线确定性 Mock 演示与真实 LLM HTTPS 桥接。

---

## Key Properties

- **Zero External Crate Dependencies**: `crates/mini-pi-core/Cargo.toml` has an empty `[dependencies]` table; `crates/mini-pi-vexel` depends solely on local `mini-pi-core`. Pure Rust Edition 2024.
- **Hardened Ring 3 Static `W^X` ELF64**: Compiles to `x86_64-unknown-none` `ET_EXEC` at `0x0040_0000` with strict `R E` / `R` / `RW` `PT_LOAD` segments and verified **`xmm=0 x87=0 crc32=0`**.
- **Kernel-Enforced Sandbox Philosophy**: Before making any LLM request, `mini_pi` binds an isolated VexelOS Checkout (`pi-agent`), drops to `AGENT_ROLE_WORKER`, sets a hard `128`-page (`512 KiB`) unified memory quota, allowlists only the single LLM endpoint (`SANDBOX_OP_ALLOW_NET_ENDPOINT`), and calls irreversible `SYS_CAP_ENTER()`.
- **Checkout-First Safety**: Edits remain staged in `/wt/pi-agent`'s `MemTier` overlay. `mini_pi` prints the final `wt_diff` and exits cleanly without calling `wt_apply`, preserving human/coordinator review before committing changes to the base tree.

---

## Architecture

```text
mini-pi/
├── Cargo.toml                 # Host workspace (crates/mini-pi-core)
├── LICENSE                    # MIT License
├── README.md
├── docs/
│   └── PROTOCOL.md            # VexelOS M8 Syscall ABI + OpenAI tool_calls spec
├── crates/
│   ├── mini-pi-core/          # #![no_std] + alloc (host cargo test & VexelOS shared core)
│   │   └── src/
│   │       ├── lib.rs
│   │       ├── json.rs        # Safe integer-only recursive-descent JSON parser/encoder
│   │       ├── http.rs        # HTTP/1.1 POST builder + Content-Length/chunked parser
│   │       ├── protocol.rs    # OpenAI /v1/chat/completions tools & tool_calls codec
│   │       └── agent.rs       # Platform-independent AgentEnv trait + 8-turn ReAct loop
│   └── mini-pi-vexel/         # Standalone #![no_std] #![no_main] VexelOS Ring 3 binary
│       ├── Cargo.toml
│       ├── build.rs           # Links strict W^X linker.ld
│       ├── linker.ld          # Base 0x00400000, ENTRY(_start), RX / R / RW segments
│       └── src/
│           ├── main.rs        # Sandbox lock-down + AgentEnv syscall adapter + ReAct runner
│           ├── alloc.rs       # Coalescing free-list allocator backed by SYS_MMAP_ANON
│           └── sys.rs         # All 23 VexelOS M8 syscalls & ABI structs
├── bridge/
│   └── llm_bridge.py          # Zero-dependency Python 3 stdlib mock / Ollama / HTTPS proxy
└── scripts/
    └── build-vexel-elf.sh     # One-command static W^X ELF build + readelf/objdump audit
```

---

## Quick Start

### 1. Run Host Unit Tests (`mini-pi-core`)

With a local Rust toolchain:
```bash
cargo test --manifest-path crates/mini-pi-core/Cargo.toml
```

Or using the `vexelos-builder:latest` container:
```bash
docker run --rm -u "$(id -u):$(id -g)" -v "$(pwd):/work" -w /work vexelos-builder:latest \
    cargo test --manifest-path crates/mini-pi-core/Cargo.toml
```

### 2. Cross-Compile VexelOS Ring 3 Static `W^X` ELF64 (`mini_pi`)

```bash
bash scripts/build-vexel-elf.sh
```

This produces `target/vexel/x86_64-unknown-none/release/mini_pi` and automatically runs `readelf` (`ET_EXEC`, no `INTERP`/`DYNAMIC`, strict `W^X`) and `objdump` (`xmm=0 x87=0 crc32=0`) checks.

### 3. Run the LLM Bridge / Deterministic Mock Server

The bridge binds to **`127.0.0.1`** by default (loopback-only) with a pre-thread 16-request concurrency cap, 15s inbound socket timeout, 2 MiB upstream response cap, and minimal `/health` output (`{"status": "ok", "mode": "..."}`).

Self-test `/health`, the 4-turn deterministic mock protocol, and `--mode proxy` security guards:
```bash
python3 bridge/llm_bridge.py --self-test
```

Start the deterministic offline mock server (loopback default; pass `--host 0.0.0.0` explicitly for QEMU SLIRP guest `10.0.2.2:18080` access):
```bash
python3 bridge/llm_bridge.py --mode mock --host 127.0.0.1 --port 18080
```

Bridge to a local Ollama instance:
```bash
python3 bridge/llm_bridge.py --mode ollama --upstream http://127.0.0.1:11434 --model qwen2.5-coder:7b
```

Bridge to any OpenAI-compatible HTTPS API (API key is read exclusively from the named environment variable):
```bash
export OPENAI_API_KEY="your-key-here"
python3 bridge/llm_bridge.py --mode proxy \
    --upstream https://api.openai.com/v1/chat/completions \
    --api-key-env OPENAI_API_KEY \
    --model gpt-4o-mini
```

**`--mode proxy` security rules**:
- `--upstream` must use **`https://`** (non-HTTPS upstreams are rejected unless `--allow-insecure-upstream` is explicitly passed for local testing).
- All HTTP `3xx` redirects (including same-origin redirects) are unconditionally rejected with HTTP `502` without reading upstream redirect response bodies, preventing Bearer credential leaks and unbounded pre-redirect reads.
- Binding `--mode proxy` to a non-loopback address (`--host` other than `127.0.0.1`, `localhost`, or `::1`) refuses startup unless `--bridge-token-env <ENV_VAR>` (matched against the inbound `X-Bridge-Token` header on `/v1/chat/completions`) or `--allow-unauthenticated-lan` is explicitly provided:
  ```bash
  export OPENAI_API_KEY="your-key-here"
  export MINI_PI_BRIDGE_TOKEN="random-shared-secret"
  python3 bridge/llm_bridge.py --mode proxy --host 0.0.0.0 --port 18080 \
      --upstream https://api.openai.com/v1/chat/completions \
      --api-key-env OPENAI_API_KEY \
      --bridge-token-env MINI_PI_BRIDGE_TOKEN
  ```

---

## Native Agent Tools

| Tool | Behavior on VexelOS |
|---|---|
| `list_files(path)` | Calls `SYS_WT_CTL(wt_id, WT_OP_LIST, ...)` to list Checkout entries (`F <name>` / `D <name>`). |
| `read_file(path)` | Calls `WT_OP_OPEN(O_RDONLY)` + `SYS_READ`. Returns `"DENIED: kernel blocked Secret path (.env) with EACCES"` on Secret denials. |
| `write_file(path, content)` | Writes to Checkout `MemTier` via `WT_OP_OPEN(O_RDWR\|O_CREAT\|O_TRUNC)` + `SYS_WRITE`. |
| `wt_diff()` | Calls `WT_OP_DIFF` to report modified Source files staged in the Checkout. |
| `probe_net(ipv4, port)` | Calls `SYS_NET_CONNECT`. Returns `"DENIED: kernel Capsicum CAP_NET blocked unauthorized egress (ECAPMODE)"` when blocked by kernel `CAP_NET`. |

See [docs/PROTOCOL.md](docs/PROTOCOL.md) for the complete M8 Syscall ABI and wire format specification.

---

## License & AI Collaboration Disclosure

- Licensed under the **MIT License** ([LICENSE](LICENSE)).
- Developed in collaboration with **Antigravity Agent (Gemini)** as part of the VexelOS M8 AI-Native execution stack.
