# External Standard-C Program Verification (`suckless sbase 0.1` `cmp.c`)

This standalone directory builds and executes an unmodified MIT-licensed upstream C utility (`cmp.c` from **suckless `sbase 0.1`**) across both **`x86_64`** and **`riscv64imac`** using standard C compilers (`gcc` / `riscv64-elf-gcc` + GNU `ld`), completely outside VexelOS's in-tree Rust `user/` crate and with **zero modifications to the kernel or InitRD**.

## 1. Upstream Provenance & License Attribution

- **Upstream release**: `suckless sbase 0.1`
- **Source URL**: `https://dl.suckless.org/sbase/sbase-0.1.tar.gz`
- **Archive SHA-256**: `86f6bb67bcc7df3ba7a3f11da72eaeb2cf58c23e9a35a7dbcd316395d934c634`
- **License**: MIT License (preserved verbatim in `LICENSE.sbase`)

| File | Source | Upstream SHA-256 | Modifications |
| :--- | :--- | :--- | :--- |
| `cmp.c` | `sbase-0.1/cmp.c` (82 lines) | `c4bc7b70cd4e61e9fdb48807458cba74e29cda7730bfba42819d8c2669d15f24` | **0 lines modified (verbatim)** |
| `arg.h` | `sbase-0.1/arg.h` (65 lines) | `5f4ecca1bb057a6d6301aff8f2b403e723af5dc86a5e00e8c7e5c2f56cdb9c79` | **0 lines modified (verbatim)** |
| `LICENSE.sbase` | `sbase-0.1/LICENSE` (63 lines) | `8888e1bc7f31874dd24a76658489183e6263f5b4c5b1d9a375c1f67da68860d2` | **0 lines modified (verbatim)** |

## 2. Minimal Freestanding Adaptation Inventory (No Fake Stubs)

All freestanding glue lives outside the upstream `cmp.c` / `arg.h` files and wraps only real VexelOS native syscalls verified directly against `kernel/src/user/syscall/mod.rs`:

| File | Purpose |
| :--- | :--- |
| `crt0_x86_64.S` (21 lines) | Reads `argc` (`0(%rsp)`) and `argv` (`8(%rsp)`), aligns `%rsp` to 16 B, calls `main(argc, argv)`, and exits via `SYS_EXIT (60)` (`syscall`). |
| `crt0_riscv64.S` (22 lines) | Reads `argc` (`0(sp)`) and `argv` (`8(sp)`), aligns `sp` to 16 B, calls `main(argc, argv)`, and exits via `SYS_EXIT (60)` (`ecall`). |
| `vexel_sys.h` (254 lines) | Native syscall ABI wrappers (`x86_64` `syscall` & `riscv64` `ecall`), VexelOS syscall numbers (`0, 1, 2, 3, 57, 59, 60, 61, 204, 205, 210, 211, 212`), `O_*` flags, errno values, and `_Static_assert`-checked ABI structs (`ExecutionReceipt` = 72 B, `UserMmAccountingStat` = 128 B). |
| `vexel_libc_min.c` (418 lines) | Pure-integer, zero-FP/SIMD, zero-`malloc` C shim backing `fopen("r")` (`SYS_OPEN` `O_RDONLY`, rejects unsupported modes with `EINVAL`), 4 KiB-buffered `getc` (`SYS_READ`), `fputc`/`fflush`/`fprintf`/`printf`/`vfprintf` (`SYS_WRITE`), `fclose` (`SYS_CLOSE`), `ferror`, `perror`, `exit` (`SYS_EXIT`), `strcmp`/`strncmp`/`strlen`/`memcpy`/`memset`, and `sbase` `enprintf`/`weprintf`/`fshut` semantics. Zero fake success stubs. |
| `include/*.h` (96 lines total) | Self-contained freestanding headers (`stddef.h`, `stdint.h`, `stdarg.h`, `stdio.h`, `stdlib.h`, `string.h`, `util.h`) enabling `-nostdinc` compilation of verbatim `cmp.c`. |
| `linker_x86_64.ld`, `linker_riscv64.ld` | Standalone static ELF64 linker scripts at base `0x00400000` with strict 4 KiB-aligned `W^X` `PT_LOAD` segments (`PF_R\|PF_X` `.text`, `PF_R` `.rodata`, `PF_R\|PF_W` `.data`+`.bss`). |
| `domain_runner.c` (173 lines) | External C harness verifying controlled execution of `cmp.elf` inside a VexelOS `AgentDomain` (`SYS_WT_CREATE` + `SYS_AGENT_DOMAIN` 256 KiB ToolCall quota + capability-delegated `SYS_FEXECVE` + `ExecutionReceipt` + `UserMmAccountingStat` zero-leak verification). |
| `Makefile` | Dual-arch build (`x86_64`: `gcc` + `ld`, `-mno-sse ... -mno-80387 -msoft-float -mgeneral-regs-only`; `riscv64`: `riscv64-elf-gcc` + `riscv64-elf-ld`, `-march=rv64imac -mabi=lp64 -mno-relax`). Default output goes to `/tmp/vexel-ext-c-build` so no binary artifacts pollute git. |
| `test_dual_arch.sh` | Automated static ELF gate (`ET_EXEC`, `W^X`, 0 FP/SIMD/V) + dual-arch QEMU real-guest 5-fixture verification against unmodified `build/vexel-os.iso` and `build/vexel-os-riscv64.iso`, cross-checked against host `cmp -s` / `cmp`. |

## 3. External Binary Delegation Rule (`SYS_EXECVE` vs Capability-Delegated `SYS_FEXECVE`)

- **Direct execution (`/bin/sh.elf`)**: `/mnt/ext4/cmp.elf` (with mode `0755`) executes directly via `SYS_EXECVE (59)`.
- **Inside a branch-bound `AgentDomain`**: the domain external-binary delegation rule (Externalization Barrier) intentionally blocks `SYS_EXECVE` of untrusted paths outside `/bin/*.elf` (`BRANCH_EXECVE_UNTRUSTED_DENIED`, `EACCES = -13`). To execute an external C binary inside a branch-bound `AgentDomain`, the parent coordinator opens `/mnt/ext4/cmp.elf` with `O_RDONLY | O_EXEC` prior to entering the domain and delegates execution via capability-checked `SYS_FEXECVE (205)` (`domain_runner.c`). `test_dual_arch.sh` verifies both the delegated `AgentDomain` execution (5/5 + zero leak) and the expected `EACCES` denial on un-delegated `domrun`.

## 4. Build & Verification Commands

```sh
# 1. Build unmodified VexelOS dual-arch production ISOs (from repo root)
make iso && make iso-rv64

# 2. Build standalone dual-arch C ELFs into /tmp/vexel-ext-c-build & verify static W^X / 0-FP hygiene
make -C examples/external-c-cmp verify-static

# 3. Run full dual-arch QEMU 5-fixture + AgentDomain + zero-leak + host cmp -s comparison
make -C examples/external-c-cmp test

# 4. Clean temporary build artifacts
make -C examples/external-c-cmp clean
```
