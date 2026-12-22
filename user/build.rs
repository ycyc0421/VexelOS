//! 用户态 ELF64 构建脚本：按 `CARGO_CFG_TARGET_ARCH` 选择 `linker-x86_64.ld` 或 `linker-riscv64.ld`（加载基址 `0x0040_0000`，严格 W^X 分段）。

fn main() {
    let manifest_dir = std::env::var("CARGO_MANIFEST_DIR")
        .expect("CARGO_MANIFEST_DIR must be set by Cargo");
    let arch = std::env::var("CARGO_CFG_TARGET_ARCH")
        .expect("CARGO_CFG_TARGET_ARCH must be set by Cargo");
    let script = match arch.as_str() {
        "x86_64" => "linker-x86_64.ld",
        "riscv64" => "linker-riscv64.ld",
        other => panic!("unsupported user target architecture: {other}"),
    };
    println!("cargo:rustc-link-arg=-T{manifest_dir}/{script}");
    println!("cargo:rerun-if-changed={script}");
    println!("cargo:rerun-if-env-changed=CARGO_CFG_TARGET_ARCH");
}
