//! 用户态 ELF64 构建脚本：绑定 `user/linker.ld`（加载基址 `0x0040_0000`，严格 W^X 分段）。

fn main() {
    let manifest_dir = std::env::var("CARGO_MANIFEST_DIR")
        .expect("CARGO_MANIFEST_DIR must be set by Cargo");
    println!("cargo:rustc-link-arg=-T{manifest_dir}/linker.ld");
    println!("cargo:rerun-if-changed=linker.ld");
}
