#!/usr/bin/env bash
# Build the VexelOS RISC-V 64 (riscv64imac Sv39) kernel, 9 Ring 3 ELFs, and package a UEFI bootable ISO.
set -euo pipefail

MODE="default"
while [[ $# -gt 0 ]]; do
    case "$1" in
        --mode)
            MODE="${2:?missing value for --mode}"
            shift 2
            ;;
        *)
            echo "Usage: $0 [--mode default|smoke]" >&2
            exit 2
            ;;
    esac
done

LIMINE_DIR="${LIMINE_DIR:-/opt/limine}"
if [[ ! -f "${LIMINE_DIR}/BOOTRISCV64.EFI" ]]; then
    echo "ERROR: Limine BOOTRISCV64.EFI not found in ${LIMINE_DIR}" >&2
    exit 1
fi

TARGET_TRIPLE="riscv64imac-unknown-none-elf"
CARGO_ARGS=(build --locked --manifest-path kernel/Cargo.toml --release --target "${TARGET_TRIPLE}")
case "${MODE}" in
    default)
        export CARGO_TARGET_DIR="target/prod-rv64"
        LIMINE_CONF="boot/limine.conf"
        OUT_ISO="build/vexel-os-riscv64.iso"
        STAGE_DIR="build/staging-prod-rv64"
        ;;
    smoke)
        export CARGO_TARGET_DIR="target/smoke-rv64"
        CARGO_ARGS+=(--features qemu-test)
        LIMINE_CONF="boot/limine-smoke.conf"
        OUT_ISO="build/vexel-os-smoke-riscv64.iso"
        STAGE_DIR="build/staging-smoke-rv64"
        ;;
    *)
        echo "ERROR: Unsupported mode '${MODE}' (expected 'default' or 'smoke')" >&2
        exit 2
        ;;
esac

TMP_ISO="${OUT_ISO}.tmp.$$"

cleanup() {
    rm -rf "${STAGE_DIR}"
    rm -f "${TMP_ISO}"
}
trap cleanup EXIT

echo "==> [build-iso-rv64] Compiling 9 Ring 3 riscv64imac no_std ELF64 userland binaries (target/user-rv64)..."
CARGO_PROFILE_RELEASE_LTO="false" \
    RUSTFLAGS="-C relocation-model=static -C code-model=medium -C link-arg=-z -C link-arg=max-page-size=0x1000" \
    CARGO_TARGET_DIR="target/user-rv64" \
    cargo build --locked --manifest-path user/Cargo.toml --release --target "${TARGET_TRIPLE}"

USER_BIN_DIR="target/user-rv64/${TARGET_TRIPLE}/release"
for bin in hello bench_syscall bench_concurrent agent_demo net_demo swarm_demo mmap_demo contract_demo sh; do
    if [[ ! -f "${USER_BIN_DIR}/${bin}" ]]; then
        echo "ERROR: Expected Ring 3 RV64 user ELF not found at ${USER_BIN_DIR}/${bin}" >&2
        exit 1
    fi
done

echo "==> [build-iso-rv64] Compiling VexelOS RV64 kernel (mode=${MODE}, target_dir=${CARGO_TARGET_DIR})..."
cargo "${CARGO_ARGS[@]}"

KERNEL_ELF="${CARGO_TARGET_DIR}/${TARGET_TRIPLE}/release/vexel-kernel"
if [[ ! -f "${KERNEL_ELF}" ]]; then
    echo "ERROR: Expected RV64 kernel ELF not found at ${KERNEL_ELF}" >&2
    exit 1
fi

echo "==> [build-iso-rv64] Staging UEFI RV64 ISO filesystem (${STAGE_DIR})..."
rm -rf "${STAGE_DIR}"
IMG_DIR="${STAGE_DIR}/boot"
mkdir -p build "${STAGE_DIR}/boot/limine" "${STAGE_DIR}/EFI/BOOT" "${STAGE_DIR}/notices"

echo "==> [build-iso-rv64] Generating RV64 InitRD (with 9 /bin/*.elf) & ext4 (JBD2) disk images..."
USER_BIN_DIR="${USER_BIN_DIR}" bash scripts/gen-disk-images.sh "${IMG_DIR}"

cp "${KERNEL_ELF}" "${STAGE_DIR}/boot/vexel-os"
cp "${LIMINE_CONF}" "${STAGE_DIR}/boot/limine/limine.conf"
cp "${LIMINE_DIR}/BOOTRISCV64.EFI" "${STAGE_DIR}/EFI/BOOT/BOOTRISCV64.EFI"

# Build a dedicated 1.44 MiB FAT12 UEFI El Torito ESP image carrying /EFI/BOOT/BOOTRISCV64.EFI
ESP_IMG="${STAGE_DIR}/boot/limine/limine-uefi-rv64.bin"
dd if=/dev/zero of="${ESP_IMG}" bs=1024 count=1440 status=none
mformat -i "${ESP_IMG}" -f 1440 ::
mmd -i "${ESP_IMG}" ::/EFI ::/EFI/BOOT
mcopy -i "${ESP_IMG}" "${LIMINE_DIR}/BOOTRISCV64.EFI" ::/EFI/BOOT/BOOTRISCV64.EFI

# Bundle repository license & third-party attribution notices into the ISO image
cp LICENSE docs/LICENSE-DOCS.md docs/THIRD_PARTY.md "${STAGE_DIR}/notices/"

echo "==> [build-iso-rv64] Generating UEFI RV64 ISO: ${TMP_ISO}"
rm -f "${TMP_ISO}"
xorriso -as mkisofs \
    -R -J \
    --efi-boot boot/limine/limine-uefi-rv64.bin \
    -efi-boot-part --efi-boot-image --protective-msdos-label \
    "${STAGE_DIR}" -o "${TMP_ISO}"

mv -f "${TMP_ISO}" "${OUT_ISO}"

ISO_SIZE=$(stat -c '%s' "${OUT_ISO}")
echo "==> [build-iso-rv64] Ready: ${OUT_ISO} (${ISO_SIZE} bytes)"
