#!/usr/bin/env bash
# Build the VexelOS x86_64 kernel and package a hybrid UEFI + BIOS bootable ISO.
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
if [[ ! -x "${LIMINE_DIR}/limine" ]]; then
    echo "ERROR: Limine binaries not found in ${LIMINE_DIR}" >&2
    exit 1
fi

CARGO_ARGS=(build --manifest-path kernel/Cargo.toml --release --target x86_64-unknown-none)
case "${MODE}" in
    default)
        LIMINE_CONF="boot/limine.conf"
        OUT_ISO="build/vexel-os.iso"
        STAGE_DIR="build/.iso_root_default"
        ;;
    smoke)
        CARGO_ARGS+=(--features qemu-test)
        LIMINE_CONF="boot/limine-smoke.conf"
        OUT_ISO="build/vexel-os-smoke.iso"
        STAGE_DIR="build/.iso_root_smoke"
        ;;
    *)
        echo "ERROR: Unsupported mode '${MODE}' (expected 'default' or 'smoke')" >&2
        exit 2
        ;;
esac

cleanup() {
    rm -rf "${STAGE_DIR}"
}
trap cleanup EXIT

echo "==> [build-iso] Compiling VexelOS kernel (mode=${MODE})..."
cargo "${CARGO_ARGS[@]}"

KERNEL_ELF="target/x86_64-unknown-none/release/vexel-kernel"
if [[ ! -f "${KERNEL_ELF}" ]]; then
    echo "ERROR: Expected kernel ELF not found at ${KERNEL_ELF}" >&2
    exit 1
fi

echo "==> [build-iso] Staging hybrid ISO filesystem..."
rm -rf "${STAGE_DIR}"
mkdir -p build "${STAGE_DIR}/boot/limine" "${STAGE_DIR}/EFI/BOOT"

cp "${KERNEL_ELF}" "${STAGE_DIR}/boot/vexel-os"
cp "${LIMINE_CONF}" "${STAGE_DIR}/boot/limine/limine.conf"
cp "${LIMINE_DIR}/limine-bios.sys" \
   "${LIMINE_DIR}/limine-bios-cd.bin" \
   "${LIMINE_DIR}/limine-uefi-cd.bin" \
   "${STAGE_DIR}/boot/limine/"
cp "${LIMINE_DIR}/BOOTX64.EFI" \
   "${LIMINE_DIR}/BOOTIA32.EFI" \
   "${STAGE_DIR}/EFI/BOOT/"

echo "==> [build-iso] Generating hybrid ISO: ${OUT_ISO}"
rm -f "${OUT_ISO}"
xorriso -as mkisofs \
    -b boot/limine/limine-bios-cd.bin \
    -no-emul-boot -boot-load-size 4 -boot-info-table \
    --efi-boot boot/limine/limine-uefi-cd.bin \
    -efi-boot-part --efi-boot-image --protective-msdos-label \
    "${STAGE_DIR}" -o "${OUT_ISO}"

echo "==> [build-iso] Installing Limine BIOS stage onto ${OUT_ISO}..."
"${LIMINE_DIR}/limine" bios-install "${OUT_ISO}"

ISO_SIZE=$(stat -c '%s' "${OUT_ISO}")
echo "==> [build-iso] Ready: ${OUT_ISO} (${ISO_SIZE} bytes)"
