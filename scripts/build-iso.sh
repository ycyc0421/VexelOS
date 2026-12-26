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

CARGO_ARGS=(build --locked --manifest-path kernel/Cargo.toml --release --target x86_64-unknown-none)
case "${MODE}" in
    default)
        export CARGO_TARGET_DIR="target/prod"
        LIMINE_CONF="boot/limine.conf"
        OUT_ISO="build/vexel-os.iso"
        STAGE_DIR="build/staging-prod"
        ;;
    smoke)
        export CARGO_TARGET_DIR="target/smoke"
        CARGO_ARGS+=(--features qemu-test)
        LIMINE_CONF="boot/limine-smoke.conf"
        OUT_ISO="build/vexel-os-smoke.iso"
        STAGE_DIR="build/staging-smoke"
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

echo "==> [build-iso] Compiling Ring 3 no_std ELF64 userland binaries (target/user)..."
CARGO_PROFILE_RELEASE_LTO="false" \
    RUSTFLAGS="-C relocation-model=static -C code-model=small -C link-arg=-z -C link-arg=max-page-size=0x1000" \
    CARGO_TARGET_DIR="target/user" \
    cargo build --locked --manifest-path user/Cargo.toml --release --target x86_64-unknown-none

USER_BIN_DIR="target/user/x86_64-unknown-none/release"
for bin in hello bench_syscall bench_concurrent agent_demo net_demo swarm_demo mmap_demo contract_demo sh; do
    if [[ ! -f "${USER_BIN_DIR}/${bin}" ]]; then
        echo "ERROR: Expected Ring 3 user ELF not found at ${USER_BIN_DIR}/${bin}" >&2
        exit 1
    fi
done

echo "==> [build-iso] Compiling VexelOS kernel (mode=${MODE}, target_dir=${CARGO_TARGET_DIR})..."
cargo "${CARGO_ARGS[@]}"

KERNEL_ELF="${CARGO_TARGET_DIR}/x86_64-unknown-none/release/vexel-kernel"
if [[ ! -f "${KERNEL_ELF}" ]]; then
    echo "ERROR: Expected kernel ELF not found at ${KERNEL_ELF}" >&2
    exit 1
fi

echo "==> [build-iso] Staging hybrid ISO filesystem (${STAGE_DIR})..."
rm -rf "${STAGE_DIR}"
echo "==> [build-iso] Generating InitRD (with /bin/*.elf) & ext4 (JBD2) disk images..."
IMG_DIR="${STAGE_DIR}/boot"
mkdir -p build "${STAGE_DIR}/boot/limine" "${STAGE_DIR}/EFI/BOOT" "${STAGE_DIR}/notices"
INCLUDE_LINUX_TOOLS_FLAG=0
if [[ "${MODE}" == "smoke" ]]; then
    INCLUDE_LINUX_TOOLS_FLAG=1
fi
USER_BIN_DIR="${USER_BIN_DIR}" \
    INCLUDE_LINUX_TOOLS="${INCLUDE_LINUX_TOOLS_FLAG}" \
    INCLUDE_M4_TOOLCHAIN=1 \
    bash scripts/gen-disk-images.sh "${IMG_DIR}"

cp "${KERNEL_ELF}" "${STAGE_DIR}/boot/vexel-os"
cp "${LIMINE_CONF}" "${STAGE_DIR}/boot/limine/limine.conf"
cp "${LIMINE_DIR}/limine-bios.sys" \
   "${LIMINE_DIR}/limine-bios-cd.bin" \
   "${LIMINE_DIR}/limine-uefi-cd.bin" \
   "${STAGE_DIR}/boot/limine/"
cp "${LIMINE_DIR}/BOOTX64.EFI" \
   "${LIMINE_DIR}/BOOTIA32.EFI" \
   "${STAGE_DIR}/EFI/BOOT/"

# Bundle repository license & third-party attribution notices into the ISO image
cp LICENSE docs/LICENSE-DOCS.md docs/THIRD_PARTY.md "${STAGE_DIR}/notices/"
if [[ -f /opt/tcc-musl/share/licenses/tcc/COPYING ]]; then
    cp /opt/tcc-musl/share/licenses/tcc/COPYING "${STAGE_DIR}/notices/TCC-COPYING.txt"
else
    echo "ERROR: TinyCC upstream COPYING not found under /opt/tcc-musl" >&2
    exit 1
fi

echo "==> [build-iso] Generating temporary hybrid ISO: ${TMP_ISO}"
rm -f "${TMP_ISO}"
xorriso -as mkisofs \
    -b boot/limine/limine-bios-cd.bin \
    -no-emul-boot -boot-load-size 4 -boot-info-table \
    --efi-boot boot/limine/limine-uefi-cd.bin \
    -efi-boot-part --efi-boot-image --protective-msdos-label \
    "${STAGE_DIR}" -o "${TMP_ISO}"

echo "==> [build-iso] Installing Limine BIOS stage onto ${TMP_ISO}..."
"${LIMINE_DIR}/limine" bios-install "${TMP_ISO}"

mv -f "${TMP_ISO}" "${OUT_ISO}"

ISO_SIZE=$(stat -c '%s' "${OUT_ISO}")
echo "==> [build-iso] Ready: ${OUT_ISO} (${ISO_SIZE} bytes)"
