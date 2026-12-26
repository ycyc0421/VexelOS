#!/usr/bin/env bash
# Build a pinned TinyCC compiler with the musl toolchain for the VexelOS M4 guest image.
set -euo pipefail

OUT_DIR="${1:-/opt/tcc-musl}"
TCC_REPO="${TCC_REPO:-https://repo.or.cz/tinycc.git}"
TCC_TAG="${TCC_TAG:-release_0_9_27}"
TCC_COMMIT="${TCC_COMMIT:-d348a9a51d32cece842b7885d27a411436d7887b}"
BUILD_JOBS="${BUILD_JOBS:-$(getconf _NPROCESSORS_ONLN 2>/dev/null || echo 4)}"

for tool in git make musl-gcc install; do
    if ! command -v "${tool}" >/dev/null 2>&1; then
        echo "ERROR: build-tcc-musl requires ${tool}" >&2
        exit 1
    fi
done

WORK_DIR="$(mktemp -d /tmp/vexel-tcc-build.XXXXXX)"
cleanup() {
    rm -rf "${WORK_DIR}"
}
trap cleanup EXIT

echo "==> [build-tcc-musl] Cloning ${TCC_TAG} (${TCC_COMMIT})"
git clone --quiet --depth 1 --branch "${TCC_TAG}" "${TCC_REPO}" "${WORK_DIR}/src"
ACTUAL_COMMIT="$(git -C "${WORK_DIR}/src" rev-parse HEAD)"
if [[ "${ACTUAL_COMMIT}" != "${TCC_COMMIT}" ]]; then
    echo "ERROR: TinyCC commit mismatch: expected ${TCC_COMMIT}, got ${ACTUAL_COMMIT}" >&2
    exit 1
fi

echo "==> [build-tcc-musl] Building static-musl tcc and libtcc1.a"
(
    cd "${WORK_DIR}/src"
    ./configure \
        --config-musl \
        --cc=musl-gcc \
        --prefix=/usr \
        --sysincludepaths=/usr/include \
        --libpaths=/usr/lib \
        --crtprefix=/usr/lib \
        --elfinterp=/lib/ld-musl-x86_64.so.1 \
        --strip-binaries >/dev/null
    make -j"${BUILD_JOBS}" LDFLAGS="-static -s" tcc libtcc1.a
)

install -d \
    "${OUT_DIR}/usr/bin" \
    "${OUT_DIR}/usr/lib/tcc/include" \
    "${OUT_DIR}/share/licenses/tcc"
install -m 0555 "${WORK_DIR}/src/tcc" "${OUT_DIR}/usr/bin/tcc"
install -m 0444 "${WORK_DIR}/src/libtcc1.a" "${OUT_DIR}/usr/lib/tcc/libtcc1.a"
install -m 0444 "${WORK_DIR}/src/include/"*.h "${OUT_DIR}/usr/lib/tcc/include/"
install -m 0444 "${WORK_DIR}/src/COPYING" "${OUT_DIR}/share/licenses/tcc/COPYING"
printf '%s\n' "${TCC_COMMIT}" >"${OUT_DIR}/share/licenses/tcc/COMMIT"

echo "==> [build-tcc-musl] Installed static tcc to ${OUT_DIR}/usr/bin/tcc"
