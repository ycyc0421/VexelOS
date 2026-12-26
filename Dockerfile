# VexelOS Reproducible Build & Verification Environment
# Base image: Ubuntu 24.04 LTS
FROM ubuntu:24.04

ARG DEBIAN_FRONTEND=noninteractive
ARG RUST_TOOLCHAIN=nightly-2026-12-08
ARG LIMINE_TAG=v9.6.7-binary
ARG LIMINE_COMMIT=ee5d29cd0a8034612dcd1df3f00052480db785c5
ARG TCC_TAG=release_0_9_27
ARG TCC_COMMIT=d348a9a51d32cece842b7885d27a411436d7887b

# Install build tools, ISO creation tools, filesystem tools, QEMU (x86_64 + riscv64), EDK2 UEFI, OpenSBI, and Python/PIL
RUN apt-get update && apt-get install -y --no-install-recommends \
        binutils-riscv64-linux-gnu \
        binutils-riscv64-unknown-elf \
        build-essential \
        busybox-static \
        ca-certificates \
        curl \
        dosfstools \
        e2fsprogs \
        gcc-riscv64-unknown-elf \
        git \
        make \
        mtools \
        musl-tools \
        nasm \
        opensbi \
        ovmf \
        python3 \
        python3-pil \
        qemu-efi-riscv64 \
        qemu-system-misc \
        qemu-system-x86 \
        xorriso \
    && rm -rf /var/lib/apt/lists/*

# Install pinned Rust nightly toolchain with no_std components and x86_64 + riscv64imac targets
ENV RUSTUP_HOME=/opt/rustup \
    CARGO_HOME=/opt/cargo \
    PATH=/opt/cargo/bin:/opt/limine:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin

RUN curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y \
        --default-toolchain "${RUST_TOOLCHAIN}" \
        --profile minimal \
        --component rust-src,llvm-tools-preview \
        --target x86_64-unknown-none \
    && /opt/cargo/bin/rustup target add riscv64imac-unknown-none-elf \
    && chmod -R a+rX /opt/rustup /opt/cargo \
    && mkdir -p /cargo-cache \
    && chmod 1777 /cargo-cache

# Pre-fetch and build pinned Limine binary tag/commit for completely offline ISO packaging
RUN git clone --branch "${LIMINE_TAG}" --depth 1 \
        https://github.com/limine-bootloader/limine.git /opt/limine \
    && test "$(git -C /opt/limine rev-parse HEAD)" = "${LIMINE_COMMIT}" \
    && make -C /opt/limine \
    && chmod -R a+rX /opt/limine

# Build a pinned TinyCC with musl for the read-only VexelOS M4 guest toolchain.
COPY scripts/build-tcc-musl.sh /usr/local/bin/build-tcc-musl.sh
RUN TCC_TAG="${TCC_TAG}" TCC_COMMIT="${TCC_COMMIT}" \
        bash /usr/local/bin/build-tcc-musl.sh /opt/tcc-musl

# Runtime defaults for non-root UID:GID invocation (avoids root-owned artifacts on host)
ENV CARGO_HOME=/cargo-cache \
    HOME=/tmp \
    LIMINE_DIR=/opt/limine

WORKDIR /workspace
