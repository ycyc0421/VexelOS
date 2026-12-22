# VexelOS Build, Run & Verification Makefile

DOCKER_IMAGE ?= vexelos-builder:latest
CARGO_CACHE_VOL ?= vexelos-cargo-cache
UID_GID := $(shell id -u):$(shell id -g)
DOCKER_KVM := $(shell if [ -r /dev/kvm ] && [ -w /dev/kvm ]; then g=$$(stat -c '%g' /dev/kvm 2>/dev/null); if [ -n "$$g" ]; then echo "--device /dev/kvm --group-add $$g"; else echo "--device /dev/kvm"; fi; fi)

DOCKER_RUN = docker run --rm \
	-u $(UID_GID) \
	-v "$(CURDIR):/workspace" \
	-v "$(CARGO_CACHE_VOL):/cargo-cache" \
	-w /workspace \
	$(DOCKER_IMAGE)

DOCKER_RUN_KVM = docker run --rm \
	-u $(UID_GID) \
	$(DOCKER_KVM) \
	$(if $(SMOKE_TIMEOUT),-e SMOKE_TIMEOUT=$(SMOKE_TIMEOUT)) \
	-v "$(CURDIR):/workspace" \
	-v "$(CARGO_CACHE_VOL):/cargo-cache" \
	-w /workspace \
	$(DOCKER_IMAGE)

QEMU_HOST := $(shell command -v qemu-system-x86_64 2>/dev/null)
KVM_FLAG := $(shell [ -r /dev/kvm ] && [ -w /dev/kvm ] && echo "-enable-kvm")
SMP ?= 4
NET ?= 1
QEMU_NET ?= $(NET)
ifneq ($(filter 1 true yes on,$(QEMU_NET)),)
QEMU_NET_ARGS := -netdev user,id=n0 -device e1000,netdev=n0
else
QEMU_NET_ARGS := -net none
endif
OVMF_HOST := $(firstword $(wildcard \
	/usr/share/OVMF/OVMF_CODE_4M.fd \
	/usr/share/OVMF/OVMF_CODE.fd \
	/usr/share/edk2/x64/OVMF_CODE.4m.fd \
	/usr/share/edk2/ovmf/OVMF_CODE.fd \
	/usr/share/ovmf/OVMF.fd))
OVMF_DOCKER := /usr/share/OVMF/OVMF_CODE_4M.fd

DEFAULT_ISO := build/vexel-os.iso
SMOKE_ISO := build/vexel-os-smoke.iso
BENCH_OUT ?= $(if $(filter 1 true yes on,$(BENCH_UPDATE_DOCS)),docs/BENCHMARKS.md,build/bench-report.md)

DEFAULT_ISO_DEPS := \
	Cargo.toml \
	Cargo.lock \
	rust-toolchain.toml \
	.cargo/config.toml \
	boot/limine.conf \
	scripts/build-iso.sh \
	scripts/gen-disk-images.sh \
	scripts/verify-iso.sh \
	LICENSE \
	docs/LICENSE-DOCS.md \
	docs/THIRD_PARTY.md \
	$(wildcard kernel/Cargo.toml kernel/build.rs kernel/linker-*.ld kernel/src/*.rs kernel/src/*/*.rs kernel/src/*/*/*.rs kernel/src/*/*/*/*.rs) \
	$(wildcard user/Cargo.toml user/build.rs user/linker-*.ld user/src/*.rs user/src/bin/*.rs user/src/bin/*/*.rs)

.PHONY: help all docker-image build iso iso-smoke verify-iso run run-bios run-uefi test-smoke bench screenshot grade check-labs clean

help:
	@echo "VexelOS v0.7.0 Makefile targets:"
	@echo "  make all           Build production hybrid ISO (alias for 'make iso')"
	@echo "  make docker-image  Build reproducible Docker builder & QEMU/OVMF image"
	@echo "  make build         Alias for 'make iso' (build production hybrid ISO)"
	@echo "  make iso           Build hybrid UEFI + BIOS ISO (build/vexel-os.iso)"
	@echo "  make iso-smoke     Build headless smoke-test ISO (isolated target/smoke)"
	@echo "  make verify-iso    Inspect El Torito BIOS + EFI boot entries & ELF/opcode hygiene"
	@echo "  make run           Alias for 'make run-uefi'"
	@echo "  make run-bios      Boot default ISO in Legacy BIOS mode (host QEMU -> Docker fallback)"
	@echo "  make run-uefi      Boot default ISO in UEFI/OVMF mode (host QEMU -> Docker fallback)"
	@echo "  make test-smoke    Run automated BIOS + UEFI serial smoke tests + e2fsck checks"
	@echo "  make bench         Run automated quantitative + 5-group ablation suite -> build/bench-report.md (BENCH_UPDATE_DOCS=1 -> docs/BENCHMARKS.md)"
	@echo "  make screenshot    Capture all 4 1280x800 4-core HUD screenshots -> docs/assets/*.png"
	@echo "  make grade         Run headless 4-core QEMU auto-grader for Labs 1-4 (100 points)"
	@echo "  make check-labs    Alias for 'make grade'"
	@echo "  make clean         Remove build/ and target/ artifacts"

docker-image:
	docker build -t $(DOCKER_IMAGE) .

$(DEFAULT_ISO): $(DEFAULT_ISO_DEPS)
	$(DOCKER_RUN) bash scripts/build-iso.sh --mode default

$(SMOKE_ISO): $(DEFAULT_ISO_DEPS)
	$(DOCKER_RUN) bash scripts/build-iso.sh --mode smoke

all: iso

build: iso

iso:
	$(DOCKER_RUN) bash scripts/build-iso.sh --mode default

iso-smoke:
	$(DOCKER_RUN) bash scripts/build-iso.sh --mode smoke

verify-iso: $(DEFAULT_ISO)
	$(DOCKER_RUN) bash scripts/verify-iso.sh $(DEFAULT_ISO)

run: run-uefi

run-bios: $(DEFAULT_ISO)
ifneq ($(QEMU_HOST),)
	$(QEMU_HOST) -M q35 -smp $(SMP) -m 256M -vga std -cdrom $(DEFAULT_ISO) -boot d -serial stdio $(QEMU_NET_ARGS) $(KVM_FLAG)
else
	@echo "==> Host qemu-system-x86_64 not found; falling back to Docker QEMU (headless serial)"
	docker run --rm -it --network host -u $(UID_GID) $(DOCKER_KVM) -v "$(CURDIR):/workspace" -w /workspace $(DOCKER_IMAGE) \
		bash -c 'KVM=""; [ -r /dev/kvm ] && [ -w /dev/kvm ] && KVM="-enable-kvm"; exec qemu-system-x86_64 -M q35 -smp $(SMP) -m 256M -vga std -cdrom $(DEFAULT_ISO) -boot d -display none -serial stdio $(QEMU_NET_ARGS) $$KVM'
endif

run-uefi: $(DEFAULT_ISO)
ifneq ($(and $(QEMU_HOST),$(OVMF_HOST)),)
	$(QEMU_HOST) -M q35 -smp $(SMP) -m 256M -vga std \
		-drive if=pflash,unit=0,format=raw,file=$(OVMF_HOST),readonly=on \
		-cdrom $(DEFAULT_ISO) -serial stdio $(QEMU_NET_ARGS) $(KVM_FLAG)
else
	@echo "==> Host QEMU or OVMF not found; falling back to Docker QEMU (headless serial)"
	docker run --rm -it --network host -u $(UID_GID) $(DOCKER_KVM) -v "$(CURDIR):/workspace" -w /workspace $(DOCKER_IMAGE) \
		bash -c 'KVM=""; [ -r /dev/kvm ] && [ -w /dev/kvm ] && KVM="-enable-kvm"; exec qemu-system-x86_64 -M q35 -smp $(SMP) -m 256M -vga std -drive if=pflash,unit=0,format=raw,file=$(OVMF_DOCKER),readonly=on -cdrom $(DEFAULT_ISO) -display none -serial stdio $(QEMU_NET_ARGS) $$KVM'
endif

test-smoke: $(SMOKE_ISO)
	$(DOCKER_RUN_KVM) bash scripts/smoke-test.sh $(SMOKE_ISO)

bench: $(DEFAULT_ISO)
	$(DOCKER_RUN_KVM) bash scripts/run-bench.sh $(DEFAULT_ISO) $(BENCH_OUT)

screenshot: $(DEFAULT_ISO)
	$(DOCKER_RUN_KVM) bash scripts/capture-screenshot.sh $(DEFAULT_ISO) docs/assets

grade: $(SMOKE_ISO)
	$(DOCKER_RUN_KVM) python3 scripts/grade-labs.py --iso $(SMOKE_ISO) --no-build

check-labs: grade

clean:
	rm -rf build target
