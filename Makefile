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
	$(if $(BENCH_UPDATE_DOCS),-e BENCH_UPDATE_DOCS=$(BENCH_UPDATE_DOCS) -v /tmp:/tmp) \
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
DEFAULT_ISO_RV64 := build/vexel-os-riscv64.iso
SMOKE_ISO_RV64 := build/vexel-os-smoke-riscv64.iso
BENCH_OUT ?= $(if $(filter 1 true yes on,$(BENCH_UPDATE_DOCS)),/tmp/vexel-microbench-report.md,build/bench-report.md)

DEFAULT_ISO_DEPS := \
	Cargo.toml \
	Cargo.lock \
	rust-toolchain.toml \
	.cargo/config.toml \
	boot/limine.conf \
	boot/limine-smoke.conf \
	scripts/build-iso.sh \
	scripts/build-tcc-musl.sh \
	scripts/gen-disk-images.sh \
	tests/m2-linux.c tests/m3-dyn.c tests/m3-workspace.c tests/cr_agent_harness.c tests/libvexeltest.c \
	scripts/verify-iso.sh \
	LICENSE \
	docs/LICENSE-DOCS.md \
	docs/THIRD_PARTY.md \
	$(wildcard kernel/Cargo.toml kernel/build.rs kernel/linker-*.ld kernel/src/*.rs kernel/src/*/*.rs kernel/src/*/*/*.rs kernel/src/*/*/*/*.rs) \
	$(wildcard user/Cargo.toml user/build.rs user/linker-*.ld user/src/*.rs user/src/*/*.rs user/src/bin/*.rs user/src/bin/*/*.rs user/src/exp_e/*.rs)

.PHONY: help all docker-image build iso iso-smoke verify-iso verify-x86_64 run run-bios run-uefi test-smoke test-m1-broker test-m4-harness test-m5-bench test-m2-linux test-m3-dyn bench screenshot grade check-labs check-solutions iso-rv64 iso-smoke-rv64 verify-iso-rv64 test-smoke-rv64 clean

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
	@echo "  make test-m2-linux Run 4-core Linux ABI procfs, mmap, SSE, signals, pthread, futex and BusyBox ash tests"
	@echo "  make test-m3-dyn   Run 4-core musl dynamic ELF and shared library tests"
	@echo "  make test-m1-broker Run 4-core UEFI QEMU COM2 UDS E2E suite (vexel-brokerd VXCR v1 + CR_BROKER_FD=3 musl agent)"
	@echo "  make test-m4-harness Run 4-core QEMU E2E-6 native Coding Agent loop (tcc compile, local run, fix, submit)"
	@echo "  make test-m5-bench   Run single-VM 1/2/4/8-agent benchmark, overlap check, chaos and recovery"
	@echo "  make bench         Run automated quantitative + 5-group ablation suite -> build/bench-report.md"
	@echo "  make screenshot    Capture all 4 1280x800 4-core HUD screenshots -> docs/images/*.png"
	@echo "  make grade         Run headless 4-core QEMU fine-grained auto-grader for Labs 1-5 (500 points)"
	@echo "  make check-labs    Alias for 'make grade'"
	@echo "  make check-solutions Run isolated /tmp verification: Ref 500/500 PASS + 5/5 stubbed patches deterministic FAIL"
	@echo "  make iso-rv64      Build RV64 (riscv64imac Sv39) UEFI ISO (build/vexel-os-riscv64.iso)"
	@echo "  make iso-smoke-rv64 Build RV64 headless smoke-test ISO (isolated target/smoke-rv64)"
	@echo "  make verify-iso-rv64 Verify RV64 UEFI BOOTRISCV64.EFI, 9/9 EM_RISCV W^X ELFs, 0 FP/SIMD & /notices/"
	@echo "  make test-smoke-rv64 Run RV64 4-core SMP + PCIe AHCI ext4 + e1000 + ramfb automated smoke tests"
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

verify-x86_64: verify-iso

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

test-m3-dyn: $(SMOKE_ISO)
	$(DOCKER_RUN_KVM) bash scripts/smoke-test.sh $(SMOKE_ISO) --m3

test-m2-linux: $(SMOKE_ISO)
	$(DOCKER_RUN_KVM) bash scripts/smoke-test.sh $(SMOKE_ISO) --m2

test-m1-broker: $(DEFAULT_ISO)
	$(DOCKER_RUN_KVM) python3 scripts/test-m1-vexel-cr-v1.py --iso $(DEFAULT_ISO)

test-m4-harness: $(DEFAULT_ISO)
	$(DOCKER_RUN_KVM) python3 scripts/test-m1-vexel-cr-v1.py --iso $(DEFAULT_ISO) --m4-only

test-m5-bench: $(DEFAULT_ISO)
	$(DOCKER_RUN_KVM) python3 scripts/bench-m5-1vm-nagent.py --iso $(DEFAULT_ISO)

bench: $(DEFAULT_ISO)
	$(DOCKER_RUN_KVM) bash scripts/run-bench.sh $(DEFAULT_ISO) $(BENCH_OUT)

screenshot: $(DEFAULT_ISO)
	$(DOCKER_RUN_KVM) bash scripts/capture-screenshot.sh $(DEFAULT_ISO) docs/images

grade: $(SMOKE_ISO)
	$(DOCKER_RUN_KVM) python3 scripts/grade-labs.py --iso $(SMOKE_ISO) --no-build

check-labs: grade

check-solutions:
	$(DOCKER_RUN_KVM) python3 scripts/grade-labs.py --check-solutions

$(DEFAULT_ISO_RV64): $(DEFAULT_ISO_DEPS) scripts/build-iso-rv64.sh
	$(DOCKER_RUN) bash scripts/build-iso-rv64.sh --mode default

$(SMOKE_ISO_RV64): $(DEFAULT_ISO_DEPS) scripts/build-iso-rv64.sh
	$(DOCKER_RUN) bash scripts/build-iso-rv64.sh --mode smoke

iso-rv64:
	$(DOCKER_RUN) bash scripts/build-iso-rv64.sh --mode default

iso-smoke-rv64:
	$(DOCKER_RUN) bash scripts/build-iso-rv64.sh --mode smoke

verify-iso-rv64: $(DEFAULT_ISO_RV64)
	$(DOCKER_RUN) bash scripts/verify-iso-rv64.sh $(DEFAULT_ISO_RV64) $(SMOKE_ISO_RV64)

test-smoke-rv64: $(SMOKE_ISO_RV64)
	$(DOCKER_RUN) bash scripts/smoke-test-rv64.sh $(SMOKE_ISO_RV64)

clean:
	rm -rf build target
