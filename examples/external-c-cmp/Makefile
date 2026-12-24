# Standalone dual-architecture C Makefile for VexelOS external sbase 0.1 cmp
# Builds completely outside the Rust user/ crate using standard C compilers.
# Output artifacts default to /tmp/vexel-ext-c-build to keep the git tree binary-free.

BUILD_DIR ?= /tmp/vexel-ext-c-build

CC_X86  ?= gcc
LD_X86  ?= ld
OBJDUMP_X86 ?= objdump

RV64_PREFIX := $(shell \
	for p in riscv64-elf riscv64-unknown-elf riscv64-linux-gnu; do \
		if command -v $${p}-gcc >/dev/null 2>&1 && command -v $${p}-ld >/dev/null 2>&1; then \
			echo $${p}; exit 0; \
		fi; \
	done; \
	echo riscv64-elf)

CC_RV64 ?= $(RV64_PREFIX)-gcc
LD_RV64 ?= $(patsubst %-gcc,%-ld,$(CC_RV64))
OBJDUMP_RV64 ?= $(patsubst %-gcc,%-objdump,$(CC_RV64))

READELF ?= readelf

COMMON_CFLAGS := -std=c11 -O2 -Wall -Wextra \
	-ffreestanding -fno-builtin -nostdlib -nostdinc \
	-fno-pic -fno-pie -fno-stack-protector \
	-fno-asynchronous-unwind-tables -fno-unwind-tables -fno-ident \
	-Iinclude -I.

CFLAGS_X86 := $(COMMON_CFLAGS) \
	-march=x86-64 -mcmodel=small \
	-mno-sse -mno-sse2 -mno-sse3 -mno-ssse3 -mno-sse4 -mno-sse4.1 -mno-sse4.2 \
	-mno-avx -mno-avx2 -mno-mmx -mno-80387 -mno-red-zone -msoft-float -mgeneral-regs-only

CFLAGS_RV64 := $(COMMON_CFLAGS) \
	-march=rv64imac -mabi=lp64 -mcmodel=medany -mno-relax

LDFLAGS_COMMON := -static -nostdlib -z max-page-size=0x1000 --build-id=none
LDFLAGS_X86    := $(LDFLAGS_COMMON) -T linker_x86_64.ld
LDFLAGS_RV64   := $(LDFLAGS_COMMON) --no-relax -T linker_riscv64.ld

X86_CMP   := $(BUILD_DIR)/cmp-x86_64.elf
X86_DOM   := $(BUILD_DIR)/domain_runner-x86_64.elf
RV64_CMP  := $(BUILD_DIR)/cmp-riscv64.elf
RV64_DOM  := $(BUILD_DIR)/domain_runner-riscv64.elf

.PHONY: all x86_64 riscv64 verify-static test clean

all: x86_64 riscv64

x86_64: $(X86_CMP) $(X86_DOM)

riscv64: $(RV64_CMP) $(RV64_DOM)

$(BUILD_DIR):
	mkdir -p $(BUILD_DIR)

$(BUILD_DIR)/crt0_x86_64.o: crt0_x86_64.S | $(BUILD_DIR)
	$(CC_X86) $(CFLAGS_X86) -c $< -o $@

$(BUILD_DIR)/vexel_libc_min_x86_64.o: vexel_libc_min.c vexel_sys.h include/stdio.h include/stdlib.h include/string.h include/util.h | $(BUILD_DIR)
	$(CC_X86) $(CFLAGS_X86) -c $< -o $@

$(BUILD_DIR)/cmp_x86_64.o: cmp.c arg.h include/stdio.h include/stdlib.h include/string.h include/util.h | $(BUILD_DIR)
	$(CC_X86) $(CFLAGS_X86) -c $< -o $@

$(BUILD_DIR)/domain_runner_x86_64.o: domain_runner.c vexel_sys.h include/stdio.h include/stdlib.h | $(BUILD_DIR)
	$(CC_X86) $(CFLAGS_X86) -c $< -o $@

$(X86_CMP): $(BUILD_DIR)/crt0_x86_64.o $(BUILD_DIR)/vexel_libc_min_x86_64.o $(BUILD_DIR)/cmp_x86_64.o linker_x86_64.ld
	$(LD_X86) $(LDFLAGS_X86) $(BUILD_DIR)/crt0_x86_64.o $(BUILD_DIR)/vexel_libc_min_x86_64.o $(BUILD_DIR)/cmp_x86_64.o -o $@
	chmod 0755 $@

$(X86_DOM): $(BUILD_DIR)/crt0_x86_64.o $(BUILD_DIR)/vexel_libc_min_x86_64.o $(BUILD_DIR)/domain_runner_x86_64.o linker_x86_64.ld
	$(LD_X86) $(LDFLAGS_X86) $(BUILD_DIR)/crt0_x86_64.o $(BUILD_DIR)/vexel_libc_min_x86_64.o $(BUILD_DIR)/domain_runner_x86_64.o -o $@
	chmod 0755 $@

$(BUILD_DIR)/crt0_riscv64.o: crt0_riscv64.S | $(BUILD_DIR)
	$(CC_RV64) $(CFLAGS_RV64) -c $< -o $@

$(BUILD_DIR)/vexel_libc_min_riscv64.o: vexel_libc_min.c vexel_sys.h include/stdio.h include/stdlib.h include/string.h include/util.h | $(BUILD_DIR)
	$(CC_RV64) $(CFLAGS_RV64) -c $< -o $@

$(BUILD_DIR)/cmp_riscv64.o: cmp.c arg.h include/stdio.h include/stdlib.h include/string.h include/util.h | $(BUILD_DIR)
	$(CC_RV64) $(CFLAGS_RV64) -c $< -o $@

$(BUILD_DIR)/domain_runner_riscv64.o: domain_runner.c vexel_sys.h include/stdio.h include/stdlib.h | $(BUILD_DIR)
	$(CC_RV64) $(CFLAGS_RV64) -c $< -o $@

$(RV64_CMP): $(BUILD_DIR)/crt0_riscv64.o $(BUILD_DIR)/vexel_libc_min_riscv64.o $(BUILD_DIR)/cmp_riscv64.o linker_riscv64.ld
	$(LD_RV64) $(LDFLAGS_RV64) $(BUILD_DIR)/crt0_riscv64.o $(BUILD_DIR)/vexel_libc_min_riscv64.o $(BUILD_DIR)/cmp_riscv64.o -o $@
	chmod 0755 $@

$(RV64_DOM): $(BUILD_DIR)/crt0_riscv64.o $(BUILD_DIR)/vexel_libc_min_riscv64.o $(BUILD_DIR)/domain_runner_riscv64.o linker_riscv64.ld
	$(LD_RV64) $(LDFLAGS_RV64) $(BUILD_DIR)/crt0_riscv64.o $(BUILD_DIR)/vexel_libc_min_riscv64.o $(BUILD_DIR)/domain_runner_riscv64.o -o $@
	chmod 0755 $@

verify-static: all
	@bash test_dual_arch.sh --static-only

test: all
	@bash test_dual_arch.sh

clean:
	rm -rf $(BUILD_DIR)
