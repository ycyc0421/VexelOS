#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>
#include <xmmintrin.h>

#define CHECK(expr) do { if (!(expr)) { \
    dprintf(2, "m2 line %d: %s errno=%d\n", __LINE__, #expr, errno); \
    _exit(1); \
} } while (0)

// Keep the accumulator live across both timer interrupts and raw sched_yield.
// Sample the QEMU APIC ID in the same loop without libc clobbering XMMs.
static unsigned stress(int step) {
    unsigned mask = 0;
    double result, x87;
    const double increment = step;
    unsigned csr = step == 1 ? 0x3f80 : 0x5f80;
    _mm_setcsr(csr);
    __asm__ volatile(
        "fldz\n"
        "pxor %%xmm15, %%xmm15\n"
        "cvtsi2sd %[step], %%xmm14\n"
        "mov $256, %%esi\n"
        "1: mov $65536, %%edi\n"
        "2: addsd %%xmm14, %%xmm15; dec %%edi; jnz 2b\n"
        "faddl %[increment]\n"
        "mov $1, %%eax; cpuid; shr $24, %%ebx; bts %%ebx, %[mask]\n"
        "mov $24, %%eax; syscall; dec %%esi; jnz 1b\n"
        "fstpl %[x87]\n"
        "movsd %%xmm15, %[out]"
        : [mask] "+&r"(mask), [out] "=m"(result), [x87] "=m"(x87)
        : [step] "r"(step), [increment] "m"(increment)
        : "rax","rbx","rcx","rdx","rsi","rdi","r11","st","xmm14","xmm15","cc","memory");
    CHECK(x87 == 256.0 * step);
    CHECK(result == 16777216.0 * step && _mm_getcsr() == csr);
    return mask;
}

static int reap(pid_t pid) {
    int status = 0;
    CHECK(syscall(SYS_wait4, pid, &status, 0, NULL) == pid);
    return status;
}

int main(int argc, char **argv) {
    CHECK(argc == 2 && _mm_getcsr() == 0x1f80);
    if (!strcmp(argv[1], "reader")) {
        char byte;
        CHECK(read(21, &byte, 1) == 1 && byte == 'R');
        return 0;
    }
    if (!strcmp(argv[1], "exec")) {
        CHECK(fcntl(20, F_GETFD) == -1 && errno == EBADF);
        CHECK(fcntl(21, F_GETFD) == 0);
        return 42;
    }

    int p[2];
    CHECK(syscall(SYS_pipe, p) == 0);
    _mm_setcsr(0x7f80);
    long pid, inherited;
    __asm__ volatile("movq %2, %%xmm13; syscall; movq %%xmm13, %1"
        : "=a"(pid), "=r"(inherited) : "r"(123456789L), "0"(SYS_fork)
        : "rcx","r11","xmm13","memory");
    CHECK(pid >= 0 && inherited == 123456789 && _mm_getcsr() == 0x7f80);
    if (!pid) {
        close(p[0]);
        unsigned mask = stress(2);
        CHECK(write(p[1], &mask, sizeof mask) == sizeof mask);
        char *args[] = {"m2_linux", "exec", NULL};
        CHECK(execve("/mnt/ext4/escape", args, NULL) == -1 && errno == EACCES);
        CHECK(dup3(p[1], 20, O_CLOEXEC) == 20);
        CHECK(dup2(20, 21) == 21);
        CHECK(dup2(20, 20) == 20 && fcntl(20, F_GETFD) == FD_CLOEXEC);
        CHECK(dup3(20, 20, 0) == -1 && errno == EINVAL);
        execve("/usr/bin/m2_linux", args, NULL);
        CHECK(0);
    }
    close(p[1]);
    unsigned mask = stress(1), other;
    CHECK(read(p[0], &other, sizeof other) == sizeof other);
    CHECK(strcmp(argv[1], "smp") || __builtin_popcount(mask | other) >= 2);
    CHECK(reap(pid) == (42 << 8));
    CHECK(read(p[0], &other, 1) == 0);
    close(p[0]);

    CHECK(pipe2(p, O_CLOEXEC | O_NONBLOCK) == 0);
    int fd = dup(p[0]);
    CHECK(fd >= 0 && fcntl(fd, F_GETFD) == 0);
    CHECK(fcntl(p[0], F_GETFD) == FD_CLOEXEC);
    CHECK(read(fd, &other, 1) == -1 && errno == EAGAIN);
    static char block[4096];
    CHECK(write(p[1], block, sizeof block) == sizeof block);
    CHECK(write(p[1], block, 1) == 1);
    CHECK(write(p[1], block, sizeof block) == -1 && errno == EAGAIN);
    CHECK(fcntl(fd, F_SETFL, 0) == 0 && fcntl(p[0], F_GETFL) == O_RDONLY);
    CHECK(fcntl(p[1], F_GETFL) == (O_WRONLY | O_NONBLOCK));
    CHECK(fcntl(fd, F_DUPFD_CLOEXEC, 30) == 30 && fcntl(30, F_GETFD) == FD_CLOEXEC);
    CHECK(fcntl(30, F_SETFD, 0) == 0 && fcntl(30, F_GETFD) == 0);
    CHECK(fcntl(p[1], F_SETFL, 0) == 0);
    CHECK(close(p[1]) == 0);
    int count = 0;
    ssize_t n;
    while ((n = read(fd, block, sizeof block)) > 0) count += n;
    CHECK(n == 0 && count == 4097);

    pid = vfork();
    if (!pid) _exit(-1);
    CHECK(pid > 0);
    int status;
    CHECK(waitpid(pid, &status, WNOHANG) == pid && WIFEXITED(status) && WEXITSTATUS(status) == 255);
    // A successful vfork exec must release the parent before child exit.
    CHECK(pipe(p) == 0);
    CHECK(dup2(p[0], 21) == 21);
    CHECK(fcntl(p[1], F_SETFD, FD_CLOEXEC) == 0);
    pid = vfork();
    if (!pid) {
        char *args[] = {"m2_linux", "reader", NULL};
        execve("/usr/bin/m2_linux", args, NULL);
        _exit(3);
    }
    CHECK(pid > 0 && waitpid(pid, &status, WNOHANG) == 0);
    CHECK(write(p[1], "R", 1) == 1);
    CHECK(reap(pid) == 0);

    pid = fork();
    CHECK(pid >= 0);
    if (!pid) {
        kill(getpid(), SIGTERM);
        _exit(2);
    }
    CHECK(syscall(SYS_wait4, pid, (void *)1, 0, NULL) == -1 && errno == EFAULT);
    status = reap(pid);
    CHECK(WIFSIGNALED(status) && WTERMSIG(status) == SIGTERM);
    puts("m2-ok");
    return 0;
}
