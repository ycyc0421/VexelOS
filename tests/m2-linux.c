#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <pthread.h>
#include <sched.h>
#include <stdatomic.h>
#include <ucontext.h>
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

static volatile sig_atomic_t hits, children, fpe, child_pid, child_code;

static void handler(int sig, siginfo_t *info, void *context) {
    if (sig == SIGFPE && info->si_code == FPE_INTDIV) {
        ((ucontext_t *)context)->uc_mcontext.gregs[REG_RIP] += 2;
        fpe++;
    } else if (sig == SIGCHLD) {
        child_pid = info->si_pid;
        child_code = info->si_status;
        children++;
    } else if (sig == SIGUSR1) {
        hits++;
    }
    __asm__ volatile("pxor %%xmm13, %%xmm13" ::: "xmm13");
    _mm_setcsr(0x5f80);
}

static volatile sig_atomic_t nested;

static void queue_masked(int sig) {
    if (sig == SIGUSR2 && kill(getpid(), SIGUSR1) == 0 && hits == 1)
        nested = 1;
    _mm_setcsr(0x7f80);
}

static void divide_zero(void) {
    __asm__ volatile("xor %%edx,%%edx; xor %%ecx,%%ecx; divl %%ecx"
                     ::: "eax", "ecx", "edx", "cc");
}

static void signals(void) {
    pid_t parent = getpid();
    for (int invalid = -1; invalid <= 0; invalid++) {
        CHECK(syscall(SYS_tkill, invalid, 0) == -1 && errno == EINVAL);
        CHECK(syscall(SYS_tgkill, parent, invalid, 0) == -1 && errno == EINVAL);
        CHECK(syscall(SYS_tgkill, invalid, parent, 0) == -1 && errno == EINVAL);
    }
    CHECK(syscall(SYS_tkill, parent, 0) == 0);
    CHECK(kill(getppid(), 0) == -1 && errno == ESRCH);
    pid_t child = fork();
    CHECK(child >= 0);
    if (!child) {
        divide_zero();
        _exit(2);
    }
    int status = reap(child);
    CHECK(WIFSIGNALED(status) && WTERMSIG(status) == SIGFPE);
    struct sigaction sa = {.sa_sigaction = handler, .sa_flags = SA_SIGINFO};
    CHECK(!sigaction(SIGFPE, &sa, NULL));
    CHECK(!sigaction(SIGUSR1, &sa, NULL));
    _mm_setcsr(0x3f80);
    long xmm;
    __asm__ volatile("movq %0, %%xmm13" :: "r"(35791L) : "xmm13");
    divide_zero();
    __asm__ volatile("movq %%xmm13, %0" : "=r"(xmm));
    CHECK(xmm == 35791);
    CHECK(fpe == 1 && _mm_getcsr() == 0x3f80);
    sigset_t set;
    sigemptyset(&set);
    sigaddset(&set, SIGUSR1);
    CHECK(!sigprocmask(SIG_BLOCK, &set, NULL));
    CHECK(!kill(parent, SIGUSR1) && !hits);
    CHECK(!sigprocmask(SIG_UNBLOCK, &set, NULL));
    CHECK(hits == 1 && _mm_getcsr() == 0x3f80);

    // SIGUSR1 stays pending until SIGUSR2 returns. Check before any syscall
    // can trigger a second user-return path.
    struct sigaction outer = {.sa_handler = queue_masked, .sa_mask = set};
    CHECK(!sigaction(SIGUSR2, &outer, NULL));
    CHECK(syscall(SYS_tgkill, parent, parent, SIGUSR2) == 0);
    CHECK(nested == 1 && hits == 2 && _mm_getcsr() == 0x3f80);

    int p[2];
    char byte;
    CHECK(!pipe(p) && !sigaction(SIGCHLD, &sa, NULL));
    child = fork();
    CHECK(child >= 0);
    if (!child) {
        CHECK(getpgrp() == getpgid(parent));
        CHECK(!setpgid(0, 0) && getpgrp() == getpid());
        CHECK(write(p[1], "G", 1) == 1);
        sleep(5);
        _exit(1);
    }
    CHECK(read(p[0], &byte, 1) == 1 && getpgid(child) == child);
    CHECK(!kill(-child, SIGTERM));
    status = reap(child);
    CHECK(WIFSIGNALED(status) && WTERMSIG(status) == SIGTERM && children == 1);
    CHECK(child_pid == child && child_code == SIGTERM);
    CHECK(signal(SIGCHLD, SIG_DFL) != SIG_ERR);
    for (int mode = 0; mode < 4; mode++) {
        if (mode == 3) {
            sa.sa_flags |= SA_RESTART;
            CHECK(!sigaction(SIGUSR1, &sa, NULL));
        }
        child = fork();
        CHECK(child >= 0);
        if (!child) {
            usleep(50000);
            CHECK(!kill(parent, SIGUSR1));
            usleep(50000);
            if (mode == 3) CHECK(write(p[1], "R", 1) == 1);
            _exit(0);
        }
        if (mode == 0) CHECK(read(p[0], &byte, 1) == -1 && errno == EINTR);
        if (mode == 1) CHECK(waitpid(child, &status, 0) == -1 && errno == EINTR);
        if (mode == 2) {
            struct timespec delay = {2, 0}, rem;
            CHECK(nanosleep(&delay, &rem) == -1 && errno == EINTR && rem.tv_sec > 0);
        }
        if (mode == 3) CHECK(read(p[0], &byte, 1) == 1 && byte == 'R');
        CHECK(reap(child) == 0 && hits == mode + 3);
    }
    close(p[0]);
    close(p[1]);
}

static pthread_mutex_t mutex = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t cond = PTHREAD_COND_INITIALIZER;
static _Thread_local int local;
static int ready, count;
static atomic_int gate;
struct worker {
    int step;
    long tid;
    unsigned cpus;
    pid_t pid;
};

static void *run(void *arg) {
    struct worker *w = arg;
    CHECK(local == 0);
    local = w->step;
    w->tid = syscall(SYS_gettid);
    w->pid = getpid();
    CHECK(!pthread_mutex_lock(&mutex));
    ready++;
    CHECK(!pthread_cond_broadcast(&cond));
    while (ready < 2) CHECK(!pthread_cond_wait(&cond, &mutex));
    CHECK(!pthread_mutex_unlock(&mutex));
    w->cpus = stress(local);
    for (int i = 0; i < 1000; i++) {
        CHECK(!pthread_mutex_lock(&mutex));
        count++;
        CHECK(!pthread_mutex_unlock(&mutex));
    }
    CHECK(local == w->step);
    CHECK(syscall(SYS_futex, &gate, 9 | 128, 0, NULL, NULL, local) == 0);
    return arg;
}

static atomic_int child_tid;
static int observed_tid;
static _Alignas(16) char child_stack[16384];

static int child_entry(void *arg) {
    (void)arg;
    observed_tid = atomic_load(&child_tid);
    syscall(SYS_exit, 0);
    __builtin_unreachable();
}

static void threads(int smp) {
    int flags = CLONE_VM | CLONE_FILES | CLONE_SIGHAND | CLONE_THREAD |
                CLONE_PARENT_SETTID | CLONE_CHILD_SETTID | CLONE_CHILD_CLEARTID;
    int parent_tid = -1;
    void *top = child_stack + sizeof child_stack;
    CHECK(clone(child_entry, top, flags, NULL, &parent_tid, NULL, (int *)4) == -1);
    CHECK(errno == EFAULT && parent_tid == -1);
    int tid = clone(child_entry, top, flags, NULL, &parent_tid, NULL, &child_tid);
    CHECK(tid > 0 && tid == parent_tid);
    while (atomic_load(&child_tid))
        CHECK(!syscall(SYS_futex, &child_tid, 0, tid, NULL) || errno == EAGAIN);
    CHECK(observed_tid == tid);

    struct timespec short_wait = {0, 10000000};
    CHECK(syscall(SYS_futex, &gate, 128, 1, NULL) == -1 && errno == EAGAIN);
    CHECK(syscall(SYS_futex, &gate, 128, 0, &short_wait) == -1 && errno == ETIMEDOUT);
    pthread_t ids[2];
    struct worker w[2] = {{.step = 1}, {.step = 2}};
    local = 42;
    for (int i = 0; i < 2; i++)
        CHECK(!pthread_create(&ids[i], NULL, run, &w[i]));
    for (int i = 0; i < 2; i++) {
        long woke;
        do {
            woke = syscall(SYS_futex, &gate, 10 | 128, 2, NULL, NULL, i + 1);
            if (!woke) usleep(10000);
        } while (!woke);
        CHECK(woke == 1);
        void *result;
        CHECK(!pthread_join(ids[i], &result) && result == &w[i]);
        CHECK(w[i].pid == getpid() && w[i].tid != getpid());
    }
    CHECK(local == 42 && count == 2000 && w[0].tid != w[1].tid);
    CHECK(!smp || __builtin_popcount(w[0].cpus | w[1].cpus) >= 2);
}

static void *park(void *unused) {
    (void)unused;
    CHECK(write(1, "parked", 6) == 6);
    for (;;) syscall(SYS_futex, &gate, 128, 0, NULL);
    return NULL;
}

int main(int argc, char **argv) {
    CHECK(argc == 2 && _mm_getcsr() == 0x1f80);
    if (!strcmp(argv[1], "cancel")) {
        pthread_t id;
        CHECK(!pthread_create(&id, NULL, park, NULL));
        for (;;) sleep(60);
    }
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
    CHECK(fcntl(0, F_SETFL, 0) == 0);
    signals();
    threads(!strcmp(argv[1], "smp"));
    puts("m2-ok");
    return 0;
}
