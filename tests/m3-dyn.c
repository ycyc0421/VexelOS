#define _GNU_SOURCE
#include <dlfcn.h>
#include <elf.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdio.h>
#include <string.h>
#include <sys/auxv.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>

extern int vexel_global;
extern int vexel_next(void);
extern int vexel_sum(int);

static void *worker(void *arg) {
    return vexel_next() == 8 && vexel_sum(2) == 42 ? arg : NULL;
}

int main(int argc, char **argv) {
    const char *path = argc == 1 ? "/usr/bin/m3_pie" : "/usr/bin/m3_exec";
    const char *execfn = (const char *)getauxval(AT_EXECFN);
    if (!execfn || strcmp(execfn, path) || !getauxval(AT_BASE) || !getauxval(AT_ENTRY)
        || !getauxval(AT_PHDR) || !getauxval(AT_PHNUM) || !getauxval(AT_RANDOM)
        || getauxval(AT_PHENT) != sizeof(Elf64_Phdr) || getauxval(AT_PAGESZ) != 4096)
        return 10;
    char exe[64];
    struct stat st;
    struct rlimit limit;
    if (readlinkat(AT_FDCWD, "/proc/self/exe", exe, sizeof exe) != (ssize_t)strlen(path)
        || memcmp(exe, path, strlen(path))
        || fstatat(AT_FDCWD, "/lib/libvexeltest.so", &st, 0) || !S_ISREG(st.st_mode)
        || syscall(SYS_prlimit64, 0, RLIMIT_STACK, NULL, &limit) || !limit.rlim_cur)
        return 16;
    if (vexel_global != 31 || vexel_next() != 8) return 11;
    vexel_global = 40;
    void *lib = dlopen("libvexeltest.so", RTLD_NOW);
    if (!lib) return 12;
    int (*sum)(int) = dlsym(lib, "vexel_sum");
    if (!sum || sum(3) != 43 || dlclose(lib)) return 13;
    pthread_t thread;
    void *result;
    if (pthread_create(&thread, NULL, worker, argv) || pthread_join(thread, &result)
        || result != argv || vexel_next() != 9) return 14;
    if (argc == 1) {
        execl("/usr/bin/m3_exec", "alias", "again", (char *)NULL);
        perror("execve m3_exec");
        return 15;
    }
    puts("m3-ok");
    return 0;
}
