#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/auxv.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

#define RUN "/workspace/run_test"
#define MIB (1024 * 1024)

static int check_maps(void) {
    const size_t len = 3 * MIB;
    int fd = open("/usr/lib/m3.dat", O_RDONLY);
    if (fd < 0) return 20;
    for (int i = 0; i < 2; i++) {
        char *map = mmap(NULL, len, PROT_READ | PROT_WRITE, MAP_PRIVATE, fd, 0);
        if (map == MAP_FAILED || map[len - 1] != 'Z') return 21;
        map[len - 1] = 'X';
        if (mmap(NULL, len, PROT_READ, MAP_PRIVATE, fd, 0) != MAP_FAILED
            || errno != ENOMEM || map[len - 1] != 'X') return 22;
        if (munmap(map, len)) return 23;
    }
    return close(fd);
}

static int copy_self(void) {
    char buf[4096];
    int in = open("/usr/bin/m3_workspace", O_RDONLY);
    int out = open(RUN, O_CREAT | O_EXCL | O_WRONLY, 0644);
    if (in < 0 || out < 0) return 30;
    ssize_t n;
    while ((n = read(in, buf, sizeof buf)) > 0) {
        if (write(out, buf, n) != n) return 31;
    }
    if (n < 0 || close(in) || close(out)) return 32;
    return 0;
}

int main(int argc, char **argv) {
    if (argc != 2) return 1;
    if (!strcmp(argv[1], "ran")) {
        const char *execfn = (const char *)getauxval(AT_EXECFN);
        struct stat st;
        if (!execfn || strcmp(execfn, RUN) || stat("/proc/self/exe", &st)
            || !(st.st_mode & 0111) || unlink(RUN)) return 2;
        puts("allow");
        return 0;
    }
    if (!strcmp(argv[1], "large")) {
        volatile char *mem = mmap(NULL, 20 * MIB, PROT_READ | PROT_WRITE,
                                  MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (mem == MAP_FAILED) return 3;
        for (int i = 0; i < 20 * MIB; i += 4096) mem[i] = 1;
        if (munmap((void *)mem, 20 * MIB)) return 4;
        puts("large");
        return 0;
    }
    struct stat st;
    if (stat("/usr/include/m3.h", &st) || stat("/usr/libexec", &st)) return 5;
    if (open("/usr/include/m3.h", O_WRONLY) >= 0 || errno != EROFS) return 6;
    if (open("/usr/lib/../../workspace/escape", O_CREAT | O_WRONLY, 0755) >= 0
        || errno != EACCES) return 7;
    int rc = check_maps();
    if (rc) return rc;
    rc = copy_self();
    if (rc) return rc;
    if (execl(RUN, "run_test", "ran", (char *)NULL) != -1 || errno != EACCES) return 8;
    if (chmod(RUN, 0755)) return 9;
    if (execl("/tmp/../workspace/run_test", "run_test", "ran", (char *)NULL) != -1
        || errno != EACCES) return 10;
    execl(RUN, "run_test", "ran", (char *)NULL);
    if (strcmp(argv[1], "deny") || errno != EACCES || unlink(RUN)) return 11;
    puts("deny");
    return 0;
}
