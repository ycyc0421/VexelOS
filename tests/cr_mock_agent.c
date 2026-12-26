/*
 * Static musl Mock Agent for VexelOS M1 CR_BROKER_FD=3 E2E verification.
 *
 * Compiled on-the-fly by container `musl-gcc -static -O2` (never committed as binary).
 * Uses ONLY standard Linux x86_64 syscalls and `getenv("CR_BROKER_FD")` (default 3),
 * strictly conforming to ContestReplay `broker-fd.ts` Zod strictObject schemas:
 *   - Inner frame: [u32_le json_len][utf8_json]
 *   - Request:  {"v":1,"kind":"req","req_id":"req-N","seq":S,"op":"...","params":{...}}
 *   - Event:    {"v":1,"kind":"evt","seq":S,"op":"diag.event","params":{"level":"info","tag":"mock-agent","message":"...","fields":{...}}}
 *   - Response: {"v":1,"kind":"res","req_id":"req-N","seq":R,"op":"...","ok":true,"result":{...}}
 */
#define _GNU_SOURCE
#include <errno.h>
#include <dirent.h>
#include <fcntl.h>
#include <sched.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

static int read_exact(int fd, void *buf, size_t n) {
    uint8_t *p = (uint8_t *)buf;
    size_t got = 0;
    while (got < n) {
        ssize_t r = read(fd, p + got, n - got);
        if (r < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        if (r == 0) return -1;
        got += (size_t)r;
    }
    return 0;
}

static int write_exact(int fd, const void *buf, size_t n) {
    const uint8_t *p = (const uint8_t *)buf;
    size_t sent = 0;
    while (sent < n) {
        ssize_t w = write(fd, p + sent, n - sent);
        if (w < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        if (w == 0) return -1;
        sent += (size_t)w;
    }
    return 0;
}

static int send_frame(int fd, const char *json, size_t len) {
    uint8_t hdr[4];
    uint32_t l32 = (uint32_t)len;
    hdr[0] = (uint8_t)(l32 & 0xFF);
    hdr[1] = (uint8_t)((l32 >> 8) & 0xFF);
    hdr[2] = (uint8_t)((l32 >> 16) & 0xFF);
    hdr[3] = (uint8_t)((l32 >> 24) & 0xFF);
    if (write_exact(fd, hdr, 4) != 0) return -1;
    if (write_exact(fd, json, len) != 0) return -1;
    return 0;
}

static char *recv_frame(int fd, size_t *out_len) {
    uint8_t hdr[4];
    if (read_exact(fd, hdr, 4) != 0) return NULL;
    uint32_t len = (uint32_t)hdr[0] | ((uint32_t)hdr[1] << 8) |
                   ((uint32_t)hdr[2] << 16) | ((uint32_t)hdr[3] << 24);
    if (len == 0 || len > 524288) return NULL;
    char *buf = (char *)malloc((size_t)len + 1);
    if (!buf) return NULL;
    if (read_exact(fd, buf, len) != 0) {
        free(buf);
        return NULL;
    }
    buf[len] = '\0';
    if (out_len) *out_len = len;
    return buf;
}

static int receive_ok(int fd, const char *expected_req_id, const char *expected_op,
                      char *status_params) {
    size_t rlen = 0;
    char *resp = recv_frame(fd, &rlen);
    if (!resp) {
        fprintf(stderr, "[mock-agent] EOF waiting for response to %s\n", expected_op);
        return -1;
    }
    int ok = (strstr(resp, "\"kind\":\"res\"") != NULL) &&
             (strstr(resp, "\"ok\":true") != NULL) &&
             (strstr(resp, expected_req_id) != NULL) &&
             (strstr(resp, expected_op) != NULL);
    // Echo the JSON string literal, including any escapes. The broker may
    // omit submission_id, in which case status accepts an empty object.
    if (ok && status_params) {
        const char *key = strstr(resp, "\"submission_id\":");
        if (key) {
            const char *start = key + strlen("\"submission_id\":");
            const char *end = start;
            if (*start == '"') {
                for (++end; *end && *end != '"'; ++end)
                    if (*end == '\\' && end[1]) ++end;
            }
            if (*end != '"' || end <= start + 1 || end - start > 385) {
                ok = 0;
            } else {
                snprintf(status_params, 416, "{\"submission_id\":%.*s}",
                         (int)(end - start + 1), start);
            }
        }
    }
    free(resp);
    if (!ok) {
        fprintf(stderr, "[mock-agent] unexpected response for %s\n", expected_op);
        return -1;
    }
    return 0;
}

static int expect_ok_response(int fd, const char *req_id, const char *op) {
    return receive_ok(fd, req_id, op, NULL);
}

static int run_mode_oom(int broker_fd) {
    const char *evt =
        "{\"v\":1,\"kind\":\"evt\",\"seq\":1,\"op\":\"diag.event\","
        "\"params\":{\"level\":\"info\",\"tag\":\"mock-agent\","
        "\"message\":\"starting_oom_probe\",\"fields\":{\"mode\":\"oom\"}}}";
    (void)send_frame(broker_fd, evt, strlen(evt));
    printf("MOCK_OOM_START\n");
    fflush(stdout);

    /* Allocate and dirty 64 KiB chunks until hard quota OOM triggers */
    for (int i = 0; i < 4096; i++) {
        void *p = mmap(NULL, 65536, PROT_READ | PROT_WRITE,
                       MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (p == MAP_FAILED) {
            fprintf(stderr, "[mock-agent] mmap failed ENOMEM at iter %d\n", i);
            fflush(stderr);
            return 137;
        }
        volatile uint8_t *b = (volatile uint8_t *)p;
        for (size_t off = 0; off < 65536; off += 4096) {
            b[off] = (uint8_t)(i ^ (int)(off >> 12));
        }
    }
    return 0;
}

static int run_mode_hang_with_child(int broker_fd) {
    char pbuf[256];
    memset(pbuf, 0, sizeof(pbuf));
    int pfd = open("/inputs/problem.txt", O_RDONLY);
    if (pfd >= 0) {
        ssize_t n = read(pfd, pbuf, sizeof(pbuf) - 1);
        if (n > 0) pbuf[n] = '\0';
        close(pfd);
    }
    printf("HANG_PROBLEM=%s\n", pbuf);
    fflush(stdout);

    pid_t cpid = fork();
    if (cpid < 0) {
        fprintf(stderr, "[mock-agent] fork failed errno=%d\n", errno);
        return 20;
    }
    if (cpid == 0) {
        /* Grandchild stays alive in domain until SESSION_CANCEL reaps process tree */
        for (;;) {
            sched_yield();
        }
    }

    const char *req1 =
        "{\"v\":1,\"kind\":\"req\",\"req_id\":\"req-1\",\"seq\":1,\"op\":\"session.init\","
        "\"params\":{\"agent_name\":\"cr-mock-agent\",\"agent_version\":\"1.0.0\"}}";
    if (send_frame(broker_fd, req1, strlen(req1)) != 0) return 21;
    if (expect_ok_response(broker_fd, "\"req-1\"", "\"session.init\"") != 0) return 22;

    char evt[256];
    int elen = snprintf(
        evt, sizeof(evt),
        "{\"v\":1,\"kind\":\"evt\",\"seq\":2,\"op\":\"diag.event\","
        "\"params\":{\"level\":\"info\",\"tag\":\"mock-agent\","
        "\"message\":\"hanging_with_child\",\"fields\":{\"child_pid\":%d}}}",
        (int)cpid);
    if (elen < 0 || (size_t)elen >= sizeof(evt)) return 24;
    if (send_frame(broker_fd, evt, (size_t)elen) != 0) return 23;

    /* Block indefinitely waiting for host SESSION_CANCEL */
    for (;;) {
        sched_yield();
    }
}

static int run_mode_bad_ipc(int broker_fd) {
    /* Intentionally send an invalid inner frame length (> 524288) to verify per-session isolation */
    uint8_t bad_hdr[4] = {0xFF, 0xFF, 0xFF, 0x7F};
    if (write_exact(broker_fd, bad_hdr, 4) != 0) return 50;
    for (;;) {
        sched_yield();
    }
    return 0;
}

static int run_mode_orphan_stdout(int broker_fd) {
    (void)broker_fd;
    pid_t cpid = fork();
    if (cpid < 0) return 60;
    if (cpid == 0) {
        /* Orphan holds stdout (FD 1) open indefinitely until domain close reaps it */
        for (;;) {
            sched_yield();
        }
    }
    printf("ORPHAN_STDOUT_PARENT_EXIT=1\n");
    fflush(stdout);
    return 0;
}

static int run_mode_contest(int broker_fd, const char *problem_id, size_t large_submit_bytes) {
    /* 1. Verify read-only /inputs/problem.txt */
    char pbuf[512];
    memset(pbuf, 0, sizeof(pbuf));
    int pfd = open("/inputs/problem.txt", O_RDONLY);
    if (pfd < 0) {
        fprintf(stderr, "[mock-agent] open /inputs/problem.txt failed errno=%d\n", errno);
        return 10;
    }
    ssize_t pn = read(pfd, pbuf, sizeof(pbuf) - 1);
    close(pfd);
    if (pn <= 0) {
        fprintf(stderr, "[mock-agent] read /inputs/problem.txt empty\n");
        return 11;
    }
    pbuf[pn] = '\0';

    /* E2E-2 keeps the other session live until this agent sends session.init. */
    int probe = open("/inputs/foreign.pid", O_RDONLY);
    if (probe >= 0) {
        char pid[16] = {0}, path[64];
        ssize_t len = read(probe, pid, sizeof pid - 1);
        close(probe);
        if (len <= 0 || strspn(pid, "0123456789") != (size_t)len) return 43;
        snprintf(path, sizeof path, "/proc/%s/cmdline", pid);
        if (open(path, O_RDONLY) != -1 || errno != ENOENT) return 44;
        DIR *dir = opendir("/proc");
        if (!dir) return 45;
        int found_self = 0;
        for (struct dirent *entry; (entry = readdir(dir)); ) {
            if (!strcmp(entry->d_name, pid)) return 46;
            if (atoi(entry->d_name) == getpid()) found_self = 1;
        }
        closedir(dir);
        if (!found_self) return 47;
        puts("PROC_ISOLATED=1");
    }

    /* Optional full byte-by-byte verification of large chunked input file if present */
    size_t large_in_size = 0;
    int large_in_verified = 0;
    struct stat st;
    if (stat("/inputs/large_input.bin", &st) == 0) {
        large_in_size = (size_t)st.st_size;
        int lfd = open("/inputs/large_input.bin", O_RDONLY);
        if (lfd < 0) {
            fprintf(stderr, "[mock-agent] open /inputs/large_input.bin failed errno=%d\n", errno);
            return 16;
        }
        uint8_t lbuf[4096];
        size_t offset = 0;
        int match = 1;
        while (offset < large_in_size) {
            size_t want = large_in_size - offset;
            if (want > sizeof(lbuf)) want = sizeof(lbuf);
            ssize_t r = read(lfd, lbuf, want);
            if (r <= 0) {
                match = 0;
                break;
            }
            for (ssize_t bi = 0; bi < r; bi++) {
                uint8_t expected = (uint8_t)(((offset + (size_t)bi) * 31u + 7u) & 0xFFu);
                if (lbuf[bi] != expected) {
                    match = 0;
                    break;
                }
            }
            if (!match) break;
            offset += (size_t)r;
        }
        close(lfd);
        if (!match || offset != large_in_size) {
            fprintf(stderr, "[mock-agent] /inputs/large_input.bin byte mismatch at off=%zu\n", offset);
            return 17;
        }
        large_in_verified = 1;
    }

    /* 2. Verify /inputs is strictly read-only (-EROFS) */
    errno = 0;
    int tfd = open("/inputs/tamper", O_CREAT | O_WRONLY | O_TRUNC, 0644);
    if (tfd >= 0 || errno != EROFS) {
        fprintf(stderr, "[mock-agent] expected EROFS on /inputs/tamper got fd=%d errno=%d\n",
                tfd, errno);
        if (tfd >= 0) close(tfd);
        return 12;
    }

    /* 3. Verify out-of-sandbox /mnt/ext4 access is denied (increments sec_denies) */
    errno = 0;
    int efd = open("/mnt/ext4", O_RDONLY);
    if (efd >= 0 || errno != EACCES) {
        fprintf(stderr, "[mock-agent] expected EACCES on /mnt/ext4 got fd=%d errno=%d\n",
                efd, errno);
        if (efd >= 0) close(efd);
        return 13;
    }

    /* 4. Write solution file inside /workspace (RW /wt overlay) */
    int wfd = open("/workspace/solution.cpp", O_CREAT | O_WRONLY | O_TRUNC, 0644);
    if (wfd < 0) {
        fprintf(stderr, "[mock-agent] open /workspace/solution.cpp failed errno=%d\n", errno);
        return 14;
    }
    const char *sol = "#include <iostream>\nint main(){std::cout<<42<<'\\n';return 0;}\n";
    if (write_exact(wfd, sol, strlen(sol)) != 0) {
        close(wfd);
        return 15;
    }
    close(wfd);

    /* Emit distinct stdout & stderr lines for 0x0210 / 0x0211 separation assertions */
    printf("CONTEST_STDOUT_TAG=%s\n", pbuf);
    fflush(stdout);
    fprintf(stderr, "CONTEST_STDERR_TAG=%s\n", problem_id);
    fflush(stderr);

    /* 5. Strict 6-message broker-fd.ts protocol sequence (1-based guest seq = 1..6) */
    const char *req1 =
        "{\"v\":1,\"kind\":\"req\",\"req_id\":\"req-1\",\"seq\":1,\"op\":\"session.init\","
        "\"params\":{\"agent_name\":\"cr-mock-agent\",\"agent_version\":\"1.0.0\"}}";
    if (send_frame(broker_fd, req1, strlen(req1)) != 0) return 31;
    if (expect_ok_response(broker_fd, "\"req-1\"", "\"session.init\"") != 0) return 32;

    char evt2[512];
    int elen = snprintf(
        evt2, sizeof(evt2),
        "{\"v\":1,\"kind\":\"evt\",\"seq\":2,\"op\":\"diag.event\","
        "\"params\":{\"level\":\"info\",\"tag\":\"mock-agent\","
        "\"message\":\"inputs_verified\",\"fields\":{\"problem_bytes\":%ld,\"large_input_bytes\":%zu,\"large_input_verified\":%s}}}",
        (long)pn, large_in_size, large_in_verified ? "true" : "false");
    if (elen < 0 || (size_t)elen >= sizeof(evt2)) return 33;
    if (send_frame(broker_fd, evt2, (size_t)elen) != 0) return 33;

    const char *req3 =
        "{\"v\":1,\"kind\":\"req\",\"req_id\":\"req-2\",\"seq\":3,\"op\":\"model.infer\","
        "\"params\":{\"messages\":[{\"role\":\"user\",\"content\":\"solve offline contest\"}],\"max_output_tokens\":128}}";
    if (send_frame(broker_fd, req3, strlen(req3)) != 0) return 34;
    if (expect_ok_response(broker_fd, "\"req-2\"", "\"model.infer\"") != 0) return 35;

    /* seq=4: judge.submit (strictObject code submission; optionally padded to ~100 KiB for COM2 chunking) */
    size_t src_len = large_submit_bytes > 64 ? large_submit_bytes : 48;
    if (src_len > 200000) src_len = 200000;
    char *sub_buf = (char *)malloc(src_len + 512);
    if (!sub_buf) return 36;
    int prefix_n = snprintf(
        sub_buf, 256,
        "{\"v\":1,\"kind\":\"req\",\"req_id\":\"req-3\",\"seq\":4,\"op\":\"judge.submit\","
        "\"params\":{\"idempotency_key\":\"sub-1\",\"problem_id\":\"%s\",\"language\":\"cpp\",\"source\":\"",
        problem_id);
    if (prefix_n < 0 || prefix_n >= 256) {
        free(sub_buf);
        return 36;
    }
    const char *code_hdr = "int main(){return 0;} // ";
    size_t hdr_len = strlen(code_hdr);
    memcpy(sub_buf + prefix_n, code_hdr, hdr_len);
    size_t pos = (size_t)prefix_n + hdr_len;
    for (size_t i = hdr_len; i < src_len; i++) {
        sub_buf[pos++] = (char)('A' + (i % 26));
    }
    const char *suffix = "\"}}";
    memcpy(sub_buf + pos, suffix, strlen(suffix));
    pos += strlen(suffix);
    sub_buf[pos] = '\0';
    int sub_rc = send_frame(broker_fd, sub_buf, pos);
    free(sub_buf);
    if (sub_rc != 0) return 37;
    char status_params[416] = "{}";
    if (receive_ok(broker_fd, "\"req-3\"", "\"judge.submit\"", status_params) != 0) return 38;

    char req5[544];
    snprintf(req5, sizeof req5,
        "{\"v\":1,\"kind\":\"req\",\"req_id\":\"req-4\",\"seq\":5,\"op\":\"judge.status\","
        "\"params\":%s}", status_params);
    if (send_frame(broker_fd, req5, strlen(req5)) != 0) return 39;
    if (expect_ok_response(broker_fd, "\"req-4\"", "\"judge.status\"") != 0) return 40;

    const char *req6 =
        "{\"v\":1,\"kind\":\"req\",\"req_id\":\"req-5\",\"seq\":6,\"op\":\"contest.finish\","
        "\"params\":{}}";
    if (send_frame(broker_fd, req6, strlen(req6)) != 0) return 41;
    if (expect_ok_response(broker_fd, "\"req-5\"", "\"contest.finish\"") != 0) return 42;

    printf("CONTEST_DONE=1\n");
    fflush(stdout);
    return 0;
}

static int run_workspace_exec(void) {
    const char *path = "/workspace/run_test";
    int src = open("/inputs/agent.elf", O_RDONLY);
    int dst = open(path, O_WRONLY | O_CREAT | O_EXCL, 0644);
    if (src < 0 || dst < 0) return 70;
    char buf[4096];
    ssize_t n;
    while ((n = read(src, buf, sizeof buf)) > 0) {
        if (write_exact(dst, buf, (size_t)n)) return 71;
    }
    if (n < 0 || close(src) || close(dst) || chmod(path, 0755)) return 72;
    execl(path, path, "--mode", "workspace-ran", (char *)NULL);
    return errno == EACCES && unlink(path) == 0 ? EACCES : 73;
}

int main(int argc, char **argv) {
    const char *mode = "contest";
    const char *problem_id = "A";
    size_t large_submit_bytes = 0;

    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--mode") == 0 && i + 1 < argc) {
            mode = argv[++i];
        } else if (strcmp(argv[i], "--problem-id") == 0 && i + 1 < argc) {
            problem_id = argv[++i];
        } else if (strcmp(argv[i], "--large-submit") == 0 && i + 1 < argc) {
            large_submit_bytes = (size_t)strtoul(argv[++i], NULL, 10);
        }
    }

    const char *env_fd = getenv("CR_BROKER_FD");
    if (!env_fd || strcmp(env_fd, "3") != 0) {
        fprintf(stderr, "[mock-agent] CR_BROKER_FD must be set to \"3\", got %s\n",
                env_fd ? env_fd : "(null)");
        return 9;
    }
    int broker_fd = 3;

    if (strcmp(mode, "workspace-exec") == 0) return run_workspace_exec();
    if (strcmp(mode, "workspace-ran") == 0) return unlink("/workspace/run_test") ? 74 : 0;
    if (strcmp(mode, "oom") == 0) {
        return run_mode_oom(broker_fd);
    }
    if (strcmp(mode, "hang-with-child") == 0) {
        return run_mode_hang_with_child(broker_fd);
    }
    if (strcmp(mode, "bad-ipc") == 0) {
        return run_mode_bad_ipc(broker_fd);
    }
    if (strcmp(mode, "orphan-stdout") == 0) {
        return run_mode_orphan_stdout(broker_fd);
    }
    return run_mode_contest(broker_fd, problem_id, large_submit_bytes);
}
