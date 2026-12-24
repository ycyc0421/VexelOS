/* Minimal honest freestanding C runtime shim for VexelOS Ring 3 / U-mode.
 * - Pure integer, zero floating-point/SIMD, zero malloc, zero fake stubs.
 * - Wraps only real VexelOS native syscalls: SYS_OPEN, SYS_READ, SYS_WRITE,
 *   SYS_CLOSE, SYS_EXIT.
 */
#include <stdarg.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <util.h>

#include "vexel_sys.h"

#define VEXEL_IO_BUFSZ 4096U
#define VEXEL_OPEN_MAX 4U

struct vexel_file {
    int            fd;
    int            is_write;
    int            err;
    int            eof;
    int            in_use;
    size_t         pos;
    size_t         len;
    unsigned char *buf;
};

static unsigned char io_bufs[3U + VEXEL_OPEN_MAX][VEXEL_IO_BUFSZ];

static struct vexel_file stdio_files[3] = {
    { 0, 0, 0, 0, 1, 0, 0, io_bufs[0] }, /* stdin  */
    { 1, 1, 0, 0, 1, 0, 0, io_bufs[1] }, /* stdout */
    { 2, 1, 0, 0, 1, 0, 0, io_bufs[2] }, /* stderr */
};
static struct vexel_file open_files[VEXEL_OPEN_MAX];

FILE *const stdin  = &stdio_files[0];
FILE *const stdout = &stdio_files[1];
FILE *const stderr = &stdio_files[2];

int   errno = 0;
char *argv0 = NULL;

size_t strlen(const char *s) {
    size_t n = 0;
    while (s[n] != '\0')
        n++;
    return n;
}

int strcmp(const char *a, const char *b) {
    while (*a && (*a == *b)) {
        a++;
        b++;
    }
    return (int)(unsigned char)*a - (int)(unsigned char)*b;
}

int strncmp(const char *a, const char *b, size_t n) {
    while (n > 0 && *a && (*a == *b)) {
        a++;
        b++;
        n--;
    }
    return n == 0 ? 0 : (int)(unsigned char)*a - (int)(unsigned char)*b;
}

void *memcpy(void *dst, const void *src, size_t n) {
    unsigned char       *d = (unsigned char *)dst;
    const unsigned char *s = (const unsigned char *)src;
    while (n--)
        *d++ = *s++;
    return dst;
}

void *memset(void *dst, int c, size_t n) {
    unsigned char *d = (unsigned char *)dst;
    while (n--)
        *d++ = (unsigned char)c;
    return dst;
}

static int flush_write_buf(FILE *fp) {
    size_t off = 0;
    if (!fp || !fp->is_write || fp->pos == 0)
        return 0;
    while (off < fp->pos) {
        int64_t rc;
        do {
            rc = vexel_write(fp->fd, fp->buf + off, fp->pos - off);
        } while (rc == -VEXEL_EINTR);
        if (rc <= 0) {
            fp->err = 1;
            errno = (rc < 0) ? (int)(-rc) : VEXEL_EIO;
            fp->pos = 0;
            return EOF;
        }
        off += (size_t)rc;
    }
    fp->pos = 0;
    return 0;
}

int fflush(FILE *fp) {
    if (!fp) {
        int r1 = flush_write_buf(stdout);
        int r2 = flush_write_buf(stderr);
        return (r1 || r2) ? EOF : 0;
    }
    if (!fp->is_write)
        return 0;
    return flush_write_buf(fp);
}

int ferror(FILE *fp) {
    return fp ? fp->err : 1;
}

FILE *fopen(const char *path, const char *mode) {
    size_t  i;
    int64_t fd;

    if (!path || !mode || mode[0] != 'r' || (mode[1] != '\0' && (mode[1] != 'b' || mode[2] != '\0'))) {
        errno = VEXEL_EINVAL;
        return NULL;
    }
    for (i = 0; i < VEXEL_OPEN_MAX; i++) {
        if (!open_files[i].in_use)
            break;
    }
    if (i == VEXEL_OPEN_MAX) {
        errno = VEXEL_EMFILE;
        return NULL;
    }
    fd = vexel_open(path, VEXEL_O_RDONLY, 0);
    if (fd < 0) {
        errno = (int)(-fd);
        return NULL;
    }
    open_files[i].fd       = (int)fd;
    open_files[i].is_write = 0;
    open_files[i].err      = 0;
    open_files[i].eof      = 0;
    open_files[i].in_use   = 1;
    open_files[i].pos      = 0;
    open_files[i].len      = 0;
    open_files[i].buf      = io_bufs[3U + i];
    return &open_files[i];
}

int fclose(FILE *fp) {
    int rc = 0;
    if (!fp || fp->fd < 0) {
        errno = VEXEL_EBADF;
        return EOF;
    }
    if (fp->is_write && flush_write_buf(fp) != 0)
        rc = EOF;
    {
        int64_t crc = vexel_close(fp->fd);
        fp->fd     = -1;
        fp->in_use = 0;
        if (crc < 0) {
            errno = (int)(-crc);
            rc    = EOF;
        }
    }
    return rc;
}

int getc(FILE *fp) {
    int64_t n;
    if (!fp || fp->is_write || fp->fd < 0) {
        if (fp)
            fp->err = 1;
        errno = VEXEL_EBADF;
        return EOF;
    }
    if (fp->pos < fp->len)
        return (int)fp->buf[fp->pos++];
    do {
        n = vexel_read(fp->fd, fp->buf, VEXEL_IO_BUFSZ);
    } while (n == -VEXEL_EINTR);
    if (n < 0) {
        fp->err = 1;
        errno   = (int)(-n);
        return EOF;
    }
    if (n == 0) {
        fp->eof = 1;
        return EOF;
    }
    fp->pos = 1;
    fp->len = (size_t)n;
    return (int)fp->buf[0];
}

int fputc(int c, FILE *fp) {
    unsigned char ch = (unsigned char)c;
    if (!fp || !fp->is_write || fp->fd < 0) {
        errno = VEXEL_EBADF;
        return EOF;
    }
    fp->buf[fp->pos++] = ch;
    if (fp == stderr || ch == '\n' || fp->pos == VEXEL_IO_BUFSZ) {
        if (flush_write_buf(fp) != 0)
            return EOF;
    }
    return (int)ch;
}

static int write_str(FILE *fp, const char *s) {
    int count = 0;
    if (!s)
        s = "(null)";
    while (*s) {
        if (fputc((unsigned char)*s++, fp) == EOF)
            return -1;
        count++;
    }
    return count;
}

static int write_uint(FILE *fp, uint64_t val, unsigned base) {
    static const char digits[] = "0123456789abcdef";
    char              tmp[32];
    size_t            idx = sizeof(tmp);
    int               count = 0;

    if (val == 0)
        return (fputc('0', fp) == EOF) ? -1 : 1;
    while (val > 0) {
        tmp[--idx] = digits[val % base];
        val /= base;
    }
    while (idx < sizeof(tmp)) {
        if (fputc((unsigned char)tmp[idx++], fp) == EOF)
            return -1;
        count++;
    }
    return count;
}

int vfprintf(FILE *fp, const char *fmt, va_list ap) {
    int total = 0;
    for (; *fmt; fmt++) {
        int is_long = 0;
        int n       = 0;

        if (*fmt != '%') {
            if (fputc((unsigned char)*fmt, fp) == EOF)
                return -1;
            total++;
            continue;
        }
        fmt++;
        if (*fmt == 'l' || *fmt == 'z') {
            is_long = 1;
            fmt++;
            if (*fmt == 'l')
                fmt++;
        }
        switch (*fmt) {
        case '%':
            n = (fputc('%', fp) == EOF) ? -1 : 1;
            break;
        case 'c':
            n = (fputc(va_arg(ap, int), fp) == EOF) ? -1 : 1;
            break;
        case 's':
            n = write_str(fp, va_arg(ap, const char *));
            break;
        case 'd': {
            int64_t v = is_long ? va_arg(ap, int64_t) : (int64_t)va_arg(ap, int);
            uint64_t mag;
            if (v < 0) {
                if (fputc('-', fp) == EOF)
                    return -1;
                total++;
                mag = (uint64_t)(-(v + 1)) + 1ULL;
            } else {
                mag = (uint64_t)v;
            }
            n = write_uint(fp, mag, 10U);
            break;
        }
        case 'u': {
            uint64_t v = is_long ? va_arg(ap, uint64_t) : (uint64_t)va_arg(ap, unsigned int);
            n = write_uint(fp, v, 10U);
            break;
        }
        case 'o': {
            uint64_t v = is_long ? va_arg(ap, uint64_t) : (uint64_t)va_arg(ap, unsigned int);
            n = write_uint(fp, v, 8U);
            break;
        }
        case 'x': {
            uint64_t v = is_long ? va_arg(ap, uint64_t) : (uint64_t)va_arg(ap, unsigned int);
            n = write_uint(fp, v, 16U);
            break;
        }
        default:
            if (fputc('%', fp) == EOF)
                return -1;
            total++;
            if (*fmt)
                n = (fputc((unsigned char)*fmt, fp) == EOF) ? -1 : 1;
            break;
        }
        if (n < 0)
            return -1;
        total += n;
        if (!*fmt)
            break;
    }
    if (fp == stderr)
        (void)fflush(fp);
    return total;
}

int fprintf(FILE *fp, const char *fmt, ...) {
    va_list ap;
    int     n;
    va_start(ap, fmt);
    n = vfprintf(fp, fmt, ap);
    va_end(ap);
    return n;
}

int printf(const char *fmt, ...) {
    va_list ap;
    int     n;
    va_start(ap, fmt);
    n = vfprintf(stdout, fmt, ap);
    va_end(ap);
    return n;
}

static const char *vexel_strerror(int e) {
    switch (e) {
    case VEXEL_EPERM:    return "Operation not permitted";
    case VEXEL_ENOENT:   return "No such file or directory";
    case VEXEL_EINTR:    return "Interrupted system call";
    case VEXEL_EIO:      return "I/O error";
    case VEXEL_EBADF:    return "Bad file descriptor";
    case VEXEL_ENOMEM:   return "Out of memory";
    case VEXEL_EACCES:   return "Permission denied";
    case VEXEL_EFAULT:   return "Bad address";
    case VEXEL_EBUSY:    return "Device or resource busy";
    case VEXEL_ENOTDIR:  return "Not a directory";
    case VEXEL_EISDIR:   return "Is a directory";
    case VEXEL_EINVAL:   return "Invalid argument";
    case VEXEL_EMFILE:   return "Too many open files";
    case VEXEL_EROFS:    return "Read-only file system";
    case VEXEL_EPIPE:    return "Broken pipe";
    case VEXEL_ECAPMODE: return "Not permitted in capability mode";
    case VEXEL_EREVOKED: return "Capability revoked";
    default:             return "Unknown error";
    }
}

void perror(const char *s) {
    int saved = errno;
    if (s && *s)
        fprintf(stderr, "%s: ", s);
    fprintf(stderr, "%s\n", vexel_strerror(saved));
}

_Noreturn void exit(int status) {
    (void)fflush(NULL);
    vexel_exit(status);
}

_Noreturn void abort(void) {
    exit(134);
}

/* sbase libutil semantics (eprintf.c & fshut.c) */
static void xvprintf(const char *fmt, va_list ap) {
    if (argv0 && strncmp(fmt, "usage", 5U) != 0)
        fprintf(stderr, "%s: ", argv0);
    vfprintf(stderr, fmt, ap);
    if (fmt[0] && fmt[strlen(fmt) - 1U] == ':') {
        fputc(' ', stderr);
        perror(NULL);
    }
}

void enprintf(int status, const char *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    xvprintf(fmt, ap);
    va_end(ap);
    exit(status);
}

void weprintf(const char *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    xvprintf(fmt, ap);
    va_end(ap);
}

int fshut(FILE *fp, const char *fname) {
    int ret = 0;
    (void)fflush(fp);
    if (ferror(fp) && !ret) {
        weprintf("ferror %s:", fname);
        ret = 1;
    }
    if (fclose(fp) && !ret) {
        weprintf("fclose %s:", fname);
        ret = 1;
    }
    return ret;
}
