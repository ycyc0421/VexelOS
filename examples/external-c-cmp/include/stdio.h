#ifndef VEXEL_STDIO_H
#define VEXEL_STDIO_H

#include <stdarg.h>
#include <stddef.h>

#define EOF (-1)

typedef struct vexel_file FILE;

extern FILE *const stdin;
extern FILE *const stdout;
extern FILE *const stderr;
extern int errno;

FILE *fopen(const char *path, const char *mode);
int   fclose(FILE *fp);
int   fflush(FILE *fp);
int   ferror(FILE *fp);
int   getc(FILE *fp);
int   fputc(int c, FILE *fp);
int   vfprintf(FILE *fp, const char *fmt, va_list ap);
int   fprintf(FILE *fp, const char *fmt, ...);
int   printf(const char *fmt, ...);
void  perror(const char *s);

#endif
