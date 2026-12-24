#ifndef VEXEL_SBASE_UTIL_H
#define VEXEL_SBASE_UTIL_H

#include <stdio.h>
#include "../arg.h"

extern char *argv0;

void enprintf(int status, const char *fmt, ...);
void weprintf(const char *fmt, ...);
int  fshut(FILE *fp, const char *fname);

#endif
