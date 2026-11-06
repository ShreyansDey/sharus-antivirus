#ifndef BIRCHUTILS_H
#define BIRCHUTILS_H

#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <stdbool.h>
#include <assert.h>
#include <errno.h>

#define Blocksize 50000

/* Fixed-width integer types used by Dr. Birch */
typedef unsigned char      int8;
typedef unsigned short int int16;
typedef unsigned int       int32;
typedef unsigned long long int64;

/* Shorthand casting macros */
#define $8 (int8 *)
#define $6 (int16)
#define $2 (int32)
#define $4 (int64)
#define $c (char *)
#define $i (int)

/* Core utility functions implemented in birchutils.c */
void copy(int8 *dst, int8 *src, int16 size);
void zero(int8 *str, int16 size);
void printhex(int8 *str, int16 size, int8 delim);

#endif /* BIRCHUTILS_H */

