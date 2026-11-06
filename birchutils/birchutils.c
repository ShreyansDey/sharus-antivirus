#include "birchutils.h"

/* Fast memory copy equivalent to memcpy */
void copy(int8 *dst, int8 *src, int16 size) {
    if (!dst || !src || size <= 0) return;
    for (int16 i = 0; i < size; i++) {
        dst[i] = src[i];
    }
}

/* Zero out a buffer equivalent to memset(str, 0, size) */
void zero(int8 *str, int16 size) {
    if (!str || size <= 0) return;
    for (int16 i = 0; i < size; i++) {
        str[i] = 0;
    }
}

/* Print memory in hex format (useful for inspecting signatures) */
void printhex(int8 *str, int16 size, int8 delim) {
    if (!str || size <= 0) return;
    for (int16 i = 0; i < size; i++) {
        printf("%02X", str[i]);
        if (delim && (i + 1 < size)) {
            putchar((char)delim);
        }
    }
    putchar('\n');
}

