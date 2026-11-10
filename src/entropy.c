#include "entropy.h"
#include <stdio.h>
#include <stdlib.h>
#include <math.h>

/* =====================================================================================
 * SHARUS ANTIVIRUS - Shannon Information Entropy Engine (src/entropy.c)
 * -------------------------------------------------------------------------------------
 * This file implements Claude Shannon's 1948 mathematical entropy formula:
 *
 *     H(X) = - SUM [ p(x) * log2(p(x)) ]
 *
 * Where:
 *   - p(x) is the probability of a specific byte value (0 to 255) appearing in the file.
 *   - log2 is the base-2 logarithm (measuring randomness in "bits of information").
 *   - The maximum possible entropy for 8-bit bytes is 8.0 bits per byte.
 * ===================================================================================== */

#define CHUNK_SIZE 65536 /* 64 KB memory-safe chunking buffer */

/* =====================================================================================
 * calculate_buffer_entropy(): Compute entropy on bytes already loaded in memory
 * ===================================================================================== */
double calculate_buffer_entropy(const uint8_t *buffer, size_t size) {
    /* If the buffer is completely empty, it has zero randomness */
    if (!buffer || size == 0) {
        return 0.0;
    }

    /* 1. Frequency Table: Count how many times each of the 256 possible bytes appears */
    uint64_t counts[256] = {0};
    for (size_t i = 0; i < size; i++) {
        counts[buffer[i]]++;
    }

    /* 2. Apply Claude Shannon's mathematical formula */
    double entropy = 0.0;
    for (int i = 0; i < 256; i++) {
        if (counts[i] > 0) {
            /* Probability p = (how many times byte 'i' showed up) / (total bytes) */
            double p = (double)counts[i] / (double)size;

            /* Formula: entropy -= p * log2(p)
             * Note: In C, log2(p) can be computed as log(p) / log(2.0) */
            entropy -= p * (log(p) / log(2.0));
        }
    }

    return entropy;
}

/* =====================================================================================
 * calculate_file_entropy(): Compute entropy for any file on disk in streaming chunks
 * -------------------------------------------------------------------------------------
 * This function reads the file in 64 KB chunks. It NEVER loads the whole file into RAM.
 * Even if you scan a 20 GB file, your RAM consumption will stay under 64 KB!
 * ===================================================================================== */
double calculate_file_entropy(const char *filepath) {
    if (!filepath) return -1.0;

    /* 1. Open target file in binary read mode ("rb") */
    FILE *f = fopen(filepath, "rb");
    if (!f) {
        return -1.0; /* File could not be opened (locked, access denied, or missing) */
    }

    /* 2. Allocate our 64 KB streaming buffer on the heap */
    uint8_t *buffer = (uint8_t *)malloc(CHUNK_SIZE);
    if (!buffer) {
        fclose(f);
        return -1.0; /* Out of memory */
    }

    /* 3. Frequency Table: 256 counters initialized to 0 */
    uint64_t byte_counts[256] = {0};
    uint64_t total_bytes = 0;

    /* 4. Stream through the file in 64 KB chunks until end-of-file (EOF) */
    size_t bytes_read = 0;
    while ((bytes_read = fread(buffer, 1, CHUNK_SIZE, f)) > 0) {
        for (size_t i = 0; i < bytes_read; i++) {
            byte_counts[buffer[i]]++;
        }
        total_bytes += bytes_read;
    }

    /* 5. Clean up system resources */
    free(buffer);
    fclose(f);

    /* If the file was 0 bytes long, entropy is 0.0 */
    if (total_bytes == 0) {
        return 0.0;
    }

    /* 6. Calculate Shannon Entropy from the accumulated byte counters */
    double entropy = 0.0;
    for (int i = 0; i < 256; i++) {
        if (byte_counts[i] > 0) {
            double p = (double)byte_counts[i] / (double)total_bytes;
            entropy -= p * (log(p) / log(2.0));
        }
    }

    return entropy;
}

/* =====================================================================================
 * is_packed_entropy(): Decision Helper
 * -------------------------------------------------------------------------------------
 * Checks if the score is greater than or equal to 7.20.
 * Scores >= 7.20 indicate the file is heavily compressed, packed, or encrypted.
 * ===================================================================================== */
bool is_packed_entropy(double entropy) {
    return (entropy >= ENTROPY_PACKED_THRESHOLD);
}

