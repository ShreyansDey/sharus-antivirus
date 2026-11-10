#ifndef HASHER_H
#define HASHER_H

/* =========================================================================
 * SHARUS ANTIVIRUS - SHA-256 Hasher Header (include/hasher.h)
 * -------------------------------------------------------------------------
 * This module provides the cryptographic digital fingerprint engine.
 * Every file in the world produces a unique 64-character hexadecimal SHA-256
 * hash. Even if one single bit changes in a 10 GB file, the hash changes!
 * ========================================================================= */

#include <stddef.h>    /* For size_t */
#include <stdbool.h>   /* For bool (true, false) */
#include <stdint.h>    /* For fixed-width types: uint8_t, uint32_t, uint64_t */

/* Buffer size for reading files in chunks (64 Kilobytes = 65,536 bytes).
 * This prevents the antivirus from running out of RAM on huge files. */
#define HASH_CHUNK_SIZE 65536

/* SHA-256 produces a 32-byte raw digest (256 bits).
 * In hexadecimal, 32 bytes = 64 characters + 1 null-terminator byte ('\0') = 65 bytes. */
#define SHA256_HEX_LENGTH 65

/* =========================================================================
 * SHA-256 Internal State Structure
 * -------------------------------------------------------------------------
 * Tracks the running mathematical state as chunks of file data are processed.
 * ========================================================================= */
typedef struct {
    uint8_t  data[64];       /* 512-bit input block currently being processed */
    uint32_t datalen;        /* Number of bytes currently sitting in data[] */
    uint64_t bitlen;         /* Total number of bits hashed so far */
    uint32_t state[8];       /* The 8 internal 32-bit state registers (A, B, C, D, E, F, G, H) */
} SHA256_Context;

/* =========================================================================
 * Low-Level Stream Functions
 * ========================================================================= */

/* 1. Initialize the SHA-256 registers with the fractional parts of square roots of first 8 primes */
void sha256_init(SHA256_Context *ctx);

/* 2. Feed a chunk of data bytes into the hash engine */
void sha256_update(SHA256_Context *ctx, const uint8_t *data, size_t length);

/* 3. Finalize the hash, pad the remaining bytes, and output the 32 raw hash bytes */
void sha256_final(SHA256_Context *ctx, uint8_t hash_output[32]);

/* =========================================================================
 * High-Level File Hashing Function (The Primary Tool)
 * -------------------------------------------------------------------------
 * This function is used by the `QuarantineManager` to generate a digital
 * fingerprint (SHA-256 hash) of a suspicious file. This hash is then used
 * to verify the file's integrity and check it against the local threat database.
 * Reads the target file in 64 KB streaming chunks and calculates its
 * complete 64-character SHA-256 hexadecimal string.
 *
 * Parameters:
 *   filepath:   Path to the file on disk (e.g., "sharus.exe" or "docs/PRD.md")
 *   output_hex: Output char array of at least 65 bytes to receive the hash.
 *
 * Returns:
 *   true  -> File was successfully read and hashed.
 *   false -> File could not be opened or read (e.g. locked or permission denied).
 * ========================================================================= */
bool sha256_file(const char *filepath, char output_hex[SHA256_HEX_LENGTH]);

#endif /* HASHER_H */

