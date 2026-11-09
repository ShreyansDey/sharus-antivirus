#include "hasher.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* =========================================================================
 * SHARUS ANTIVIRUS - SHA-256 Engine Implementation (src/hasher.c)
 * -------------------------------------------------------------------------
 * This file implements the National Institute of Standards and Technology
 * (NIST FIPS 180-4) SHA-256 cryptographic hash standard.
 *
 * Every step of the mathematical compression, chunking, and hex conversion
 * is documented below in plain English.
 * ========================================================================= */

/* Bitwise rotation right: Shifts bits right, wrapping overflow bits back to left */
#define ROTRIGHT(a, b) (((a) >> (b)) | ((a) << (32 - (b))))

/* SHA-256 Logical Formulas */
#define CH(x, y, z)    (((x) & (y)) ^ (~(x) & (z)))
#define MAJ(x, y, z)   (((x) & (y)) ^ ((x) & (z)) ^ ((y) & (z)))
#define EP0(x)         (ROTRIGHT(x, 2) ^ ROTRIGHT(x, 13) ^ ROTRIGHT(x, 22))
#define EP1(x)         (ROTRIGHT(x, 6) ^ ROTRIGHT(x, 11) ^ ROTRIGHT(x, 25))
#define SIG0(x)        (ROTRIGHT(x, 7) ^ ROTRIGHT(x, 18) ^ ((x) >> 3))
#define SIG1(x)        (ROTRIGHT(x, 17) ^ ROTRIGHT(x, 19) ^ ((x) >> 10))

/* The 64 SHA-256 Round Constants:
 * These are the fractional parts of the cube roots of the first 64 prime numbers. */
static const uint32_t K[64] = {
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
};

/* =========================================================================
 * sha256_transform(): Crunches one 512-bit (64-byte) block of file data
 * ========================================================================= */
static void sha256_transform(SHA256_Context *ctx, const uint8_t data[]) {
    uint32_t a, b, c, d, e, f, g, h, t1, t2, m[64];

    /* 1. Unpack 64 input bytes into 16 32-bit big-endian words */
    for (int i = 0, j = 0; i < 16; i++, j += 4) {
        m[i] = ((uint32_t)data[j] << 24) |
               ((uint32_t)data[j + 1] << 16) |
               ((uint32_t)data[j + 2] << 8) |
               ((uint32_t)data[j + 3]);
    }

    /* 2. Expand 16 words into the full 64-word message schedule */
    for (int i = 16; i < 64; i++) {
        m[i] = SIG1(m[i - 2]) + m[i - 7] + SIG0(m[i - 15]) + m[i - 16];
    }

    /* 3. Initialize working variables from current state registers */
    a = ctx->state[0];
    b = ctx->state[1];
    c = ctx->state[2];
    d = ctx->state[3];
    e = ctx->state[4];
    f = ctx->state[5];
    g = ctx->state[6];
    h = ctx->state[7];

    /* 4. Perform 64 rounds of non-linear mixing */
    for (int i = 0; i < 64; i++) {
        t1 = h + EP1(e) + CH(e, f, g) + K[i] + m[i];
        t2 = EP0(a) + MAJ(a, b, c);
        h = g;
        g = f;
        f = e;
        e = d + t1;
        d = c;
        c = b;
        b = a;
        a = t1 + t2;
    }

    /* 5. Add the compressed block results into the running state */
    ctx->state[0] += a;
    ctx->state[1] += b;
    ctx->state[2] += c;
    ctx->state[3] += d;
    ctx->state[4] += e;
    ctx->state[5] += f;
    ctx->state[6] += g;
    ctx->state[7] += h;
}

/* =========================================================================
 * sha256_init(): Reset the hash engine registers before starting
 * ========================================================================= */
void sha256_init(SHA256_Context *ctx) {
    ctx->datalen = 0;
    ctx->bitlen = 0;

    /* Initial state values: Fractional parts of square roots of first 8 primes */
    ctx->state[0] = 0x6a09e667;
    ctx->state[1] = 0xbb67ae85;
    ctx->state[2] = 0x3c6ef372;
    ctx->state[3] = 0xa54ff53a;
    ctx->state[4] = 0x510e527f;
    ctx->state[5] = 0x9b05688c;
    ctx->state[6] = 0x1f83d9ab;
    ctx->state[7] = 0x5be0cd19;
}

/* =========================================================================
 * sha256_update(): Feed bytes into the engine in streaming chunks
 * ========================================================================= */
void sha256_update(SHA256_Context *ctx, const uint8_t *data, size_t length) {
    for (size_t i = 0; i < length; i++) {
        ctx->data[ctx->datalen] = data[i];
        ctx->datalen++;

        /* Whenever our 64-byte buffer fills up, crunch it! */
        if (ctx->datalen == 64) {
            sha256_transform(ctx, ctx->data);
            ctx->bitlen += 512;
            ctx->datalen = 0;
        }
    }
}

/* =========================================================================
 * sha256_final(): Pad the final block and output the 32 raw hash bytes
 * ========================================================================= */
void sha256_final(SHA256_Context *ctx, uint8_t hash_output[32]) {
    size_t i = ctx->datalen;

    /* Add total bits processed in the partial block */
    ctx->bitlen += (uint64_t)ctx->datalen * 8;

    /* Pad with 0x80 byte (binary: 10000000) */
    ctx->data[i++] = 0x80;

    /* If there isn't room for the 8-byte length field, pad with zeros and transform */
    if (i > 56) {
        while (i < 64) {
            ctx->data[i++] = 0x00;
        }
        sha256_transform(ctx, ctx->data);
        memset(ctx->data, 0, 56);
    } else {
        while (i < 56) {
            ctx->data[i++] = 0x00;
        }
    }

    /* Append the 64-bit total bit count in big-endian byte order */
    for (int j = 7; j >= 0; j--) {
        ctx->data[63 - j] = (uint8_t)((ctx->bitlen >> (j * 8)) & 0xFF);
    }

    sha256_transform(ctx, ctx->data);

    /* Unpack the 8 32-bit state registers into 32 raw bytes (big-endian) */
    for (int j = 0; j < 4; j++) {
        for (int k = 0; k < 8; k++) {
            hash_output[k * 4 + j] = (uint8_t)((ctx->state[k] >> (24 - j * 8)) & 0x000000FF);
        }
    }
}

/* =========================================================================
 * sha256_file(): The Primary Antivirus Tool
 * -------------------------------------------------------------------------
 * Reads any file on disk in 64 KB chunks and calculates its SHA-256 hash.
 * Memory safe: Sips only 64 KB of RAM, even on a 50 GB file!
 * ========================================================================= */
bool sha256_file(const char *filepath, char output_hex[SHA256_HEX_LENGTH]) {
    if (!filepath || !output_hex) return false;

    /* 1. Open the file in binary read mode ("rb") */
    FILE *f = fopen(filepath, "rb");
    if (!f) {
        return false; /* File does not exist, is locked, or access denied */
    }

    /* 2. Initialize the SHA-256 mathematical context */
    SHA256_Context ctx;
    sha256_init(&ctx);

    /* 3. Allocate a 64 KB streaming buffer on the heap */
    uint8_t *buffer = (uint8_t *)malloc(HASH_CHUNK_SIZE);
    if (!buffer) {
        fclose(f);
        return false;
    }

    /* 4. Stream the file in 64 KB chunks until end-of-file (EOF) */
    size_t bytes_read = 0;
    while ((bytes_read = fread(buffer, 1, HASH_CHUNK_SIZE, f)) > 0) {
        sha256_update(&ctx, buffer, bytes_read);
    }

    /* 5. Clean up the buffer and close the file handle */
    free(buffer);
    fclose(f);

    /* 6. Extract the 32 raw hash bytes */
    uint8_t raw_hash[32];
    sha256_final(&ctx, raw_hash);

    /* 7. Convert the 32 raw bytes into a 64-character lowercase hex string */
    for (int i = 0; i < 32; i++) {
        sprintf(&output_hex[i * 2], "%02x", raw_hash[i]);
    }
    output_hex[64] = '\0'; /* Ensure string is null-terminated */

    return true;
}

