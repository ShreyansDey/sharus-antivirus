#ifndef ENTROPY_H
#define ENTROPY_H

/* =====================================================================================
 * SHARUS ANTIVIRUS - Shannon Information Entropy Engine Header (include/entropy.h)
 * -------------------------------------------------------------------------------------
 * WHAT IS SHANNON ENTROPY?
 * In 1948, mathematician Claude Shannon invented a formula to measure "information
 * randomness" on a scale from 0.0 to 8.0.
 *
 * WHY IS THIS CRITICAL FOR AN ANTIVIRUS?
 *   - Plain text / normal source code has low randomness:  ~ 3.0 to 5.0
 *   - Normal Windows programs (.exe) have medium randomness: ~ 5.5 to 6.8
 *   - Encrypted / Packed Malware has extreme randomness:    ~ 7.2 to 8.0
 *
 * 95% of modern malware authors use "packers" (like UPX, Themida) to encrypt their
 * viruses so antivirus scanners cannot read their malicious code. By calculating
 * the Shannon Entropy, Sharus can instantly detect hidden, zero-day malware without
 * needing any known hash in a database!
 * ===================================================================================== */

#include <stddef.h>
#include <stdint.h>
#include <stdbool.h>

/* The industry-standard threshold for suspicious, packed, or encrypted code.
 * Any executable with entropy above 7.2 is considered heavily obfuscated. */
#define ENTROPY_PACKED_THRESHOLD 7.20

/* =====================================================================================
 * Function Prototypes
 * ===================================================================================== */

/* Calculates the Shannon Entropy of an entire file on disk.
 * Uses 64 KB chunked streaming so it sips minimal RAM, even on huge files.
 * Returns a score between 0.00 (completely repetitive) and 8.00 (pure random/encrypted).
 * Returns -1.0 if the file cannot be opened or is empty. */
double calculate_file_entropy(const char *filepath);

/* Calculates the Shannon Entropy of a raw byte buffer already in memory. */
double calculate_buffer_entropy(const uint8_t *buffer, size_t size);

/* Helper: Returns true if the entropy score exceeds our suspicious threshold (7.20). */
bool is_packed_entropy(double entropy);

#endif /* ENTROPY_H */

