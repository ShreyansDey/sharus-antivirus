#ifndef THREATS_H
#define THREATS_H

/* =========================================================================
 * SHARUS ANTIVIRUS - Threat Signature Engine Header (include/threats.h)
 * -------------------------------------------------------------------------
 * This module manages the signature-based malware detection database.
 * It reads known malware fingerprints from disk (data/threats.db) into RAM
 * and provides instant matching for any scanned file hash.
 * ========================================================================= */

#include <stdbool.h>
#include <stddef.h>

/* Maximum length of a malware family name (e.g., "Ransomware.WannaCry") */
#define MAX_THREAT_NAME 64

/* SHA-256 hash string length (64 hex characters + 1 null terminator) */
#define HASH_STR_LEN 65

/* =========================================================================
 * 1. ThreatSignature: A single known virus record in our database
 * ========================================================================= */
typedef struct {
    char hash[HASH_STR_LEN];     /* 64-char hex SHA-256 fingerprint */
    char name[MAX_THREAT_NAME];  /* Common malware identifier name */
    int severity;                /* 1 = Low (Adware), 2 = Medium (Trojan), 3 = High (Ransomware) */
} ThreatSignature;

/* =========================================================================
 * 2. ThreatDB: The in-memory catalog holding all known threat signatures
 * ========================================================================= */
typedef struct {
    ThreatSignature *signatures; /* Dynamically allocated array of threat records */
    int count;                   /* Total number of active signatures loaded */
    int capacity;                /* Memory capacity allocated */
} ThreatDB;

/* =========================================================================
 * 3. Engine API Function Prototypes
 * ========================================================================= */

/* Loads signatures from data/threats.db into memory */
ThreatDB *load_threat_db(const char *db_path);

/* Checks if a file's SHA-256 hash matches any known threat in the database.
 * Returns a pointer to the matching ThreatSignature, or NULL if clean. */
const ThreatSignature *check_threat(const ThreatDB *db, const char *file_hash);

/* Safely frees all memory allocated for the threat database */
void free_threat_db(ThreatDB *db);

#endif /* THREATS_H */

