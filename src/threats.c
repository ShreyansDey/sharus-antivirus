#include "threats.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <ctype.h>

/* =========================================================================
 * SHARUS ANTIVIRUS - Threat Signature Engine Implementation (src/threats.c)
 * -------------------------------------------------------------------------
 * This module reads our threat database (data/threats.db) into memory and
 * performs lightning-fast signature lookups on scanned files.
 * ========================================================================= */

#define INITIAL_THREAT_CAPACITY 64

/* Helper: Converts a string to all lowercase in-place for uniform matching */
static void str_to_lower(char *str) {
    if (!str) return;
    for (int i = 0; str[i]; i++) {
        str[i] = (char)tolower((unsigned char)str[i]);
    }
}

/* =========================================================================
 * load_threat_db(): Reads data/threats.db and parses signatures into RAM
 * ========================================================================= */
ThreatDB *load_threat_db(const char *db_path) {
    if (!db_path) return NULL;

    /* 1. Open the threats database file in text read mode ("r") */
    FILE *file = fopen(db_path, "r");
    if (!file) {
        printf("[WARN] Could not open threat database: %s\n", db_path);
        return NULL;
    }

    /* 2. Allocate the master ThreatDB container in RAM */
    ThreatDB *db = (ThreatDB *)malloc(sizeof(ThreatDB));
    if (!db) {
        fclose(file);
        return NULL;
    }

    db->capacity = INITIAL_THREAT_CAPACITY;
    db->count = 0;
    db->signatures = (ThreatSignature *)malloc(sizeof(ThreatSignature) * db->capacity);
    if (!db->signatures) {
        free(db);
        fclose(file);
        return NULL;
    }

    /* 3. Read the file line by line */
    char line[256];
    while (fgets(line, sizeof(line), file)) {
        char *ptr = line;

        /* Strip UTF-8 BOM (0xEF 0xBB 0xBF) if written by Windows PowerShell */
        if ((unsigned char)ptr[0] == 0xEF &&
            (unsigned char)ptr[1] == 0xBB &&
            (unsigned char)ptr[2] == 0xBF) {
            ptr += 3;
        }

        /* Skip leading spaces/tabs */
        while (*ptr == ' ' || *ptr == '\t') ptr++;

        /* Skip comment lines (starting with '#') and empty lines */
        if (*ptr == '#' || *ptr == '\r' || *ptr == '\n' || *ptr == '\0') {
            continue;
        }

        char hash[HASH_STR_LEN];
        char name[MAX_THREAT_NAME];
        int severity = 1;

        /* Parse line columns: <HASH> <NAME> <SEVERITY> and verify exact 64-char SHA-256 hash */
        if (sscanf(ptr, "%64s %63s %d", hash, name, &severity) >= 2 && strlen(hash) == 64) {
            /* If array is full, double the capacity dynamically (realloc) */
            if (db->count >= db->capacity) {
                int new_capacity = db->capacity * 2;
                ThreatSignature *new_sigs = (ThreatSignature *)realloc(
                    db->signatures, sizeof(ThreatSignature) * new_capacity
                );
                if (!new_sigs) {
                    /* If RAM allocation fails, stop loading more signatures */
                    break;
                }
                db->signatures = new_sigs;
                db->capacity = new_capacity;
            }

            /* Normalize hash to lowercase for consistent comparison */
            str_to_lower(hash);

            /* Store signature record into our database array */
            strncpy(db->signatures[db->count].hash, hash, HASH_STR_LEN - 1);
            db->signatures[db->count].hash[HASH_STR_LEN - 1] = '\0';

            strncpy(db->signatures[db->count].name, name, MAX_THREAT_NAME - 1);
            db->signatures[db->count].name[MAX_THREAT_NAME - 1] = '\0';

            db->signatures[db->count].severity = severity;
            db->count++;
        }
    }

    fclose(file);
    return db;
}

/* =========================================================================
 * check_threat(): Scans a file's SHA-256 hash against the loaded database
 * ========================================================================= */
const ThreatSignature *check_threat(const ThreatDB *db, const char *file_hash) {
    if (!db || !file_hash || db->count == 0) return NULL;

    /* Normalize query hash to lowercase */
    char clean_hash[HASH_STR_LEN];
    strncpy(clean_hash, file_hash, HASH_STR_LEN - 1);
    clean_hash[HASH_STR_LEN - 1] = '\0';
    str_to_lower(clean_hash);

    /* Linear scan across our threat signatures */
    for (int i = 0; i < db->count; i++) {
        if (strcmp(db->signatures[i].hash, clean_hash) == 0) {
            return &db->signatures[i]; /* MATCH FOUND! It is a known threat */
        }
    }

    return NULL; /* CLEAN! No known threat match */
}

/* =========================================================================
 * free_threat_db(): Releases all allocated memory back to the operating system
 * ========================================================================= */
void free_threat_db(ThreatDB *db) {
    if (!db) return;
    if (db->signatures) {
        free(db->signatures);
    }
    free(db);
}

