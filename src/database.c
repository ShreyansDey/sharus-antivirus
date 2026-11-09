#include "sharus.h"

/* =========================================================================
 * SHARUS ANTIVIRUS - Database Memory Module (src/database.c)
 * -------------------------------------------------------------------------
 * This module is solely responsible for memory management and database I/O:
 *   1. Allocating the in-memory database on the heap (mkdatabase).
 *   2. Adding new discovered items with automatic dynamic resizing (addtodb).
 *   3. Rendering clean, formatted ASCII scan report tables (showdb).
 *   4. Safely releasing all allocated RAM when done (destroydb).
 * ========================================================================= */

/* =========================================================================
 * mkdatabase(): Allocate a brand new Database in computer RAM
 * ========================================================================= */
Database *mkdatabase(void) {
    /* 1. Allocate memory on the heap for the Database control box */
    Database *db = (Database *)malloc(sizeof(Database));
    if (!db) {
        printf("Error: Could not allocate memory for database control struct!\n");
        return NULL;
    }

    /* 2. Start with 0 items found and initial capacity (50,000 slots) */
    db->count = 0;
    db->capacity = INITIAL_CAPACITY;

    /* 3. Allocate memory for the 50,000 Entry cards */
    size_t memory_needed = db->capacity * sizeof(Entry);
    db->entries = (Entry *)malloc(memory_needed);
    if (!db->entries) {
        printf("Error: Could not allocate memory for database entries!\n");
        free(db);
        return NULL;
    }

    /* 4. Zero-out the allocated memory block to remove any residual data */
    memset(db->entries, 0, memory_needed);

    /* 5. Return the pointer to the newly initialized database */
    return db;
}

/* =========================================================================
 * addtodb(): Insert a new Entry card into our database
 * ========================================================================= */
bool addtodb(Database *db, Entry new_entry) {
    if (!db) return false;

    /* Check if the database has reached its capacity limit.
     * If full, dynamically expand it by another 50,000 slots using realloc(). */
    if (db->count == db->capacity) {
        int new_capacity = db->capacity + INITIAL_CAPACITY;
        size_t new_size = new_capacity * sizeof(Entry);

        Entry *expanded = (Entry *)realloc(db->entries, new_size);
        if (!expanded) {
            printf("Error: Failed to reallocate and expand database memory!\n");
            return false;
        }

        db->entries = expanded;
        db->capacity = new_capacity;
    }

    /* Save the entry at the current open slot: entries[count] */
    db->entries[db->count] = new_entry;

    /* Advance the count pointer to the next slot */
    db->count++;

    return true;
}

/* =========================================================================
 * showdb(): Display all database items in a neat, aligned ASCII table
 * ========================================================================= */
void showdb(const Database *db) {
    if (!db) return;

    printf("\n=== Sharus Antivirus Scan Results ===\n");
    printf("Capacity in RAM  : %d slots\n", db->capacity);
    printf("Total Items Found: %d\n", db->count);
    printf("------------------------------------------------------------\n");
    printf("%-8s %-32s %s\n", "TYPE", "FILE NAME", "FOLDER");
    printf("------------------------------------------------------------\n");

    /* Loop through every item in the database and display its type & location */
    for (int i = 0; i < db->count; i++) {
        const char *type_str = "[FILE]";

        if (db->entries[i].type == TYPE_DIR) {
            type_str = "[DIR] ";
        } else if (is_binary(db->entries[i])) {
            type_str = "[EXE] ";  /* Flag real Windows PE or Linux ELF binaries */
        }

        printf("%-8s %-32s %s\n", type_str, db->entries[i].file, db->entries[i].folder);
    }
    printf("============================================================\n\n");
}

/* =========================================================================
 * destroydb(): Free all allocated memory to prevent memory leaks
 * ========================================================================= */
void destroydb(Database *db) {
    if (!db) return;

    /* 1. Free the dynamic array of Entry cards */
    if (db->entries) {
        free(db->entries);
        db->entries = NULL;
    }

    /* 2. Free the database control box itself */
    free(db);
}

