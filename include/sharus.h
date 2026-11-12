#ifndef SHARUS_H
#define SHARUS_H

/* =========================================================================
 * SHARUS ANTIVIRUS - Master Header File (include/sharus.h)
 * -------------------------------------------------------------------------
 * This is the central blueprint for the entire Sharus project.
 * It provides all common standard libraries, constants, data structures,
 * and function declarations used across all modules in src/.
 * ========================================================================= */

#include <stdio.h>     /* For console I/O (printf) and file I/O (fopen, fread, fclose) */
#include <stdlib.h>    /* For dynamic memory allocation (malloc, realloc, free) */
#include <string.h>    /* For safe string manipulation (strncpy, strcmp, memset) */
#include <stdbool.h>   /* For standard boolean type (true, false) */
#include <dirent.h>    /* For directory traversal on Windows (opendir, readdir, closedir) */
#include <sys/stat.h>  /* For file attribute inspection (stat, S_ISDIR, S_ISREG) */
#include "hasher.h"    /* For cryptographic SHA-256 digital fingerprinting */
#include "threats.h"   /* For malware signature database lookups */
#include "entropy.h"   /* For Shannon Information Entropy & zero-day detection */
#include "pe.h"        /* For Windows PE Header X-Ray inspection */

/* Initial capacity allocated for discovered file entries in RAM */
#define INITIAL_CAPACITY 50000

/* =========================================================================
 * 1. Filetype Enum: Identifies what kind of filesystem object an entry is.
 * ========================================================================= */
typedef enum {
    TYPE_FILE  = 1,   /* Regular file (source code, executable, document, etc.) */
    TYPE_DIR   = 2,   /* Directory / folder */
    TYPE_OTHER = 3    /* Special item (shortcut, symlink, pipe, device) */
} Filetype;

/* =========================================================================
 * 2. Entry: Represents a single file or folder discovered on disk.
 * ========================================================================= */
typedef struct {
    Filetype type;     /* TYPE_FILE, TYPE_DIR, or TYPE_OTHER */
    char folder[512];  /* Full path to the parent directory (safe for deep trees) */
    char file[260];    /* Name of the file or subfolder (matches Windows MAX_PATH) */
} Entry;

/* =========================================================================
 * 3. Database: The in-memory catalog holding all discovered items.
 * ========================================================================= */
typedef struct {
    Entry *entries;    /* Pointer to dynamically allocated array of Entry cards */
    int capacity;      /* Total card slots currently allocated in RAM */
    int count;         /* Number of slots currently filled with real items */
} Database;

/* =========================================================================
 * 4. FilterRule (Function Pointer):
 *    Allows passing custom testing rules into the filter engine.
 *    Returns true to KEEP the item, false to DISCARD it.
 * ========================================================================= */
typedef bool (*FilterRule)(Entry);

/* =========================================================================
 * 5. Module: Database Operations (src/database.c)
 * ========================================================================= */

/* Allocate and initialize a fresh, empty database in RAM */
Database *mkdatabase(void);

/* Add a discovered Entry card to the database (auto-expands if full) */
bool addtodb(Database *db, Entry new_entry);

/* Print all entries in the database to the screen in a formatted table */
void showdb(const Database *db);

/* Free all memory allocated by the database to prevent memory leaks */
void destroydb(Database *db);

/* =========================================================================
 * 6. Module: Scanner & Detection Rules (src/scanner.c)
 * ========================================================================= */

/* Recursively crawl a directory tree and catalog all items */
bool adddir(Database *db, const char *folder_path);

/* Filter a database through a FilterRule, creating a clean output database */
Database *filter(Database *input, FilterRule rule);

/* Detection Rule: Keep only regular files, filter out folders */
bool is_file(Entry e);

/* Detection Rule: Inspect magic bytes for Windows PE (MZ) and Linux ELF */
bool is_binary(Entry e);

/* Hash each file in the database and match against known threats */
int scan_database(const Database *db, const ThreatDB *threats);

#endif /* SHARUS_H */

