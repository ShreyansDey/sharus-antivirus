#ifndef SHARUS_H
#define SHARUS_H

/* =========================================================================
 * SHARUS ANTIVIRUS - Core Header File (sharus.h)
 * -------------------------------------------------------------------------
 * This file is the "Blueprint" of our antivirus. It defines:
 *   1. Standard C library toolboxes we need.
 *   2. The constants (like database capacity).
 *   3. The custom data types (Filetype, Entry, Database).
 *   4. The function pointer type (FilterRule) for our filter engine.
 *   5. The function declarations (our antivirus's capabilities).
 * ========================================================================= */

#include <stdio.h>     /* For screen printing (printf) and file I/O (fopen, fread, fclose) */
#include <stdlib.h>    /* For dynamic memory management on the heap (malloc, realloc, free) */
#include <string.h>    /* For safe string manipulation (strncpy, strcmp, memset) */
#include <stdbool.h>   /* For boolean true/false values */
#include <dirent.h>    /* For directory reading on Windows (opendir, readdir, closedir) */
#include <sys/stat.h>  /* For file metadata inspection (stat, S_ISDIR, S_ISREG) */

/* Initial number of file cards our database allocates in RAM at startup.
 * If we find more than 50,000 files, our database will automatically expand. */
#define INITIAL_CAPACITY 50000

/* =========================================================================
 * 1. Filetype Enum: Gives human-readable names to file categories.
 * -------------------------------------------------------------------------
 * In C, an 'enum' assigns sequential integer numbers to names:
 *   TYPE_FILE  = 1  -> A regular file (source code, executable, text file, etc.)
 *   TYPE_DIR   = 2  -> A directory / folder
 *   TYPE_OTHER = 3  -> Special files (shortcuts, devices, sockets)
 * ========================================================================= */
typedef enum {
    TYPE_FILE  = 1,
    TYPE_DIR   = 2,
    TYPE_OTHER = 3
} Filetype;

/* =========================================================================
 * 2. Entry: Represents a single item found on the disk (An "Index Card").
 * -------------------------------------------------------------------------
 * Each item discovered during a scan gets its own Entry struct:
 *   - type:   Is it a regular file or a folder?
 *   - folder: The path to the folder where it lives (e.g. "./docs").
 *   - file:   The name of the file itself (e.g. "sharus.exe").
 * ========================================================================= */
typedef struct {
    Filetype type;     /* TYPE_FILE (1), TYPE_DIR (2), or TYPE_OTHER (3) */
    char folder[256];  /* Up to 256 characters for the folder path */
    char file[64];     /* Up to 64 characters for the file or folder name */
} Entry;

/* =========================================================================
 * 3. Database: Our in-memory catalog of all scanned items (The "Binder Box").
 * -------------------------------------------------------------------------
 *   - entries:  A pointer to a dynamically allocated array of Entry cards in RAM.
 *   - capacity: Total number of card slots currently allocated in RAM.
 *   - count:    Number of slots currently filled with real discovered items.
 * ========================================================================= */
typedef struct {
    Entry *entries;    /* Address in RAM where our array of Entry cards lives */
    int capacity;      /* Total card slots allocated (e.g. 50,000) */
    int count;         /* Number of cards actually used so far */
} Database;

/* =========================================================================
 * 4. FilterRule (Function Pointer):
 * -------------------------------------------------------------------------
 * A "Function Pointer" allows us to pass a function as an argument into
 * another function (like passing a recipe card to a chef).
 *
 * Any function matching this shape can be used as a filter rule:
 *   - Takes:   An Entry card as input.
 *   - Returns: bool -> 'true' to KEEP the item, 'false' to DISCARD it.
 * ========================================================================= */
typedef bool (*FilterRule)(Entry);

/* =========================================================================
 * Function Prototypes (The Menu of Available Functions)
 * ========================================================================= */

/* Step 1: Create a brand new, empty database in RAM */
Database *mkdatabase(void);

/* Step 2: Add a single Entry card into the database (expands if full) */
bool addtodb(Database *db, Entry new_entry);

/* Step 3: Recursively scan a folder and all its subfolders */
bool adddir(Database *db, const char *folder_path);

/* Step 4: Sift through a database using any FilterRule (e.g., is_file, is_binary) */
Database *filter(Database *input, FilterRule rule);

/* Rules you can pass into filter(): */
bool is_file(Entry e);    /* Rule: Keep only regular files, drop folders */
bool is_binary(Entry e);  /* Rule: Keep only real executable binaries (Windows MZ or Linux ELF) */

/* Step 5: Print the database items to the terminal in a clean table */
void showdb(const Database *db);

/* Step 6: Free all heap memory allocated by the database to prevent memory leaks */
void destroydb(Database *db);

#endif /* SHARUS_H */
