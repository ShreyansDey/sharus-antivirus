#ifndef SHARUS_H
#define SHARUS_H

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdbool.h>
#include <dirent.h>

/* Initial number of files our database can hold */
#define INITIAL_CAPACITY 50000

/* ============================================================
 * 1. Entry: Represents a single file found on your disk.
 *    Example:
 *      folder = "docs"
 *      file   = "PRD.md"
 * ============================================================ */
typedef struct {
    char folder[64];   /* Name of the folder */
    char file[32];     /* Name of the file   */
} Entry;

/* ============================================================
 * 2. Database: Our in-memory catalog of all scanned files.
 * ============================================================ */
typedef struct {
    Entry *entries;    /* A big list of files in RAM */
    int capacity;      /* How much room we currently have (e.g. 50,000) */
    int count;         /* How many files we have actually found so far */
} Database;

/* ============================================================
 * Function Declarations (The tools our antivirus can use)
 * ============================================================ */

/* Create a new, empty database in memory */
Database *mkdatabase(void);

/* Add a single file entry into our database */
bool addtodb(Database *db, Entry new_entry);

/* Scan an entire folder and add all its files to the database */
bool adddir(Database *db, const char *folder_path);

/* Print all scanned files onto the screen */
void showdb(const Database *db);

/* Clean up memory when we are done */
void destroydb(Database *db);

#endif /* SHARUS_H */
