#include "sharus.h"

/* =========================================================================
 * SHARUS ANTIVIRUS - Core Engine Implementation (sharus.c)
 * -------------------------------------------------------------------------
 * This file contains the actual code and logic for our antivirus scanner.
 * Every function is documented with plain-English explanations so you can
 * understand the purpose, inputs, and step-by-step logic of every line.
 * ========================================================================= */

/* =========================================================================
 * STEP 1: mkdatabase() - Create a new database in computer memory (RAM)
 * -------------------------------------------------------------------------
 * Why we need this:
 *   When the program starts, we need a place in RAM to store the file cards.
 *   This function allocates:
 *     1. A "control box" (the Database struct) holding capacity & count.
 *     2. A big list of 50,000 blank Entry cards.
 *
 * Returns:
 *   A pointer (Database *) with the memory address of the new database.
 * ========================================================================= */
Database *mkdatabase(void) {
    /* 1. Allocate memory on the heap for the database control box.
     *    malloc() asks Windows: "Please give me enough bytes for a Database struct." */
    Database *db = (Database *)malloc(sizeof(Database));
    if (!db) {
        printf("Error: Could not allocate memory for database!\n");
        return NULL;
    }

    /* 2. Initialize our counters:
     *    - count = 0 (We haven't found any files yet).
     *    - capacity = INITIAL_CAPACITY (We prepared space for 50,000 files). */
    db->count = 0;
    db->capacity = INITIAL_CAPACITY;

    /* 3. Calculate how many bytes we need to hold 50,000 Entry structs,
     *    then ask Windows for that memory block using malloc(). */
    size_t memory_needed = db->capacity * sizeof(Entry);
    db->entries = (Entry *)malloc(memory_needed);
    if (!db->entries) {
        printf("Error: Could not allocate memory for entries!\n");
        free(db); /* Clean up the control box if entries allocation failed */
        return NULL;
    }

    /* 4. Use memset() to write zeros across the entire allocated memory block.
     *    This ensures there is no leftover junk data from previous programs. */
    memset(db->entries, 0, memory_needed);

    /* 5. Return the memory address (pointer) to the caller. */
    return db;
}

/* =========================================================================
 * STEP 2: addtodb() - Add a single file card into our database
 * -------------------------------------------------------------------------
 * Why we need this:
 *   Every time our scanner finds a new file or folder, we call this function
 *   to store it in the next open slot in our entries array.
 *   If all 50,000 slots fill up, it automatically expands the memory!
 * ========================================================================= */
bool addtodb(Database *db, Entry new_entry) {
    if (!db) return false;

    /* Check if our database is full (count reached capacity).
     * If full, we expand it by another 50,000 slots using realloc(). */
    if (db->count == db->capacity) {
        int new_capacity = db->capacity + INITIAL_CAPACITY;
        size_t new_size = new_capacity * sizeof(Entry);

        /* realloc() asks Windows: "Please resize this memory block to new_size." */
        Entry *expanded = (Entry *)realloc(db->entries, new_size);
        if (!expanded) {
            printf("Error: Failed to expand database memory!\n");
            return false;
        }

        db->entries = expanded;
        db->capacity = new_capacity;
    }

    /* Store the new card at the current open slot: entries[count] */
    db->entries[db->count] = new_entry;

    /* Increment count so the next card goes into the following slot */
    db->count++;

    return true;
}

/* =========================================================================
 * STEP 3: adddir() - Recursively scan a folder and all its subfolders
 * -------------------------------------------------------------------------
 * How this works:
 *   1. opendir(): Opens the target folder on your hard drive.
 *   2. readdir(): Loops through every item inside the folder one by one.
 *   3. Skips "." (current folder) and ".." (parent folder) to avoid infinite loops.
 *   4. stat(): Inspects the item's metadata to check if it's a [DIR] or [FILE].
 *   5. addtodb(): Adds the item into our database.
 *   6. RECURSION: If the item is a subfolder, it calls adddir() on that subfolder!
 * ========================================================================= */
bool adddir(Database *db, const char *folder_path) {
    if (!db || !folder_path) return false;

    /* 1. Open the folder door */
    DIR *folder = opendir(folder_path);
    if (!folder) {
        /* If folder cannot be opened (e.g. access denied), skip it gracefully */
        return false;
    }

    struct dirent *item;
    Entry entry;

    /* 2. Read each item in the directory until readdir() returns NULL */
    while ((item = readdir(folder)) != NULL) {
        /* Skip "." (current directory) and ".." (parent directory) */
        if (strcmp(item->d_name, ".") == 0 || strcmp(item->d_name, "..") == 0) {
            continue;
        }

        /* 3. Reset our temporary Entry card to all zeros */
        memset(&entry, 0, sizeof(Entry));

        /* 4. Copy the folder path and file name into our Entry card */
        strncpy(entry.folder, folder_path, sizeof(entry.folder) - 1);
        strncpy(entry.file, item->d_name, sizeof(entry.file) - 1);

        /* 5. Build the complete path string (e.g. "docs/PRD.md" or "C:/Windows/notepad.exe") */
        char full_path[512];
        snprintf(full_path, sizeof(full_path), "%s/%s", folder_path, item->d_name);

        /* 6. Use stat() to inspect the file attributes on disk */
        struct stat st;
        if (stat(full_path, &st) == 0) {
            if (S_ISDIR(st.st_mode)) {
                entry.type = TYPE_DIR;   /* It is a directory / subfolder */
            } else if (S_ISREG(st.st_mode)) {
                entry.type = TYPE_FILE;  /* It is a regular file */
            } else {
                entry.type = TYPE_OTHER; /* Something else (symlink, device, etc.) */
            }
        }

        /* 7. Save this item into our database */
        addtodb(db, entry);

        /* 8. RECURSIVE CALL: If this item is a subfolder, dive inside it!
         *    By calling adddir() on full_path, it will explore all nested folders! */
        if (entry.type == TYPE_DIR) {
            adddir(db, full_path);
        }
    }

    /* 9. Close the folder door when finished */
    closedir(folder);
    return true;
}

/* =========================================================================
 * STEP 4: FILTER RULES (The "Tests" we give to our filter engine)
 * ========================================================================= */

/* -------------------------------------------------------------------------
 * Rule A: is_file()
 *   Returns true if the item is a regular file.
 *   Returns false if the item is a directory.
 * ------------------------------------------------------------------------- */
bool is_file(Entry e) {
    return (e.type == TYPE_FILE);
}

/* -------------------------------------------------------------------------
 * Rule B: is_binary() - The Antivirus Binary Detector!
 * -------------------------------------------------------------------------
 * How an antivirus detects real executable programs:
 *   Instead of guessing by file extensions (like .exe or .txt, which a hacker
 *   can easily rename), we open the file and read its "Magic Bytes" at byte 0.
 *
 * Magic Bytes:
 *   1. Windows Executables (PE format):
 *      Always start with 'M' 'Z' (0x4D, 0x5A) in the first 2 bytes.
 *   2. Linux Executables (ELF format):
 *      Always start with 0x7F, 'E', 'L', 'F' (0x7F, 0x45, 0x4C, 0x46).
 *
 * If the file matches either signature, it is a real executable binary!
 * ------------------------------------------------------------------------- */
bool is_binary(Entry e) {
    /* 1. Only regular files can be binaries (folders cannot) */
    if (e.type != TYPE_FILE) {
        return false;
    }

    /* 2. Assemble the full path to the file */
    char full_path[512];
    snprintf(full_path, sizeof(full_path), "%s/%s", e.folder, e.file);

    /* 3. Open the file in binary read mode ("rb").
     *    "rb" ensures Windows reads raw bytes without translating newlines. */
    FILE *f = fopen(full_path, "rb");
    if (!f) {
        return false; /* Cannot open (file might be locked or access denied) */
    }

    /* 4. Read the first 4 bytes of the file */
    unsigned char magic[4] = {0};
    size_t bytes_read = fread(magic, 1, 4, f);

    /* 5. Close the file immediately to free the file handle */
    fclose(f);

    /* If the file has less than 2 bytes, it is too small to be a program */
    if (bytes_read < 2) {
        return false;
    }

    /* Check 1: Is it a Windows Executable? (Starts with 'M' 'Z' -> 0x4D 0x5A) */
    if (magic[0] == 0x4D && magic[1] == 0x5A) {
        return true;
    }

    /* Check 2: Is it a Linux ELF Executable? (Starts with 0x7F 'E' 'L' 'F') */
    if (bytes_read >= 4 &&
        magic[0] == 0x7F && magic[1] == 'E' && magic[2] == 'L' && magic[3] == 'F') {
        return true;
    }

    /* If neither signature matched, it's a plain text, image, data file, etc. */
    return false;
}

/* =========================================================================
 * STEP 5: filter() - The Kitchen Sifter / Strainer Engine
 * -------------------------------------------------------------------------
 * How this works:
 *   1. Takes an input database (e.g. 281 raw files & folders).
 *   2. Takes a FilterRule function pointer (e.g. is_binary or is_file).
 *   3. Creates a brand new output database.
 *   4. Tests every item against the rule:
 *      - If rule returns true  -> item is kept and added to output.
 *      - If rule returns false -> item is ignored.
 *   5. Frees the old unfiltered input database to save RAM.
 *   6. Returns the shiny, clean filtered database!
 * ========================================================================= */
Database *filter(Database *input, FilterRule rule) {
    if (!input || !rule) return NULL;

    /* 1. Allocate a fresh new database for the filtered winners */
    Database *output = mkdatabase();
    if (!output) return NULL;

    /* 2. Walk through every item in the input database */
    for (int i = 0; i < input->count; i++) {
        /* Ask our rule function: "Should we keep this item?" */
        if (rule(input->entries[i]) == true) {
            /* YES! Add this winning card into our output database */
            addtodb(output, input->entries[i]);
        }
    }

    /* 3. Free the old unfiltered database to prevent memory leaks */
    destroydb(input);

    /* 4. Return the new filtered database */
    return output;
}

/* =========================================================================
 * STEP 6: showdb() - Print all scanned items to the terminal
 * -------------------------------------------------------------------------
 * Displays our database in a clean, human-readable ASCII table.
 * ========================================================================= */
void showdb(const Database *db) {
    if (!db) return;

    printf("\n=== Sharus Antivirus Scan Results ===\n");
    printf("Capacity in RAM  : %d slots\n", db->capacity);
    printf("Total Items Found: %d\n", db->count);
    printf("------------------------------------------------------------\n");
    printf("%-8s %-32s %s\n", "TYPE", "FILE NAME", "FOLDER");
    printf("------------------------------------------------------------\n");

    /* Loop through every item in our database and print it */
    for (int i = 0; i < db->count; i++) {
        const char *type_str = (db->entries[i].type == TYPE_DIR) ? "[DIR] " : "[FILE]";
        printf("%-8s %-32s %s\n", type_str, db->entries[i].file, db->entries[i].folder);
    }
    printf("============================================================\n\n");
}

/* =========================================================================
 * STEP 7: destroydb() - Free all allocated heap memory
 * -------------------------------------------------------------------------
 * In C, any memory allocated with malloc() or realloc() must be freed
 * with free() when the program is done. This prevents memory leaks.
 * ========================================================================= */
void destroydb(Database *db) {
    if (!db) return;

    /* 1. Free the array of Entry cards */
    if (db->entries) {
        free(db->entries);
    }

    /* 2. Free the Database control box itself */
    free(db);
}

/* =========================================================================
 * MAIN: Program Entry Point
 * -------------------------------------------------------------------------
 * Usage:
 *   .\sharus.exe <folder_path>
 *
 * Example:
 *   .\sharus.exe .        (Scan current project for binaries)
 *   .\sharus.exe C:\      (Scan entire C: drive)
 * ========================================================================= */
int main(int argc, char *argv[]) {
    /* 1. If the user didn't specify a folder path, print a friendly help banner */
    if (argc < 2) {
        printf("====================================================\n");
        printf("           Sharus Antivirus Engine v0.1             \n");
        printf("====================================================\n");
        printf("Usage:\n");
        printf("  .\\sharus.exe <folder_path>\n\n");
        printf("Examples:\n");
        printf("  .\\sharus.exe .        (Scan current folder)\n");
        printf("  .\\sharus.exe docs     (Scan docs folder)\n");
        printf("  .\\sharus.exe C:\\      (Scan C drive)\n");
        printf("====================================================\n");
        return 1;
    }

    const char *folder_to_scan = argv[1];

    /* 2. Create our database in memory */
    Database *db = mkdatabase();
    if (!db) return 1;

    /* 3. Recursively crawl the directory tree and collect all files & folders */
    adddir(db, folder_to_scan);

    /* 4. FILTERING:
     *    Pass the database through our filter engine using the 'is_binary' rule!
     *    This ignores all markdown, text, source code, and directories,
     *    and keeps ONLY real executable binaries (.exe / ELF)! */
    Database *filtered_db = filter(db, is_binary);
    if (!filtered_db) return 1;

    /* 5. Display the filtered scan results */
    showdb(filtered_db);

    /* 6. Clean up all allocated memory */
    destroydb(filtered_db);

    return 0;
}
