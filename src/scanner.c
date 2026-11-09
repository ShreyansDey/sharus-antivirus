#include "sharus.h"

/* =========================================================================
 * SHARUS ANTIVIRUS - Scanner & Filter Engine Module (src/scanner.c)
 * -------------------------------------------------------------------------
 * This module is responsible for hunting, discovering, and inspecting files:
 *   1. Recursively traversing directory trees on disk (adddir).
 *   2. Filtering databases through custom testing rules (filter).
 *   3. Testing if an entry is a regular file (is_file).
 *   4. Reading raw magic bytes to detect real executable programs (is_binary).
 * ========================================================================= */

/* =========================================================================
 * adddir(): Recursively explore a folder and all its subfolders
 * ========================================================================= */
bool adddir(Database *db, const char *folder_path) {
    if (!db || !folder_path) return false;

    /* 1. Open the folder door */
    DIR *folder = opendir(folder_path);
    if (!folder) {
        /* If folder cannot be opened (e.g. locked or permission denied), skip it */
        return false;
    }

    struct dirent *item;
    Entry entry;

    /* 2. Read each item inside the directory until readdir() returns NULL */
    while ((item = readdir(folder)) != NULL) {
        /* Skip navigation links "." (current folder) and ".." (parent folder)
         * to prevent infinite circular loops. */
        if (strcmp(item->d_name, ".") == 0 || strcmp(item->d_name, "..") == 0) {
            continue;
        }

        /* 3. Reset our temporary Entry card to clean zeros */
        memset(&entry, 0, sizeof(Entry));

        /* 4. Copy the folder path and file name into our Entry card */
        strncpy(entry.folder, folder_path, sizeof(entry.folder) - 1);
        strncpy(entry.file, item->d_name, sizeof(entry.file) - 1);

        /* 5. Build the complete path string (e.g., "docs/PRD.md") */
        char full_path[512];
        snprintf(full_path, sizeof(full_path), "%s/%s", folder_path, item->d_name);

        /* 6. Use stat() to inspect the item's attributes on disk */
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

        /* 8. RECURSION: If this item is a subfolder, dive inside and explore it! */
        if (entry.type == TYPE_DIR) {
            adddir(db, full_path);
        }
    }

    /* 9. Close the folder door when finished */
    closedir(folder);
    return true;
}

/* =========================================================================
 * Rule A: is_file() - Test if an entry is a regular file
 * ========================================================================= */
bool is_file(Entry e) {
    return (e.type == TYPE_FILE);
}

/* =========================================================================
 * Rule B: is_binary() - The Magic Byte Program Detector
 * -------------------------------------------------------------------------
 * Checks if a file is a real executable program by reading byte 0 and byte 1:
 *   - Windows Executables (PE format):  Starts with 'M' 'Z' (0x4D, 0x5A).
 *   - Linux Executables (ELF format):   Starts with 0x7F 'E' 'L' 'F'.
 * ========================================================================= */
bool is_binary(Entry e) {
    /* 1. Only regular files can be binary programs (folders cannot) */
    if (e.type != TYPE_FILE) {
        return false;
    }

    /* 2. Assemble the full path to the file */
    char full_path[512];
    snprintf(full_path, sizeof(full_path), "%s/%s", e.folder, e.file);

    /* 3. Open the file in binary read mode ("rb") */
    FILE *f = fopen(full_path, "rb");
    if (!f) {
        return false; /* Cannot open (file might be locked or access denied) */
    }

    /* 4. Read the first 4 bytes */
    unsigned char magic[4] = {0};
    size_t bytes_read = fread(magic, 1, 4, f);
    fclose(f);

    if (bytes_read < 2) {
        return false; /* File is too small to be an executable */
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

    return false;
}

/* =========================================================================
 * filter(): The Kitchen Sifter / Pipeline Engine
 * -------------------------------------------------------------------------
 * Takes an input database and a testing rule (function pointer).
 * Creates a brand new database containing ONLY items that pass the rule.
 * Automatically destroys the old input database to prevent memory leaks.
 * ========================================================================= */
Database *filter(Database *input, FilterRule rule) {
    if (!input || !rule) return NULL;

    /* 1. Allocate a fresh new database for the filtered winners */
    Database *output = mkdatabase();
    if (!output) return NULL;

    /* 2. Test every item in the input database against our rule */
    for (int i = 0; i < input->count; i++) {
        if (rule(input->entries[i]) == true) {
            /* The rule said YES! Add it to the output database */
            addtodb(output, input->entries[i]);
        }
    }

    /* 3. Free the old unfiltered input database */
    destroydb(input);

    /* 4. Return the clean, filtered database */
    return output;
}

