#include "sharus.h"

/* ============================================================
 * STEP 1: Create a new database in computer memory (RAM)
 * ============================================================ */
Database *mkdatabase(void) {

    /* 1. Allocate memory for the database control box */
    Database *db = (Database *)malloc(sizeof(Database));
    if (!db) {
        printf("Error: Could not allocate memory for database!\n");
        return NULL;
    }

    /* 2. Start with 0 files found and room for 50,000 files */
    db->count = 0;
    db->capacity = INITIAL_CAPACITY;

    /* 3. Allocate memory for the 50,000 file slots */
    size_t memory_needed = db->capacity * sizeof(Entry);
    db->entries = (Entry *)malloc(memory_needed);
    if (!db->entries) {
        printf("Error: Could not allocate memory for entries!\n");
        free(db);
        return NULL;
    }

    /* 4. Zero-out the memory so everything is fresh and clean */
    memset(db->entries, 0, memory_needed);

    return db;
}

/* ============================================================
 * STEP 2: Add a single file entry into our database
 * ============================================================ */
bool addtodb(Database *db, Entry new_entry) {
    if (!db) return false;

    /* If our database runs out of room, make it bigger by 50,000 more slots */
    if (db->count == db->capacity) {
        int new_capacity = db->capacity + INITIAL_CAPACITY;
        size_t new_size = new_capacity * sizeof(Entry);

        Entry *expanded = (Entry *)realloc(db->entries, new_size);
        if (!expanded) {
            printf("Error: Failed to expand database memory!\n");
            return false;
        }

        db->entries = expanded;
        db->capacity = new_capacity;
    }

    /* Save the file entry at the next open slot */
    db->entries[db->count] = new_entry;
    db->count++;

    return true;
}

/* ============================================================
 * STEP 3: Scan a directory and add all its files to the database
 * ============================================================ */
bool adddir(Database *db, const char *folder_path) {
    if (!db || !folder_path) return false;

    /* 1. Open the folder */
    DIR *folder = opendir(folder_path);
    if (!folder) {
        printf("Could not open folder: %s\n", folder_path);
        return false;
    }

    struct dirent *item;
    Entry entry;

    /* 2. Read each file inside the folder one by one */
    while ((item = readdir(folder)) != NULL) {
        /* Skip "." (current folder) and ".." (parent folder) */
        if (strcmp(item->d_name, ".") == 0 || strcmp(item->d_name, "..") == 0) {
            continue;
        }

        /* 3. Clear our temporary entry card */
        memset(&entry, 0, sizeof(Entry));

        /* 4. Copy the folder path and file name into the card */
        strncpy(entry.folder, folder_path, sizeof(entry.folder) - 1);
        strncpy(entry.file, item->d_name, sizeof(entry.file) - 1);

        /* 5. Add this file into our database list */
        addtodb(db, entry);
    }

    /* 6. Close the folder when done */
    closedir(folder);
    return true;
}

/* ============================================================
 * STEP 4: Print all scanned files onto the screen
 * ============================================================ */
void showdb(const Database *db) {
    if (!db) return;

    printf("\n=== Sharus Antivirus Scan Results ===\n");
    printf("Capacity in RAM : %d slots\n", db->capacity);
    printf("Total Files Found: %d\n", db->count);
    printf("------------------------------------\n");
    printf("%-30s %s\n", "FILE NAME", "FOLDER");
    printf("------------------------------------\n");

    for (int i = 0; i < db->count; i++) {
        printf("%-30s %s\n", db->entries[i].file, db->entries[i].folder);
    }
    printf("====================================\n\n");
}

/* ============================================================
 * STEP 5: Free all allocated memory when we finish
 * ============================================================ */
void destroydb(Database *db) {
    if (!db) return;

    /* Free the list of files */
    if (db->entries) {
        free(db->entries);
    }

    /* Free the database box itself */
    free(db);
}

/* ============================================================
 * MAIN: The entry point of our program
 * ============================================================ */
int main(int argc, char *argv[]) {
    /* If user didn't tell us which folder to scan, show a friendly guide */
    if (argc < 2) {
        printf("=======================================\n");
        printf("      Sharus Antivirus File Scanner     \n");
        printf("=======================================\n");
        printf("Usage:\n");
        printf("  .\\sharus.exe <folder_path>\n\n");
        printf("Examples:\n");
        printf("  .\\sharus.exe .        (Scan current folder)\n");
        printf("  .\\sharus.exe docs     (Scan docs folder)\n");
        printf("  .\\sharus.exe C:\\      (Scan C drive)\n");
        printf("=======================================\n");
        return 1;
    }

    const char *folder_to_scan = argv[1];

    /* 1. Create our database in memory */
    Database *db = mkdatabase();
    if (!db) return 1;

    /* 2. Scan the directory specified by the user */
    adddir(db, folder_to_scan);

    /* 3. Show the scan results */
    showdb(db);

    /* 4. Clean up our memory */
    destroydb(db);

    return 0;
}
