#include "sharus.h"

/* =========================================================================
 * SHARUS ANTIVIRUS - CLI Entry Point (src/main.c)
 * -------------------------------------------------------------------------
 * This is the conductor of our antivirus engine. It:
 *   1. Reads the target folder passed by the user from the command line.
 *   2. Initializes the database in RAM (mkdatabase).
 *   3. Recursively crawls the target folder (adddir).
 *   4. Runs the database through our filter engine (filter).
 *   5. Displays the clean scan results in a formatted table (showdb).
 *   6. Frees all memory before exiting cleanly (destroydb).
 * ========================================================================= */

int main(int argc, char *argv[]) {
    /* 1. If user didn't specify a folder path, print a helpful guide */
    if (argc < 2) {
        printf("====================================================\n");
        printf("           Sharus Antivirus Engine v0.2             \n");
        printf("====================================================\n");
        printf("Usage:\n");
        printf("  .\\sharus.exe <folder_path>\n\n");
        printf("Examples:\n");
        printf("  .\\sharus.exe .        (Scan current project)\n");
        printf("  .\\sharus.exe docs     (Scan docs folder)\n");
        printf("  .\\sharus.exe C:\\      (Scan entire C: drive)\n");
        printf("====================================================\n");
        return 1;
    }

    const char *folder_to_scan = argv[1];

    /* 2. Create the in-memory database */
    Database *db = mkdatabase();
    if (!db) return 1;

    /* 3. Recursively crawl the directory tree and collect all items */
    adddir(db, folder_to_scan);

    /* 4. Filter the database: Keep all regular files (documents, scripts, binaries)
     *    and weed out intermediate empty directory paths. */
    Database *filtered_db = filter(db, is_file);
    if (!filtered_db) return 1;

    /* 5. Render the scan results table to the console */
    showdb(filtered_db);

    /* 6. Release all allocated RAM cleanly */
    destroydb(filtered_db);

    return 0;
}

