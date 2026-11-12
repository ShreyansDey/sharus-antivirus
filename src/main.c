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
    /* 1. If user didn't specify arguments, print a helpful guide */
    if (argc < 2) {
        printf("====================================================\n");
        printf("           Sharus Antivirus Engine v0.2             \n");
        printf("====================================================\n");
        printf("Usage:\n");
        printf("  .\\sharus.exe <folder_path>          (Scan folder for threats)\n");
        printf("  .\\sharus.exe --hash <file_path>     (Compute SHA-256 hash)\n");
        printf("  .\\sharus.exe --entropy <file_path>  (Compute Shannon Entropy score)\n");
        printf("  .\\sharus.exe --pe <file_path>       (X-ray Windows .exe PE headers)\n");
        printf("  .\\sharus.exe --sync-pg              (Sync threats from PostgreSQL)\n\n");
        printf("Examples:\n");
        printf("  .\\sharus.exe samples                (Scan samples folder)\n");
        printf("  .\\sharus.exe --hash README.md       (Hash single file)\n");
        printf("  .\\sharus.exe --entropy sharus.exe   (Analyze file randomness)\n");
        printf("  .\\sharus.exe --pe sharus.exe        (Inspect PE sections & W^X)\n");
        printf("  .\\sharus.exe --sync-pg              (Pull threats from pgAdmin)\n");
        printf("====================================================\n");
        return 1;
    }

    /* 2. Check if user wants to X-ray a Windows PE executable */
    if (strcmp(argv[1], "--pe") == 0) {
        if (argc < 3) {
            printf("[ERROR] Missing file path. Usage: .\\sharus.exe --pe <file_path>\n");
            return 1;
        }
        PEAnalysisResult pe = analyze_pe_file(argv[2], true);
        if (!pe.is_valid_pe) {
            printf("[INFO] '%s' is not a valid Windows PE (.exe / .dll) file.\n", argv[2]);
            return 1;
        }
        return 0;
    }

    /* 3. Check if user wants to calculate file entropy */
    if (strcmp(argv[1], "--entropy") == 0) {
        if (argc < 3) {
            printf("[ERROR] Missing file path. Usage: .\\sharus.exe --entropy <file_path>\n");
            return 1;
        }
        const char *filepath = argv[2];
        double entropy = calculate_file_entropy(filepath);
        if (entropy < 0.0) {
            printf("[ERROR] Failed to open or analyze file: %s (does it exist?)\n", filepath);
            return 1;
        }

        printf("====================================================\n");
        printf("          Shannon Information Entropy Analysis       \n");
        printf("====================================================\n");
        printf("Target File    : %s\n", filepath);
        printf("Entropy Score  : %.4f / 8.0000 bits per byte\n", entropy);
        if (is_packed_entropy(entropy)) {
            printf("Classification : [SUSPICIOUS] Heavily Packed / Encrypted! ⚠️\n");
            printf("Threat Warning : High likelihood of obfuscated zero-day payload.\n");
        } else if (entropy > 6.0) {
            printf("Classification : [NORMAL] Standard Compiled Executable Binary\n");
        } else {
            printf("Classification : [CLEAN] Normal Text Document or Source Code\n");
        }
        printf("====================================================\n");
        return 0;
    }

    /* 3. Check if user wants to sync signatures from PostgreSQL */
    if (strcmp(argv[1], "--sync-pg") == 0) {
        printf("[SYNC] Connecting to PostgreSQL Enterprise Database...\n");
        int res = system("powershell -ExecutionPolicy Bypass -File scripts/sync_postgres.ps1");
        return res;
    }

    /* 4. Check if user passed the --hash flag for direct file hashing */
    if (strcmp(argv[1], "--hash") == 0) {
        if (argc < 3) {
            printf("[ERROR] Missing file path. Usage: .\\sharus.exe --hash <file_path>\n");
            return 1;
        }
        const char *filepath = argv[2];
        char hex_hash[SHA256_HEX_LENGTH];

        printf("[HASHING] Computing cryptographic fingerprint for: %s\n", filepath);
        if (sha256_file(filepath, hex_hash)) {
            printf("====================================================\n");
            printf("Target File : %s\n", filepath);
            printf("SHA-256 Hash: %s\n", hex_hash);
            printf("Status      : Engine verified (NIST FIPS 180-4)\n");
            printf("====================================================\n");
            return 0;
        } else {
            printf("[ERROR] Failed to read or hash file: %s (does it exist?)\n", filepath);
            return 1;
        }
    }

    const char *folder_to_scan = argv[1];

    /* 3. Load known virus signatures from data/threats.db */
    ThreatDB *threats = load_threat_db("data/threats.db");
    if (!threats) {
        printf("[WARN] Running scan without signature database (data/threats.db not found)\n");
    }

    /* 4. Create the in-memory database */
    Database *db = mkdatabase();
    if (!db) {
        if (threats) free_threat_db(threats);
        return 1;
    }

    /* 5. Recursively crawl the directory tree and collect all items */
    adddir(db, folder_to_scan);

    /* 6. Filter the database: Keep all regular files (documents, scripts, binaries)
     *    and weed out intermediate empty directory paths. */
    Database *filtered_db = filter(db, is_file);
    if (!filtered_db) {
        if (threats) free_threat_db(threats);
        return 1;
    }

    /* 7. Run our cryptographic threat detection engine across all discovered files */
    if (threats) {
        scan_database(filtered_db, threats);
        free_threat_db(threats);
    } else {
        showdb(filtered_db);
    }

    /* 8. Release all database RAM cleanly */
    destroydb(filtered_db);

    return 0;
}

