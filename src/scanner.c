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
/* Maximum folder nesting depth to prevent Stack Overflow from circular junctions */
#define MAX_SCAN_DEPTH 64

/* Internal recursive helper with depth tracking */
static bool adddir_depth(Database *db, const char *folder_path, int depth) {
    if (!db || !folder_path || depth > MAX_SCAN_DEPTH) return false;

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

        /* 4. Safely copy the folder path and file name into our Entry card (no truncation) */
        snprintf(entry.folder, sizeof(entry.folder), "%s", folder_path);
        snprintf(entry.file, sizeof(entry.file), "%s", item->d_name);

        /* 5. Build the complete path string (e.g., "docs/PRD.md") */
        char full_path[1024];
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

        /* 8. RECURSION: If this item is a subfolder, dive inside (bounded by MAX_SCAN_DEPTH) */
        if (entry.type == TYPE_DIR) {
            adddir_depth(db, full_path, depth + 1);
        }
    }

    /* 9. Close the folder door when finished */
    closedir(folder);
    return true;
}

bool adddir(Database *db, const char *folder_path) {
    return adddir_depth(db, folder_path, 0);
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
    char full_path[1024];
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

/* =========================================================================
 * scan_database(): The Antivirus Threat Engine Execution Loop
 * -------------------------------------------------------------------------
 * Computes the SHA-256 cryptographic hash of every discovered file and
 * cross-references it against data/threats.db in real-time.
 * Returns the total count of malicious threats detected.
 * ========================================================================= */
int scan_database(const Database *db, const ThreatDB *threats) {
    if (!db || !threats) return 0;

    int threats_found = 0;
    int clean_files = 0;

    printf("\n====================================================================\n");
    printf("               Sharus Antivirus Threat Scanner Engine               \n");
    printf("====================================================================\n");
    printf("Threat Signatures Active : %d\n", threats->count);
    printf("Target Files to Inspect  : %d\n", db->count);
    printf("--------------------------------------------------------------------\n");
    printf("%-9s %-32s %-20s %s\n", "RESULT", "FILE NAME", "THREAT FAMILY", "SEVERITY");
    printf("--------------------------------------------------------------------\n");

    for (int i = 0; i < db->count; i++) {
        char full_path[1024];
        snprintf(full_path, sizeof(full_path), "%s/%s", db->entries[i].folder, db->entries[i].file);

        char file_hash[SHA256_HEX_LENGTH];

        /* Calculate streaming SHA-256 fingerprint */
        if (sha256_file(full_path, file_hash)) {
            const ThreatSignature *sig = check_threat(threats, file_hash);
            double entropy = calculate_file_entropy(full_path);
            bool binary = is_binary(db->entries[i]);
            PEAnalysisResult pe = binary ? analyze_pe_file(full_path, false) : (PEAnalysisResult){0};

            if (sig) {
                threats_found++;
                const char *sev_str = "LOW";
                if (sig->severity == 2) sev_str = "MEDIUM";
                else if (sig->severity == 3) sev_str = "CRITICAL";

                printf("[THREAT]  %-32s %-20s %s\n", db->entries[i].file, sig->name, sev_str);
            } else if (binary && is_packed_entropy(entropy)) {
                /* Heuristic Zero-Day Alert: Executable is not in database, but has high entropy (packed/encrypted) */
                threats_found++;
                printf("[SUSPECT] %-32s %-20s %s (Entropy: %.2f)\n", 
                       db->entries[i].file, "Heuristic.Packed.Exe", "HIGH (Obfuscated)", entropy);
            } else if (pe.is_valid_pe && pe.is_suspicious) {
                /* PE Structural Red Flag: W^X violation, known packer section, or high-entropy section */
                threats_found++;
                const char *reason = pe.has_wx_violation ? "Heuristic.PE.WX" :
                                     pe.has_packer_section ? "Heuristic.PE.Packer" : "Heuristic.PE.Entropy";
                printf("[SUSPECT] %-32s %-20s %s (MaxSecEnt: %.2f)\n",
                       db->entries[i].file, reason, "HIGH (PE Anomaly)", pe.max_section_entropy);
            } else {
                clean_files++;
                /* For clean files, show status and name */
                printf("[CLEAN]   %-32s %-20s %s (Entropy: %.2f)\n", 
                       db->entries[i].file, "-", "Safe", (entropy >= 0.0 ? entropy : 0.0));
            }
        } else {
            /* File was unreadable (permission locked or deleted during scan) */
            printf("[SKIPPED] %-32s %-20s %s\n", db->entries[i].file, "Unreadable", "N/A");
        }
    }

    printf("====================================================================\n");
    printf("Scan Summary:\n");
    printf("  Files Inspected : %d\n", clean_files + threats_found);
    printf("  Clean Files     : %d\n", clean_files);
    printf("  Threats Detected: %d\n", threats_found);

    if (threats_found > 0) {
        printf("\n>>> WARNING: %d Malicious Threat(s) Found! System is at risk! <<<\n", threats_found);
    } else {
        printf("\n>>> All files verified clean. No malware signatures matched. <<<\n");
    }
    printf("====================================================================\n\n");

    return threats_found;
}

