#include "pe.h"
#include "entropy.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* =====================================================================================
 * SHARUS ANTIVIRUS - Windows PE Header X-Ray Engine (src/pe.c)
 * -------------------------------------------------------------------------------------
 * This module opens Windows executables (.exe / .dll) and dissects their internal
 * headers and sections without ever executing them.
 *
 * Security Invariant: Malware often corrupts header offsets intentionally to crash
 * naive antivirus parsers. Every fseek/fread here checks file boundaries strictly.
 * ===================================================================================== */

/* Maximum sections we allow in one file (prevents DoS on malformed headers) */
#define MAX_PE_SECTIONS 96
/* Safety cap for reading a single section into RAM (50 MB) */
#define MAX_SECTION_READ_BYTES (50 * 1024 * 1024)

/* Helper: Checks if a section name matches well-known malware packers / protectors */
static bool is_known_packer_name(const char *sec_name) {
    const char *packers[] = {
        "UPX0", "UPX1", "UPX2", ".aspack", ".adata",
        ".vmp0", ".vmp1", ".themida", ".enigma", ".packed"
    };
    int num_packers = sizeof(packers) / sizeof(packers[0]);

    for (int i = 0; i < num_packers; i++) {
        if (strcmp(sec_name, packers[i]) == 0) {
            return true;
        }
    }
    return false;
}

/* =====================================================================================
 * analyze_pe_file(): Dissects a Windows PE file and checks for heuristic red flags
 * ===================================================================================== */
PEAnalysisResult analyze_pe_file(const char *filepath, bool verbose) {
    PEAnalysisResult res;
    memset(&res, 0, sizeof(PEAnalysisResult));

    if (!filepath) return res;

    /* 1. Open the executable in binary read mode ("rb") */
    FILE *f = fopen(filepath, "rb");
    if (!f) return res;

    /* Determine total file size on disk using 64-bit offsets to prevent 2GB signed overflow */
    _fseeki64(f, 0, SEEK_END);
    int64_t file_size = _ftelli64(f);
    _fseeki64(f, 0, SEEK_SET);

    if (file_size < (int64_t)sizeof(PE_DOS_Header)) {
        fclose(f);
        return res;
    }

    /* 2. Read the 64-byte DOS Header at offset 0 */
    PE_DOS_Header dos_hdr;
    if (fread(&dos_hdr, sizeof(PE_DOS_Header), 1, f) != 1) {
        fclose(f);
        return res;
    }

    /* Verify Magic Bytes: Must start with 'MZ' (0x5A4D) */
    if (dos_hdr.e_magic != PE_DOS_MAGIC) {
        fclose(f);
        return res; /* Not a Windows executable */
    }

    /* Safety check: Ensure e_lfanew points inside the actual file (64-bit safe) */
    if ((uint64_t)dos_hdr.e_lfanew + 24ULL > (uint64_t)file_size) {
        fclose(f);
        return res;
    }

    /* 3. Jump to e_lfanew and verify the 4-byte 'PE\0\0' signature */
    _fseeki64(f, (int64_t)dos_hdr.e_lfanew, SEEK_SET);
    uint32_t nt_sig = 0;
    if (fread(&nt_sig, sizeof(uint32_t), 1, f) != 1 || nt_sig != PE_NT_SIGNATURE) {
        fclose(f);
        return res;
    }

    /* 4. Read the 20-byte COFF File Header */
    PE_File_Header file_hdr;
    if (fread(&file_hdr, sizeof(PE_File_Header), 1, f) != 1) {
        fclose(f);
        return res;
    }

    res.is_valid_pe = true;
    res.is_64bit = (file_hdr.machine == PE_MACHINE_X64);
    res.section_count = (file_hdr.number_of_sections <= MAX_PE_SECTIONS)
                            ? file_hdr.number_of_sections
                            : MAX_PE_SECTIONS;

    /* 5. Skip past the Optional Header to reach the Section Table */
    if (fseek(f, (long)file_hdr.size_of_optional_header, SEEK_CUR) != 0) {
        fclose(f);
        return res;
    }

    if (verbose) {
        printf("\n========================================================================\n");
        printf("                Sharus Windows PE Header X-Ray Analysis                 \n");
        printf("========================================================================\n");
        printf("Target File   : %s\n", filepath);
        printf("Architecture  : %s\n", res.is_64bit ? "64-bit (x64 / AMD64)" : "32-bit (x86)");
        printf("PE Offset     : 0x%08X (e_lfanew)\n", dos_hdr.e_lfanew);
        printf("Total Sections: %d\n", res.section_count);
        printf("------------------------------------------------------------------------\n");
        printf("%-10s %-12s %-10s %-10s %s\n", "SECTION", "RAW SIZE", "PERMS", "ENTROPY", "HEURISTIC STATUS");
        printf("------------------------------------------------------------------------\n");
    }

    /* 6. Loop through every Section Header (40 bytes each) */
    for (int i = 0; i < res.section_count; i++) {
        PE_Section_Header sec;
        if (fread(&sec, sizeof(PE_Section_Header), 1, f) != 1) {
            break;
        }

        /* Extract the 8-byte section name safely with a null terminator */
        char sec_name[9] = {0};
        memcpy(sec_name, sec.name, 8);

        /* Decode Read / Write / Execute permissions */
        bool r = (sec.characteristics & PE_SCN_MEM_READ) != 0;
        bool w = (sec.characteristics & PE_SCN_MEM_WRITE) != 0;
        bool x = (sec.characteristics & PE_SCN_MEM_EXECUTE) != 0;

        char perms[4];
        perms[0] = r ? 'R' : '-';
        perms[1] = w ? 'W' : '-';
        perms[2] = x ? 'X' : '-';
        perms[3] = '\0';

        /* Check Red Flag 1: W^X Violation (Both Writable AND Executable!) */
        bool wx_flag = (w && x);
        if (wx_flag) {
            res.has_wx_violation = true;
        }

        /* Check Red Flag 2: Known Malware Packer Section Name */
        bool packer_flag = is_known_packer_name(sec_name);
        if (packer_flag) {
            res.has_packer_section = true;
        }

        /* Check Red Flag 3: Calculate Shannon Entropy of this specific section (64-bit overflow safe) */
        double sec_entropy = 0.0;
        if (sec.size_of_raw_data > 0 &&
            sec.size_of_raw_data <= MAX_SECTION_READ_BYTES &&
            (uint64_t)sec.pointer_to_raw_data + (uint64_t)sec.size_of_raw_data <= (uint64_t)file_size) {

            /* Remember our place in the Section Table */
            int64_t saved_pos = _ftelli64(f);

            /* Jump to the section's raw bytes on disk */
            _fseeki64(f, (int64_t)sec.pointer_to_raw_data, SEEK_SET);
            uint8_t *sec_buf = (uint8_t *)malloc(sec.size_of_raw_data);
            if (sec_buf) {
                size_t read_len = fread(sec_buf, 1, sec.size_of_raw_data, f);
                sec_entropy = calculate_buffer_entropy(sec_buf, read_len);
                free(sec_buf);
            }

            /* Jump right back to the Section Table for the next iteration */
            _fseeki64(f, saved_pos, SEEK_SET);
        }

        if (sec_entropy > res.max_section_entropy) {
            res.max_section_entropy = sec_entropy;
        }

        bool high_ent = is_packed_entropy(sec_entropy);
        if (high_ent) {
            res.has_high_entropy_section = true;
        }

        if (verbose) {
            const char *status = "Normal";
            if (wx_flag)           status = "[ALERT] W^X Violation (Writable+Exec)!";
            else if (packer_flag)  status = "[ALERT] Known Packer Section!";
            else if (high_ent)     status = "[WARN]  High Entropy (Encrypted/Packed)";

            printf("%-10s %-12u %-10s %-10.2f %s\n",
                   sec_name, sec.size_of_raw_data, perms, sec_entropy, status);
        }
    }

    fclose(f);

    /* Overall Heuristic Verdict */
    res.is_suspicious = (res.has_wx_violation || res.has_packer_section || res.has_high_entropy_section);

    if (verbose) {
        printf("========================================================================\n");
        printf("PE Heuristic Verdict: %s\n",
               res.is_suspicious ? "[SUSPICIOUS] Malware Red Flags Detected!" : "[CLEAN] Standard Windows Binary");
        printf("========================================================================\n\n");
    }

    return res;
}

