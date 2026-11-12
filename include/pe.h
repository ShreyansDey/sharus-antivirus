#ifndef PE_H
#define PE_H

/* =====================================================================================
 * SHARUS ANTIVIRUS - Windows PE (Portable Executable) Parser Header (include/pe.h)
 * -------------------------------------------------------------------------------------
 * Every Windows program (.exe, .dll, .sys) is structured using Microsoft's PE format.
 * Think of it like an X-ray of a human body:
 *   1. DOS Header     (64 bytes at byte 0): Starts with 'MZ' and points to the NT Header.
 *   2. NT Header      (At offset e_lfanew): Starts with 'PE\0\0', tells us 32 vs 64-bit.
 *   3. Section Table  (40 bytes per section): Lists every organ (.text, .data, .rsrc).
 *
 * WHY WE PARSE THIS IN AN ANTIVIRUS:
 *   - Malware hides inside packed sections (UPX0, UPX1, .vmp0).
 *   - Self-modifying viruses mark sections as BOTH Writable + Executable (W^X violation).
 *   - Encrypted payloads inside a section cause Section Entropy >= 7.20.
 * ===================================================================================== */

#include <stdint.h>
#include <stdbool.h>

/* Magic signatures in little-endian format */
#define PE_DOS_MAGIC    0x5A4D      /* 'MZ' in memory (0x4D, 0x5A) */
#define PE_NT_SIGNATURE 0x00004550  /* 'PE\0\0' in memory */

/* CPU Architecture IDs */
#define PE_MACHINE_X86  0x014C      /* 32-bit Intel x86 */
#define PE_MACHINE_X64  0x8664      /* 64-bit AMD64 / x64 */

/* Section Permission Bitmasks (Characteristics field) */
#define PE_SCN_MEM_EXECUTE 0x20000000  /* Section contains runnable machine code */
#define PE_SCN_MEM_READ    0x40000000  /* Section can be read */
#define PE_SCN_MEM_WRITE   0x80000000  /* Section can be modified in RAM */

/* Pack structs tightly to 1-byte boundaries so they match exact disk bytes */
#pragma pack(push, 1)

typedef struct {
    uint16_t e_magic;       /* Must be 0x5A4D ('MZ') */
    uint8_t  unused[58];    /* Legacy MS-DOS stub fields */
    uint32_t e_lfanew;      /* Offset in bytes from start of file to 'PE\0\0' */
} PE_DOS_Header;

typedef struct {
    uint16_t machine;                 /* Target CPU (x86 vs x64) */
    uint16_t number_of_sections;      /* How many sections (.text, .data, etc.) */
    uint32_t time_date_stamp;         /* Unix timestamp when program was compiled */
    uint32_t pointer_to_symbol_table; /* Legacy debug info offset */
    uint32_t number_of_symbols;       /* Legacy debug symbol count */
    uint16_t size_of_optional_header; /* Size of Optional Header to skip past */
    uint16_t characteristics;         /* Flags (DLL vs EXE) */
} PE_File_Header;

typedef struct {
    char     name[8];                 /* Section name (e.g., ".text", ".rdata", "UPX0") */
    uint32_t virtual_size;            /* Size in RAM when loaded */
    uint32_t virtual_address;         /* Memory address relative to base */
    uint32_t size_of_raw_data;        /* Actual byte size on disk */
    uint32_t pointer_to_raw_data;     /* File offset on disk where section bytes live */
    uint32_t pointer_to_relocations;
    uint32_t pointer_to_linenumbers;
    uint16_t number_of_relocations;
    uint16_t number_of_linenumbers;
    uint32_t characteristics;         /* Read / Write / Execute permissions bitmask */
} PE_Section_Header;

#pragma pack(pop)

/* =====================================================================================
 * PEAnalysisResult: Summary returned after X-raying a Windows executable
 * ===================================================================================== */
typedef struct {
    bool   is_valid_pe;              /* True if valid Windows MZ + PE\0\0 executable */
    bool   is_64bit;                 /* True if x64, False if 32-bit x86 */
    int    section_count;            /* Number of sections inspected */
    bool   has_wx_violation;         /* Red Flag 1: Writable + Executable section */
    bool   has_packer_section;       /* Red Flag 2: Known packer name (UPX, VMP, etc.) */
    bool   has_high_entropy_section; /* Red Flag 3: Section entropy >= 7.20 */
    double max_section_entropy;      /* Highest entropy score found across all sections */
    bool   is_suspicious;            /* True if ANY heuristic red flag triggered */
} PEAnalysisResult;

/* =====================================================================================
 * Function Prototypes
 * ===================================================================================== */

/* X-rays a Windows .exe or .dll file on disk.
 * If verbose == true, prints a full visual table of every section, permissions, & entropy. */
PEAnalysisResult analyze_pe_file(const char *filepath, bool verbose);

#endif /* PE_H */

