# Software Design Document (SDD)
## Project Name: Sharus Antivirus
**Document Version:** 2.0.0  
**Status:** Updated (Detailed Data Structures & Upcoming Algorithms)  
**Author:** Shreyans Dey & Antigravity  

---

## 1. Core Data Structures & Memory Footprints

### 1.1 `Entry` Struct (The Index Card)
Represents a single discovered filesystem item:

```c
typedef enum {
    TYPE_FILE  = 1,
    TYPE_DIR   = 2,
    TYPE_OTHER = 3
} Filetype;

typedef struct {
    Filetype type;     /* 4 bytes (Enum representation in C) */
    char folder[256];  /* 256 bytes for directory path */
    char file[64];     /* 64 bytes for file or folder name */
} Entry;
```
* **Memory Footprint per Entry:** $4 + 256 + 64 = 324 \text{ bytes}$.
* **Alignment Padding:** MinGW pads this to 328 bytes for 8-byte CPU alignment.

### 1.2 `Database` Struct (The In-Memory Binder)
Holds our array of dynamically allocated `Entry` cards:

```c
typedef struct {
    Entry *entries;    /* 8 bytes (64-bit pointer) */
    int capacity;      /* 4 bytes (e.g. 50,000)    */
    int count;         /* 4 bytes (current count)  */
} Database;
```
* **Memory Footprint of Struct:** 16 bytes.
* **RAM allocated for 50,000 entries:** $50,000 \times 328 \text{ bytes} \approx 16.4 \text{ MB}$.
* Because the raw database is filtered down into a smaller binary database (typically $< 500$ binaries), total steady-state RAM consumption is under **5 MB**!

---

## 2. Upcoming Subsystems & Algorithms

### 2.1 Threat Signature Hash Lookup (`ThreatRecord`)
To match files against known malware hashes without slow string comparisons:

```c
typedef struct {
    char sha256[65];        /* 64 hex characters + null terminator */
    char malware_name[64];  /* e.g., "Trojan:Win32/Wacatac.B!ml"  */
    int severity;           /* 1 = Low, 2 = Medium, 3 = Critical   */
} ThreatRecord;
```

#### Constant-Time Lookup Algorithm:
1. `threats.db` is loaded into a sorted in-memory array at startup.
2. When a binary is scanned, its SHA-256 hash is calculated in 64 KB streaming blocks.
3. A binary search (`bsearch`) matches the hash in $O(\log n)$ time. On a database of 100,000 threats, lookup takes only **17 CPU comparisons**!

---

### 2.2 Shannon Entropy Algorithm (Detecting Packed / Encrypted Malware)
Malware authors use packers (like UPX) and crypters to disguise their malicious code as random garbage. 
Legitimate executable code has regular byte patterns (entropy $\approx 5.5 - 6.5$). Encrypted malware code looks like pure random noise (entropy $> 7.2$).

#### Mathematical Formula:
$$H = -\sum_{i=0}^{255} p_i \log_2(p_i)$$

#### Pure C Implementation:
```c
#include <math.h>

double calculate_entropy(const unsigned char *data, size_t size) {
    if (size == 0) return 0.0;

    /* 1. Count frequency of each byte (0 to 255) */
    unsigned long freq[256] = {0};
    for (size_t i = 0; i < size; i++) {
        freq[data[i]]++;
    }

    /* 2. Compute Shannon Entropy sum */
    double entropy = 0.0;
    for (int i = 0; i < 256; i++) {
        if (freq[i] > 0) {
            double p = (double)freq[i] / (double)size;
            entropy -= p * (log(p) / log(2.0));
        }
    }

    return entropy; /* Range: 0.0 (completely uniform) to 8.0 (completely random) */
}
```

---

### 2.3 Windows PE (Portable Executable) Header Analysis
To inspect Windows binaries without executing them:

```
+-----------------------------------------------------------+
| IMAGE_DOS_HEADER                                          |
| e_magic: 0x5A4D ('MZ')                                    |
| e_lfanew: Offset to PE Signature (e.g. 0x000000E0)        |
+-----------------------------------------------------------+
                             |
                             v
+-----------------------------------------------------------+
| IMAGE_NT_HEADERS                                          |
| Signature: 0x00004550 ("PE\0\0")                          |
| FileHeader: Architecture (x86 vs x64), NumberOfSections   |
| OptionalHeader: AddressOfEntryPoint, ImageBase            |
+-----------------------------------------------------------+
                             |
                             v
+-----------------------------------------------------------+
| Section Headers (.text, .data, .rsrc)                    |
| - VirtualSize vs SizeOfRawData (Packer detection)         |
| - Characteristics (IMAGE_SCN_MEM_EXECUTE | WRITE)         |
+-----------------------------------------------------------+
```

#### Suspicious Flags to Catch:
1. **Writable & Executable Sections:** If `.text` has both `WRITE` and `EXECUTE` permissions, it can modify its own code at runtime (self-modifying malware!).
2. **Missing Imports:** A GUI application that imports zero APIs from `kernel32.dll` or `user32.dll` is almost certainly a packed dropper.

---

### 2.4 Quarantine Neutralization Algorithm (XOR Scrambler)
When an infected file is detected, we neutralize it immediately:

```c
bool quarantine_file(const char *source_path, const char *quarantine_folder) {
    /* 1. Open source file in read-write binary mode */
    FILE *f = fopen(source_path, "r+b");
    if (!f) return false;

    /* 2. Read the first 16 bytes */
    unsigned char header[16];
    size_t n = fread(header, 1, 16, f);
    if (n < 2) { fclose(f); return false; }

    /* 3. XOR Scramble the magic bytes with key 0xAA
     *    'M' (0x4D) ^ 0xAA = 0xE7
     *    'Z' (0x5A) ^ 0xAA = 0xF0
     *    Windows now sees 0xE7 0xF0 and REFUSES to execute it! */
    for (size_t i = 0; i < n; i++) {
        header[i] ^= 0xAA;
    }

    /* 4. Write scrambled bytes back to byte 0 */
    fseek(f, 0, SEEK_SET);
    fwrite(header, 1, n, f);
    fclose(f);

    /* 5. Move the file into .sharus_quarantine/ with .quarantine extension */
    char dest_path[512];
    snprintf(dest_path, sizeof(dest_path), "%s/threat_%u.quarantine", 
             quarantine_folder, (unsigned int)time(NULL));
    rename(source_path, dest_path);

    return true;
}
```

---

## 3. Memory Safety & Coding Guidelines
1. **No `strcpy` or `sprintf`:** Always use bounded variants (`strncpy`, `snprintf`) with explicit buffer length constraints.
2. **Double-Free Prevention:** Whenever `free(ptr)` is called, immediately follow with `ptr = NULL;`.
3. **Graceful Stream Cleanup:** Every `fopen` must have an associated `fclose`, verified through RAII-style exit patterns.
