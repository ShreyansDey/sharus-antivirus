# Software Design Document (SDD)
## Project Name: Sharus Antivirus
**Document Version:** 1.0.0  
**Target Platform:** Windows x86_64 (MinGW-w64 / MSVC Compatible)  

---

## 1. Data Structure Definitions

### 1.1 Core Primitives & Aliases
```c
typedef unsigned char      int8;   /* 1 byte unsigned (byte/octet) */
typedef unsigned short int int16;  /* 2 bytes unsigned (word)       */
typedef unsigned int       int32;  /* 4 bytes unsigned (dword)      */
typedef unsigned long long int64;  /* 8 bytes unsigned (qword)      */

typedef int8 Dir[64];              /* Fixed 64-byte path string     */
typedef int8 File[32];             /* Fixed 32-byte filename string */
```

### 1.2 File Inventory Entry (`Entry`)
```c
struct s_entry {
    Dir  dir;    /* Containing folder path (null-terminated) */
    File file;   /* Filename string (null-terminated)        */
};
typedef struct s_entry Entry;
```
*Memory Footprint:* $64 + 32 = 96\text{ bytes per entry}$.  
*At 50,000 entries:* $50,000 \times 96\text{ bytes} \approx 4.8\text{ MB RAM}$.

### 1.3 Inventory Database (`Database`)
```c
struct s_database {
    Entry *entries;   /* Pointer to dynamically allocated contiguous array */
    int32 cap;        /* Maximum allocated capacity (multiples of Blocksize) */
    int32 num;        /* Currently stored entries count                      */
};
typedef struct s_database Database;
```

### 1.4 Signature Definition (`Signature`)
```c
struct s_signature {
    char   *name;       /* Threat identifier (e.g. "Trojan.Win32.Generic") */
    int8   *pattern;    /* Raw byte array to match                         */
    int16  len;         /* Byte count of pattern                           */
    int32  offset;      /* Specific offset (-1 for search anywhere)        */
    struct s_signature *next; /* Linked list pointer                       */
};
typedef struct s_signature Signature;
```

---

## 2. Core Function Specifications & Algorithms

### 2.1 Database Operations
* **`Database mkdatabase(void);`**  
  *Behavior:* Allocates initial array of `Blocksize * sizeof(Entry)` on the heap. Zeroes memory via `memset()`. Initializes `num = 0`, `cap = Blocksize`.
* **`Database addtodb(Database db, Entry e);`**  
  *Behavior:* If `db.num == db.cap`, expands array via `realloc(db.entries, (cap + Blocksize) * sizeof(Entry))`. Copies `e` to `db.entries[db.num++]`. Returns updated struct.
* **`void destroydb(Database db);`**  
  *Behavior:* Frees heap memory via `free(db.entries)`. Resets `cap = 0`, `num = 0`.
* **`void showdb(Database db);`**  
  *Behavior:* Prints table summary and loops through `0 .. num-1` printing filename and folder paths.

### 2.2 Directory Ingestion (`adddir`)
* **`bool adddir(Database *db, int8 *path);`**  
  *Algorithm:*
  ```text
  1. dir = opendir((char *)path)
  2. If dir == NULL -> return false
  3. While (entry = readdir(dir)) != NULL:
     a. If entry->d_name is "." or ".." -> skip
     b. Clear Entry e with memset
     c. Copy path to e.dir
     d. Copy entry->d_name to e.file
     e. Call *db = addtodb(*db, e)
  4. closedir(dir)
  5. return true
  ```

---

## 3. Planned Engine Specifications (Next Phases)

### 3.1 Streaming File Scanner (`scan_file`)
```c
typedef enum {
    SCAN_CLEAN = 0,
    SCAN_INFECTED = 1,
    SCAN_ERROR = -1
} ScanResult;

ScanResult scan_file(const char *filepath, Signature *sig_db);
```
* **Sliding Window Algorithm:**
  1. Open file: `fd = open(filepath, O_RDONLY | O_BINARY)`.
  2. Maintain a circular overlap: read chunk $N$.
  3. Search for signature occurrences using multi-pattern Boyer-Moore or rolling hash.
  4. Preserve the last $M-1$ bytes of chunk $N$ (where $M$ is max signature length) at the start of chunk $N+1$ to catch boundary crossings.
  5. Repeat until EOF.

### 3.2 Real-Time Watcher (`start_file_watcher`)
```c
bool start_file_watcher(const char *target_dir, Database *db, void (*on_threat)(Entry *e));
```
* Spawns an asynchronous worker thread using Win32 API `CreateThread`.
* Calls `ReadDirectoryChangesW` in a continuous event loop.
* On new file creation/modification: Immediately dispatches `scan_file()`.

