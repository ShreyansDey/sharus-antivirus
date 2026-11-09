# Software Architecture Document (SAD)
## Project Name: Sharus Antivirus
**Document Version:** 2.0.0  
**Status:** Updated (Post-Tutorial Independent Architecture)  
**Author:** Shreyans Dey & Antigravity  

---

## 1. System Overview & Architectural Style

Sharus is designed as a **Modular Pipes-and-Filters Security Pipeline** written in ISO C11. 
The architecture enforces strict separation between:
1. **The Discovery Layer (Crawler):** Locates files across disk hierarchies.
2. **The Sifter Layer (Filter Engine):** Separates executable candidates from plain data.
3. **The Analysis Layer (Inspection Engines):** Multi-tiered analysis (Hash Lookup, PE Parser, Entropy Calculation, Byte Signatures).
4. **The Action Layer (Remediation):** Reporting, logging, and quarantine neutralization.

```
                          +-------------------------------+
                          |   Target Directory / Drive    |
                          +---------------+---------------+
                                          |
                                          v
                      [ Subsystem 1: Recursive Crawler ]
                                (adddir / stat)
                                          |
                                          v
                        +-----------------------------------+
                        |   Raw In-Memory Database (db)     |
                        |      (Files, Folders, Symlinks)   |
                        +-----------------+-----------------+
                                          |
                                          v
                        [ Subsystem 2: Filter Engine ]
                               (is_binary / MZ)
                                          |
                                          v
                        +-----------------------------------+
                        |   Filtered Binary Database (db2)  |
                        |     (Target Executables Only)     |
                        +-----------------+-----------------+
                                          |
                      +-------------------+-------------------+
                      |                   |                   |
                      v                   v                   v
              [ Analysis 1 ]       [ Analysis 2 ]      [ Analysis 3 ]
              Hash Signature      PE Section Entropy   Byte Pattern
              Lookup (SHA256)     (Packed Detection)   (YARA / Hex)
                      |                   |                   |
                      +-------------------+-------------------+
                                          |
                                          v
                             Is File Malicious?
                                  /       \
                             YES /         \ NO
                                v           v
                     [ Action Layer ]   [ Clean ]
                     - Alert User        Allow Execution
                     - XOR Scramble
                     - Quarantine Vault
```

---

## 2. Subsystem Decomposition

### 2.1 Subsystem 1: Directory Crawler & Indexer (`crawler.c` / `sharus.c`)
* **Responsibility:** Traverse arbitrary file system hierarchies without choking on deep nestings or circular links.
* **Mechanism:** MinGW-w64 POSIX directory API (`opendir`, `readdir`, `closedir`) mapped directly to Win32 `FindFirstFileW`/`FindNextFileW`.
* **Safety:** Guards against `.` and `..` infinite loops. Tracks folder depth safely using static bounded buffers.

### 2.2 Subsystem 2: Filter & Predicate Engine
* **Responsibility:** Reduce processing load by weeding out irrelevant assets before heavy analysis starts.
* **Mechanism:** Higher-order function architecture using C function pointers (`typedef bool (*FilterRule)(Entry)`).
* **Current Rules:**
  * `is_file`: Drops directories and keeps regular files.
  * `is_binary`: Inspects the first 4 bytes of each file for `0x4D 0x5A` (Windows MZ) and `0x7F 'E' 'L' 'F'` (Linux ELF).

### 2.3 Subsystem 3: Cryptographic Hash Engine (`hasher.c`)
* **Responsibility:** Instant detection of known malware variants through cryptographic fingerprints.
* **Mechanism:** Reads binaries in 64 KB streaming buffers and computes SHA-256 and MD5 hashes.
* **Database:** Loads known malware hashes from an indexed memory table (`threats.db`) and executes binary search or hash-table lookups in $O(1)$ time.

### 2.4 Subsystem 4: PE Header & Entropy Heuristics (`pe_parser.c`)
* **Responsibility:** Detect zero-day threats, packed files (UPX, Themida), and suspicious binary structures.
* **Mechanism:**
  * Parses `IMAGE_DOS_HEADER`, verifies the `e_lfanew` offset, and parses `IMAGE_NT_HEADERS`.
  * Computes **Shannon Entropy** ($H$) per section:
    $$H = -\sum_{i=0}^{255} p_i \log_2(p_i)$$
    Sections with $H > 7.2$ indicate encrypted or compressed shellcode.
  * Inspects the Import Address Table (IAT) for evasion APIs (`VirtualProtect`, `WriteProcessMemory`, `IsDebuggerPresent`).

### 2.5 Subsystem 5: Real-Time Guard (`realtime.c`)
* **Responsibility:** Continuous background monitoring of key Windows directories (e.g. `Downloads`, `AppData/Local/Temp`, `Desktop`).
* **Mechanism:** Win32 API `ReadDirectoryChangesW` running on a lightweight worker thread with an asynchronous I/O completion port.

### 2.6 Subsystem 6: Remediation & Quarantine Vault (`quarantine.c`)
* **Responsibility:** Safely neutralize active threats without permanent data loss.
* **Mechanism:**
  1. Opens the malicious file and XOR-encrypts its first 16 bytes with a fixed key `0xAA`. This corrupts the `MZ` header, making it impossible for Windows to execute the file.
  2. Moves the file to `%PROGRAMDATA%\Sharus\Quarantine\<threat_id>.quarantine`.
  3. Writes an audit log entry in JSON format detailing the file's original path, discovery timestamp, and hash.

---

## 3. Data Flow Diagram

```mermaid
sequenceDiagram
    autonumber
    actor User
    participant CLI as Sharus CLI (main)
    participant Crawler as Directory Crawler (adddir)
    participant DB as Dynamic Database (mkdatabase)
    participant Filter as Filter Engine (filter)
    participant Analyzer as Binary Analyzer (is_binary / Hash / PE)
    participant Quarantine as Quarantine Vault

    User->>CLI: Run: .\sharus.exe C:\Downloads
    CLI->>DB: Allocate Database in RAM (50,000 slots)
    CLI->>Crawler: Start Recursive Crawl("C:\Downloads")
    loop Every Folder & Subfolder
        Crawler->>DB: addtodb(entry)
    end
    CLI->>Filter: filter(db, is_binary)
    loop Every Entry
        Filter->>Analyzer: is_binary(entry)?
        Analyzer-->>Filter: true (MZ header found)
    end
    Filter->>DB: Store clean binaries in db2
    Filter->>DB: destroydb(db) [Free raw database]
    CLI->>Analyzer: Deep Scan (Hashes + Entropy)
    alt Threat Detected
        Analyzer->>Quarantine: Isolate & XOR Scramble
        Quarantine-->>CLI: Threat Neutralized Log
    else Clean Binary
        CLI-->>User: Print Verified Clean
    end
    CLI->>DB: destroydb(db2) [Free RAM]
    CLI-->>User: Display Summary Table
```

---

## 4. Architectural Decision Records (ADRs)

### ADR-001: MinGW-w64 & Native Win32 vs Raw Linux Syscalls
* **Context:** Dr. Birch used raw Linux kernel syscalls (`SYS_getdents`) which crash if record lengths vary and are completely non-existent on Windows.
* **Decision:** Use MinGW-w64 `<dirent.h>` and native Win32 APIs.
* **Consequence:** Full compatibility with Windows 10/11, zero segmentation faults from byte misalignments, and clean code that is easy to maintain.

### ADR-002: Higher-Order Function Pointers for the Filter Pipeline
* **Context:** Hardcoding detection rules directly inside the crawler causes tightly coupled spaghetti code.
* **Decision:** Define `typedef bool (*FilterRule)(Entry)` and an isolated `filter(input, rule)` engine.
* **Consequence:** Infinite extensibility. Any developer can write a 5-line rule function (`is_binary`, `is_ransomware`, `is_oversized`) and plug it into `filter()` instantly.

### ADR-003: User-Space Watcher vs Immediate Kernel Driver
* **Context:** Kernel drivers (Minifilters) can cause system crashes (BSOD) if a bug occurs.
* **Decision:** Build Phase 2 and 3 using rock-solid user-space Win32 APIs (`ReadDirectoryChangesW`). Reserve kernel drivers for Phase 4 after the core engine is battle-tested.
* **Consequence:** 100% crash immunity. Even if Sharus encounters an unexpected error, the Windows OS remains perfectly stable.
