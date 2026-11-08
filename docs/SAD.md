# Software Architecture Document (SAD)
## Project Name: Sharus Antivirus
**Document Version:** 1.0.0  
**Architectural Style:** Modular Pipeline & Event-Driven Engine  

---

## 1. High-Level Architectural Diagram

```text
+-----------------------------------------------------------------------+
|                              USER INTERFACE                           |
|       CLI Commands (sharus scan / watch)   |   Windows Service (sharus-svc) |
+-----------------------------------------------------------------------+
                                   |
                                   v
+-----------------------------------------------------------------------+
|                             CORE ENGINE                               |
|                                                                       |
|   +-----------------------+              +-----------------------+    |
|   |   File System Crawler |              |  Real-Time Watcher    |    |
|   |  (Recursive traversal)|              | (ReadDirectoryChanges)|    |
|   +-----------------------+              +-----------------------+    |
|               \                              /                        |
|                v                            v                         |
|             +------------------------------------+                    |
|             |        Scan Orchestrator           |                    |
|             +------------------------------------+                    |
|                               |                                       |
|               +---------------+---------------+                       |
|               |                               |                       |
|               v                               v                       |
|    +--------------------+           +--------------------+            |
|    | Chunked I/O Buffer |           | Signature Database |            |
|    |  (Sliding Window)  |           | (Hashes & Hex Sigs)|            |
|    +--------------------+           +--------------------+            |
|               \                               /                       |
|                v                             v                        |
|             +------------------------------------+                    |
|             |      Pattern Matcher Engine        |                    |
|             |   (Aho-Corasick / Byte Scanner)    |                    |
|             +------------------------------------+                    |
|                               |                                       |
|               +---------------+---------------+                       |
|               |                               |                       |
|        [ Clean File ]                  [ Malware Detected ]           |
|               |                               |                       |
|               v                               v                       |
|           Audit Log                 Quarantine Manager                |
|                                  (Encrypt & Isolate Vault)            |
+-----------------------------------------------------------------------+
```

---

## 2. Subsystem Decomposition

### 2.1 Storage & Inventory Subsystem (`Database`)
* **Role:** Manages file discovery records in RAM.
* **Key Components:**
  * `Entry`: Holds file name, containing folder path, size, and status flags.
  * `Database`: Contiguous, dynamically resizable array of `Entry` items expanding by `Blocksize` increments.
  * `mkdatabase`, `addtodb`, `destroydb`, `showdb`.

### 2.2 File Ingestion & Streaming Engine (`I/O Buffer`)
* **Role:** Reads target files without consuming unbounded RAM.
* **Mechanism:**
  * Uses a fixed sliding window buffer (e.g. 64KB - 1MB chunks).
  * Overlaps buffer chunks by `(max_signature_len - 1)` bytes to ensure malware signatures split across read boundaries are never missed.

### 2.3 Detection Subsystem (`Signature & Pattern Engine`)
* **Role:** Evaluates buffer contents against threats.
* **Layers:**
  1. **Level 1 (Fast Hash Lookup):** Computes SHA-256 / MD5 of the file and performs a rapid database lookup.
  2. **Level 2 (Binary Signature Matching):** Scans file bytes for known malicious sequences (hex byte patterns).
  3. **Level 3 (Heuristic / PE Inspection):** Analyzes file headers (MZ / PE) for anomalies (missing imports, suspicious section entropy, corrupted headers).

### 2.4 Action & Quarantine Subsystem (`Vault`)
* **Role:** Neutralizes active threats.
* **Process:**
  1. Terminate or lock handle to the file.
  2. XOR/AES encrypt file payload to prevent accidental double-click execution.
  3. Move file to `.quarantine/` with a generated metadata manifest (`.meta`).

### 2.5 Real-Time File System Interceptor (`Watcher`)
* **Role:** Monitors active disks on Windows.
* **Technique:**
  * Utilizes `ReadDirectoryChangesW` running on a worker thread with an I/O completion port (IOCP).
  * Triggers on `FILE_NOTIFY_CHANGE_FILE_NAME`, `FILE_NOTIFY_CHANGE_LAST_WRITE`, and `FILE_ACTION_ADDED`.

---

## 3. Data Flow

```text
Path Ingest -> opendir/readdir -> Entry queued in Database
   -> File Opened (O_RDONLY | O_BINARY)
   -> Chunk Read into Buffer[Blocksize]
   -> Pattern Matcher evaluates signatures against Buffer
   -> If Matched: Trigger Alert -> Quarantine File
   -> If Clean: Proceed to next Entry
```

---

## 4. Key Architectural Decisions (ADRs)

* **ADR 001: Pure C implementation over C++/Rust:**  
  *Decision:* Remain in C11 for zero-overhead, bare-metal memory understanding and effortless portability to low-level Windows APIs and kernel drivers.
* **ADR 002: Slotted Block-Allocation for Database:**  
  *Decision:* Use geometric expansion by `Blocksize` (50,000 items) using `realloc()` to minimize allocation churn during heavy directory recursion.
* **ADR 003: Mandatory `O_BINARY` on Windows:**  
  *Decision:* Explicitly enforce `O_BINARY` flag across all file opening routines to preserve raw byte integrity.

