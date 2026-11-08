# Product Requirements Document (PRD)
## Project Name: Sharus Antivirus
**Document Version:** 1.0.0  
**Status:** In Progress (Phase 1 Baseline)  
**Author:** Shreyans Dey & Antigravity  

---

## 1. Executive Summary
**Sharus** is an educational yet production-aimed Antivirus & Endpoint Detection system written in pure C. The project begins with a foundation in low-level memory management, custom byte buffers, and file crawlers (based on Dr. Jonas Birch's architecture) and systematically scales into a real-time, lightweight Windows security suite capable of active file-system monitoring, signature matching, heuristic analysis, and secure threat neutralization (quarantine).

---

## 2. Product Goals & Vision
* **Ultra-Fast & Lightweight:** Written in C with zero heavy runtime overhead, minimal CPU usage, and low memory consumption.
* **Dual-Mode Operation:**
  1. *On-Demand Scanner:* Recursive directory crawler scanning files against known malware byte patterns and hash databases.
  2. *Real-Time Monitor (Daemon/Service):* Event-driven interceptor watching file system activity (creation, modification, execution) and blocking malicious operations in real-time.
* **Transparent & Educational:** Clean, modular codebase allowing deep study of systems programming, PE/ELF parsing, memory safety, and cybersecurity engineering.

---

## 3. User Personas
* **The Security Researcher / Developer:** Wants to understand how an antivirus engine functions at the raw byte and kernel level without commercial bloat.
* **The System Administrator / Power User:** Needs a nimble, command-line and service-based scanner to audit directories and monitor untrusted binaries.

---

## 4. Phased Feature Requirements

### Phase 1: Foundational Engine (Current)
* [x] Custom dynamic database structure (`Database`, `Entry`) with automated capacity expansion.
* [x] Cross-platform recursive directory traversal (`adddir`).
* [ ] File chunking & sliding window I/O buffer to read files without loading multi-gigabyte files into RAM.
* [ ] Signature database format (.sig / .db) to load malicious byte sequences.
* [ ] Exact-match byte comparison algorithm.

### Phase 2: Windows Native & Advanced Detection
* [ ] Windows PE (Portable Executable) header parser: Check `.text`, `.data`, headers, and digital signatures.
* [ ] Multi-pattern search algorithms (e.g., Aho-Corasick or Boyer-Moore) to search thousands of virus signatures in a single file pass.
* [ ] Cryptographic file hashing (SHA-256 / MD5 lookup).
* [ ] Heuristic rules (e.g., detecting packed files, high entropy sections, suspicious imports like `VirtualAllocEx` + `WriteProcessMemory`).

### Phase 3: Real-Time Protection Suite
* [ ] Windows Filesystem Watcher using `ReadDirectoryChangesW` / `FileSystemWatcher`.
* [ ] Background Windows Service (`sharus-svc`) running silently in user/admin space.
* [ ] Quarantine subsystem: Encrypts infected files with AES / XOR and moves them to an isolated `.quarantine` vault with file locks.
* [ ] Logging & Alerting: Real-time console notifications, event logs, and structured JSON logs.

### Phase 4: Kernel-Level Driver (Long-term)
* [ ] Windows File System Minifilter Driver (`fltmgr.sys`) for pre-execution block (intercepting `IRP_MJ_CREATE` before malicious code touches disk).

---

## 5. Non-Functional Requirements
* **Performance:** File scanning speed must exceed 50 MB/s per core on standard SSDs.
* **Stability:** Zero memory leaks, guarded assertions, and graceful error handling on file permission failures.
* **Portability:** Core scanner code remains portable C; platform-specific real-time APIs isolated into modular platform layers (`src/os/windows/`).

