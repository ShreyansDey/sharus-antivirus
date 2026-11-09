# Product Requirements Document (PRD)
## Project Name: Sharus Antivirus
**Document Version:** 2.0.0  
**Status:** In Progress (Phase 1 Completed, Transitioning to Independent Phase 2)  
**Author:** Shreyans Dey & Antigravity  
**Target Platform:** Windows 11 (MinGW-w64 GCC, C11 Standard, Win32 Native)  

---

## 1. Executive Summary & Vision
**Sharus** is an educational yet production-aimed, ultra-lightweight Antivirus & Endpoint Detection system written in pure, modern C.

Having completed the foundational architecture from Dr. Jonas Birch's tutorial (dynamic memory database, recursive directory traversal, filter engines, and PE/ELF binary magic byte detection), **Sharus is now evolving independently into a next-generation security tool**.

### Core Vision:
> **"A transparent, blazing-fast, developer-friendly antivirus that gives users 100% control, total privacy, and explainable threat detection with under 15MB RAM footprint."**

---

## 2. Competitive Analysis: Modern Antiviruses & Their Fatal Flaws

To build the best antivirus, we first deeply researched how the industry giants work and where they fail:

| Antivirus Solution | Architecture & Mechanism | Strengths | Fatal Flaws & What They Lack |
| :--- | :--- | :--- | :--- |
| **Microsoft Defender** (`MsMpEng.exe`) | Minifilter driver (`WdFilter.sys`), AMSI engine, Cloud telemetry. | Pre-installed, deep OS hooks, massive cloud threat intelligence. | **Massive Resource Bloat:** Regularly consumes 300MB–1GB RAM and spikes CPU to 100%.<br>**Hostile to Developers:** Silently deletes compiled test binaries with zero technical explanation.<br>**Privacy Invasion:** Sends user file telemetry to Microsoft servers. |
| **CrowdStrike Falcon** / **SentinelOne** | Kernel sensor, behavioral graph analysis, cloud AI correlation. | Superb at detecting zero-days and process memory injection. | **Catastrophic Kernel Fragility:** The July 2024 global CrowdStrike outage proved that poorly validated kernel updates cause worldwide Blue Screens of Death (BSOD).<br>**Enterprise Only:** Closed-source, inaccessible to individual users and developers. |
| **Malwarebytes** | User-space service, heuristic signatures, remediation engine. | Good second-opinion cleanup for existing infections and adware. | **Nagware & Bloat:** Constant popups, upsells, bundled background utilities, sluggish file-system I/O. |
| **ClamAV** | Open-source C library (`libclamav`), daily signature database (`.cvd`). | Open-source, pure C, standardized signature format. | **Slow Pattern Matching:** High memory usage on large signature sets; lacks native Windows real-time protection and behavioral monitoring out of the box. |

---

## 3. The Sharus Innovation: What We Do That Others Don't

Based on the developer's core C knowledge and clean systems programming, Sharus introduces 5 unique capabilities:

### 1. The "Zero-Bloat" Promise (< 15MB RAM)
Commercial antiviruses are notorious resource hogs that slow down games, compilers, and battery life. Sharus is written in raw, optimized C without heavy GUI runtimes (like Electron or .NET). It uses direct heap management (`malloc`, `realloc`) and efficient system calls, keeping its memory footprint under **15 megabytes**.

### 2. 100% Offline & Absolute Privacy
Commercial engines send your file hashes and sometimes file contents to cloud servers. Sharus operates **100% locally**. No telemetries, no data exfiltration, no accounts, and no internet connection required.

### 3. "Explainable Threat Detection" (No Black Box)
When Windows Defender deletes a developer's code, it just says *"Threat Detected"*. Sharus explains **why**:
* *"Matched SHA-256 hash in Malware Signature DB (ID: TROJAN-WIN32-X01)"*
* *"High Shannon Entropy (7.85/8.0) detected in section `.upx0`: file is packed or encrypted."*
* *"Suspicious API Import: Imports both `VirtualAllocEx` and `WriteProcessMemory`."*

### 4. Developer-Aware Whitelisting
Sharus recognizes development workflows (like `build/`, `target/`, `node_modules/`, `cmake-build-debug/`) and can monitor them without blocking fast compilation loops.

### 5. Safe, Recoverable Quarantine
Instead of permanently shredding files, Sharus XOR-encrypts suspicious binaries with a secure key and moves them to `.sharus_quarantine/`. This makes the binary unexecutable by Windows while allowing the user to inspect or restore it at any time.

---

## 4. User Personas

1. **The Software Developer & CS Student:** Wants an antivirus that doesn't delete their GCC/Clang build artifacts, allows inspecting raw binary bytes, and is completely open-source and educational.
2. **The Power User & System Auditor:** Wants a lightning-fast, scriptable CLI security tool to audit USB drives, downloads, and system folders with blazing speed.
3. **The Privacy-Conscious User:** Wants malware protection without an American or multinational corporation snooping on their local file names.

---

## 5. Functional Feature Requirements (The Master Build Plan)

### Subsystem 1: File Discovery & Sifting (Status: COMPLETED ✅)
* [x] **Dynamic RAM Database:** Heap-allocated `Database` with automatic `realloc` capacity expansion (50,000 slots per block).
* [x] **Recursive Crawler:** Seamless traversal of directory trees, skipping `.` and `..` to prevent infinite loops.
* [x] **Attribute Detection:** Identifies `[FILE]` vs `[DIR]` using standard C `stat()` and `S_ISDIR`/`S_ISREG`.
* [x] **Filter Engine:** Higher-order function architecture using function pointers (`FilterRule`).
* [x] **Binary Sifter:** Magic byte inspector checking for Windows PE (`0x4D 0x5A` / `MZ`) and Linux ELF (`0x7F 0x45 0x4C 0x46`).

### Subsystem 2: Cryptographic Hash Engine (Status: NEXT UP 🚀)
* [ ] **Chunked File Streaming:** Reading large files in 64 KB buffers so multi-gigabyte files don't exhaust RAM.
* [ ] **Cryptographic Hashes:** Generating SHA-256 and MD5 hashes of scanned binaries using Windows CryptoAPI / native C SHA-256.
* [ ] **Threat Database Loader:** Loading a plain-text signature database (`threats.db`) containing known malware hashes and descriptions.
* [ ] **Constant-Time Lookup:** Matching discovered hashes against the database in $O(1)$ or $O(\log n)$ time.

### Subsystem 3: PE Header & Heuristic Inspection
* [ ] **DOS & NT Header Parser:** Parsing Windows `IMAGE_DOS_HEADER` and `IMAGE_NT_HEADERS` in pure C.
* [ ] **Entropy Calculator:** Calculating Shannon Entropy ($H = -\sum p_i \log_2 p_i$) on file sections. Files with entropy $> 7.2$ are flagged as packed or encrypted malware.
* [ ] **Import Address Table (IAT) Auditor:** Scanning for dangerous API combinations (e.g. `VirtualAlloc` + `CreateRemoteThread` indicates process injection).

### Subsystem 4: Pattern & Byte Sequence Scanner
* [ ] **Sliding Window Byte Matcher:** Searching for virus signature hex sequences inside binaries.
* [ ] **Boyer-Moore / Aho-Corasick Algorithm:** High-speed multi-pattern matching across binary streams.

### Subsystem 5: Real-Time File System Watcher
* [ ] **Windows Directory Monitor:** Using Win32 `ReadDirectoryChangesW` to monitor folders like `C:\Users\<User>\Downloads` in real-time.
* [ ] **Instant Interception:** When a new `.exe` or `.dll` is downloaded or written, Sharus scans it instantly before the user launches it.

### Subsystem 6: Isolation & Quarantine Vault
* [ ] **Secure Quarantine Move:** Renaming and relocating flagged files to `.sharus_quarantine/`.
* [ ] **XOR Neutralization:** Flipping the magic bytes so Windows Explorer and the kernel refuse to execute the file while quarantined.
* [ ] **Restore & Delete CLI:** Providing `.\sharus.exe --quarantine-list`, `.\sharus.exe --restore <id>`, and `.\sharus.exe --purge`.

---

## 6. Non-Functional Requirements

* **Language & Standard:** ISO C11, compiled via MinGW-w64 GCC.
* **Scan Speed:** Minimum scan throughput of **80 MB/s** on standard NVMe SSDs.
* **Memory Usage:** Maximum RSS memory consumption **< 15 MB** during full scans.
* **Safety:** Zero buffer overflows, strict bounds checking (`snprintf`, `strncpy`), zero memory leaks verified via memory audit functions.
* **Error Resilience:** Graceful handling of locked files, permission-denied folders, and corrupt binaries without crashing.
