# Master Development Roadmap
## Project Name: Sharus Antivirus
**Document Version:** 2.0.0  
**Status:** Phase 1 Complete (Transitioning to Independent Phase 2)  
**Author:** Shreyans Dey & Antigravity  

---

## 🎯 High-Level Journey: From Tutorial to Elite Antivirus

```
 [ Phase 1: The Foundation ] ✅ COMPLETED!
   Dynamic Memory Database + Recursive Directory Crawler + Function Pointer Filter + Magic Byte Sifter
                                    │
                                    ▼
 [ Phase 2: Cryptographic Detection & Signature DB ] 🚀 CURRENT FOCUS
   Chunked 64KB File Streaming + SHA-256 / MD5 Hash Engine + threats.db Signature Matching
                                    │
                                    ▼
 [ Phase 3: PE Header Parser & Heuristic AI / Entropy ]
   Windows PE Headers (DOS, NT, Section Headers) + Shannon Entropy (Packer Detection) + IAT Audit
                                    │
                                    ▼
 [ Phase 4: Real-Time Background Guard & Quarantine ]
   Win32 ReadDirectoryChangesW + XOR Header Scramble + Isolated Quarantine Vault
                                    │
                                    ▼
 [ Phase 5: Terminal UI, Service Daemon & Packaging ]
   Interactive Color Console + Windows Background Service + Installer
```

---

## Detailed Milestone Breakdown

### Phase 1: The Core Foundational Engine ✅ (100% Complete)
* [x] **Milestone 1.1:** Fixed-width integer types and custom memory macros.
* [x] **Milestone 1.2:** Dynamic database creation (`mkdatabase`) with 50,000-slot initial blocks.
* [x] **Milestone 1.3:** Dynamic memory reallocation (`addtodb` with `realloc`).
* [x] **Milestone 1.4:** Directory crawling using MinGW `<dirent.h>` (`opendir`, `readdir`, `closedir`).
* [x] **Milestone 1.5:** File attribute detection using standard `<sys/stat.h>` (`S_ISDIR` vs `S_ISREG`).
* [x] **Milestone 1.6:** Safe recursive directory traversal (scanning 280+ files across nested folders).
* [x] **Milestone 1.7:** Higher-order filter engine using function pointers (`typedef bool (*FilterRule)(Entry)`).
* [x] **Milestone 1.8:** Magic byte binary detection (`is_binary` detecting Windows `0x4D 0x5A` PE and Linux `0x7F 0x45 0x4C 0x46` ELF).

---

### Phase 2: Cryptographic Detection & Signature Database 🚀 (Current Milestone)
*Goal: Give Sharus the ability to identify specific known viruses by their cryptographic fingerprints.*

* [ ] **Milestone 2.1: Streaming Chunked File Reader**
  * Read files in 64 KB chunks (`#define CHUNK_SIZE 65536`) so scanning a 10 GB ISO or video file doesn't overload system RAM.
* [ ] **Milestone 2.2: Cryptographic SHA-256 / MD5 Hash Engine**
  * Integrate pure C SHA-256 / MD5 implementation or Windows native CryptoAPI (`BCryptCreateHash`).
* [ ] **Milestone 2.3: Threat Database Loader (`threats.db`)**
  * Design a clean, human-readable threat database format:
    ```text
    # HASH                                                            MALWARE_NAME             SEVERITY
    e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855 CleanTestFile            0
    44d88612fea8a8f36de82e1278abb02f1025deef16f393859e9a4f65342a98f7 EICAR-Standard-Test-File 3
    ```
* [ ] **Milestone 2.4: Instant $O(\log n)$ Threat Matcher**
  * Load signatures into a sorted array and use binary search (`bsearch`) for sub-millisecond threat lookups.

---

### Phase 3: Heuristics, Shannon Entropy & PE Header Inspection
*Goal: Detect zero-day, unknown, and packed/encrypted malware that doesn't have an existing hash in the database.*

* [ ] **Milestone 3.1: Windows PE Header Parsing**
  * Parse `IMAGE_DOS_HEADER`, verify `e_magic == 0x5A4D`, follow `e_lfanew` to `IMAGE_NT_HEADERS`.
* [ ] **Milestone 3.2: Shannon Entropy Calculation**
  * Compute mathematical entropy on binary sections. Flag sections with entropy $> 7.2$ as packed or encrypted malware.
* [ ] **Milestone 3.3: Import Address Table (IAT) Analysis**
  * Audit imported DLL functions for dangerous combinations (e.g. `VirtualAlloc` + `WriteProcessMemory` + `CreateRemoteThread`).
* [ ] **Milestone 3.4: Writable & Executable (`W^X`) Violation Detection**
  * Detect sections marked as both executable and writable (a classic signature of self-modifying polymorphic malware).

---

### Phase 4: Real-Time Protection & Quarantine Vault
*Goal: Transform Sharus from an on-demand command-line scanner into an active background guardian.*

* [ ] **Milestone 4.1: Real-Time Directory Watcher**
  * Utilize Win32 `ReadDirectoryChangesW` to monitor user directories (`Downloads`, `Desktop`, `Temp`) asynchronously.
* [ ] **Milestone 4.2: Automated Event-Driven Scanning**
  * Automatically scan new or modified files the exact millisecond they are saved or downloaded.
* [ ] **Milestone 4.3: Secure XOR Quarantine Engine**
  * XOR-encrypt the first 16 bytes of infected binaries and move them into `.sharus_quarantine/`.
* [ ] **Milestone 4.4: Quarantine Management CLI**
  * Commands to inspect, restore, or securely purge quarantined files:
    ```powershell
    .\sharus.exe --quarantine-list
    .\sharus.exe --quarantine-restore <id>
    .\sharus.exe --quarantine-purge
    ```

---

### Phase 5: Production UX & Windows Service
*Goal: Professional packaging, colorful terminal UI, and silent background daemon operation.*

* [ ] **Milestone 5.1: Interactive Terminal UI (ANSI Colors & Progress Bars)**
  * Green/Red/Yellow scan statuses, animated spinning indicators, and summary metrics.
* [ ] **Milestone 5.2: Windows Service Daemon (`sharus-svc.exe`)**
  * Background daemon running with low CPU priority that auto-starts with Windows.
* [ ] **Milestone 5.3: Windows Toast Notifications**
  * Popup desktop notifications when a threat is intercepted and quarantined.
