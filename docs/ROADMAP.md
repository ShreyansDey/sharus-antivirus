# Development Roadmap (ROADMAP.md)
## Sharus Antivirus: From Tutorial Foundation to Real-Time Antivirus

This document outlines the step-by-step master plan to evolve Sharus from an educational tutorial project into a production-grade, real-time antivirus engine.

---

## 🗺️ The 4 Evolution Milestones

```text
[ Milestone 1: Tutorial Baseline ]
           |
           v
[ Milestone 2: Signature Engine & Chunked I/O ]
           |
           v
[ Milestone 3: Real-Time Windows Watcher & Quarantine ]
           |
           v
[ Milestone 4: Windows Service & Heuristic Detection ]
```

---

### Milestone 1: The Tutorial Core (Current Progress: ~85%)
* [x] Custom dynamic database structure (`Database`, `Entry`).
* [x] Dynamic reallocation upon capacity limits (`addtodb`).
* [x] Safe Windows directory recursion (`adddir` using `<dirent.h>`).
* [ ] Sliding window file I/O buffer to read target files in chunks.
* [ ] Recursive directory walking (crawling nested sub-folders).

---

### Milestone 2: Signature Database & Pattern Matching
* [ ] **Database Parser (`load_signatures`):**
  * Define binary signature database format (`sharus.db`).
  * Load known malware byte signatures (e.g. EICAR test file, common ransomware patterns).
* [ ] **Pattern Matcher (`scan_file`):**
  * Implement byte-level sliding window search across buffer boundaries.
  * Implement fast multi-pattern matching (Aho-Corasick algorithm).
* [ ] **Hash Verification:**
  * Add MD5 / SHA-256 calculation for fast exact-match signature lookups.

---

### Milestone 3: Real-Time Windows Watcher & Quarantine
* [ ] **Active File Watcher (`sharus watch <folder>`):**
  * Integrate Win32 API `ReadDirectoryChangesW` to monitor disk events in real time.
  * Intercept file creation, write, and rename operations.
* [ ] **Quarantine System (`sharus quarantine <file>`):**
  * Encrypt detected threats with XOR/AES key.
  * Safely relocate threats into an isolated vault folder (`.quarantine/`).
  * Log threat name, timestamp, original path, and hash.

---

### Milestone 4: Windows Service, Heuristics & PE Parser
* [ ] **Windows Service Integration (`sharus-svc`):**
  * Allow Sharus to run invisibly in the background on Windows startup.
* [ ] **PE (Portable Executable) Header Analysis:**
  * Parse Windows `.exe` and `.dll` headers (`IMAGE_DOS_HEADER`, `IMAGE_NT_HEADERS`).
  * Detect suspicious section characteristics (e.g., `.text` section with write permissions, abnormal entropy indicating packed malware).
* [ ] **CLI Polish & Rich Terminal UI:**
  * Interactive progress bars, color-coded scan logs, scan summaries.

