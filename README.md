# Sharus Antivirus 🛡️(Building phase)

A high-performance, transparent, ultra-lightweight antivirus and threat detection engine written in pure C for Windows.

---

## 🌟 Vision & Key Highlights

* **Ultra-Lightweight & Blazing Fast:** Written in clean, optimized C (C11 standard). Consumes **less than 15 MB of RAM** with zero background bloat.
* **100% Offline & Private:** Operates entirely locally. No telemetry, no cloud exfiltration, no account requirements.
* **Explainable Threat Detection:** Tells the user *exactly why* a file was flagged (matched hash, high Shannon entropy, packed sections, or dangerous API imports).
* **Dual Binary Detection:** Detects both Windows Executables (PE / `MZ` - `0x4D 0x5A`) and Linux Executables (ELF - `0x7F 0x45 0x4C 0x46`) via raw magic byte inspection.
* **Higher-Order Filter Engine:** Extensible pipeline using C function pointers (`FilterRule`) to sift, test, and isolate binaries in memory.
* **Safe Quarantine Protocol:** Neutralizes threats by XOR-encrypting the first 16 bytes so Windows cannot execute them, keeping them safe and recoverable in an isolated quarantine vault.

---

## 🚀 Quick Start

### Prerequisites
* Windows 10 / 11
* MinGW-w64 GCC (with UCRT runtime)

### Build
Compile the single-binary engine:
```powershell
gcc -Wall -Wextra sharus.c -o sharus.exe
```

### Run
Scan any folder or drive:
```powershell
# Scan current project
.\sharus.exe .

# Scan specific folder
.\sharus.exe docs

# Scan entire C: drive
.\sharus.exe C:\
```

---

## 🏗️ Architecture & Pipeline

```
  [ Target Folder / Drive ]
             │
             ▼
  [ Subsystem 1: Recursive Crawler ]  ---> Traverses directory trees safely (stat / opendir)
             │
             ▼
  [ Subsystem 2: Filter Engine ]      ---> Higher-order function pointer pipeline
             │
             ▼
  [ Subsystem 3: Binary Detector ]    ---> Magic byte inspector (MZ / ELF)
             │
             ▼
  [ Subsystem 4: Analysis Engines ]   ---> SHA-256 Hashing, PE Parsing, Shannon Entropy
             │
             ▼
  [ Subsystem 5: Action Layer ]       ---> Clean report & Safe XOR Quarantine
```

---

## 📚 Engineering Documentation

Comprehensive architectural and engineering documentation is available in the [`docs/`](docs/) directory:

* 📖 **[docs/INDEX.md](docs/INDEX.md)** — Master documentation index and navigation guide.
* 📋 **[docs/PRD.md](docs/PRD.md)** — Product Requirements Document (features, competitive analysis vs Windows Defender/CrowdStrike, and personas).
* 🏛️ **[docs/SAD.md](docs/SAD.md)** — Software Architecture Document (pipes-and-filters design, sequence diagrams, and ADRs).
* 📐 **[docs/SDD.md](docs/SDD.md)** — Software Design Document (data structure layouts, Shannon Entropy algorithms, PE header diagrams).
* 🔒 **[docs/SECURITY.md](docs/SECURITY.md)** — Security architecture, threat modeling (STRIDE), and memory safety invariants.
* 🗺️ **[docs/ROADMAP.md](docs/ROADMAP.md)** — 5-Phase master roadmap guiding future development.

---

## 👨‍💻 Authors & Credits
* **Shreyans Dey** — Project Creator & Lead Developer
* Inspired by low-level systems programming concepts taught by **Dr. Jonas Birch**.
