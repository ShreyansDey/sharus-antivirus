# Sharus Antivirus Documentation Index
**Document Version:** 2.0.0  
**Project Lead:** Shreyans Dey  

Welcome to the comprehensive engineering documentation for **Sharus**, a high-performance, lightweight, real-time antivirus and threat detection engine written in pure C for Windows.

---

## 📚 Document Navigation

| Document | Purpose | Who Should Read It? |
| :--- | :--- | :--- |
| **[PRD.md](PRD.md)** | **Product Requirements Document:** Comprehensive vision, competitive analysis (Windows Defender, CrowdStrike, ClamAV), unique value propositions, and functional specifications. | Anyone planning or prioritizing features for Sharus. |
| **[SAD.md](SAD.md)** | **Software Architecture Document:** Pipes-and-Filters pipeline architecture, subsystem decomposition, sequence diagrams, and Architectural Decision Records (ADRs). | System architects and core engine developers. |
| **[SDD.md](SDD.md)** | **Software Design Document:** In-depth struct memory layouts, Shannon Entropy mathematical formulas, PE header parsing diagrams, and quarantine XOR algorithms. | Developers implementing C code and data structures. |
| **[SECURITY.md](SECURITY.md)** | **Security Architecture & Threat Model:** STRIDE analysis, memory safety invariants in pure C, learning from the 2024 CrowdStrike outage, and safe quarantine protocols. | Security auditors and code reviewers. |
| **[ROADMAP.md](ROADMAP.md)** | **Master Development Roadmap:** 5-phase execution plan guiding evolution from the completed Phase 1 baseline to an elite Windows real-time protection suite. | Developers tracking milestones and sprint targets. |

---

## 🛠️ Project Quick Reference

* **Language:** ISO C (C11 standard)
* **Target Operating System:** Windows 10 / 11 (64-bit)
* **Compiler Toolchain:** MinGW-w64 GCC (POSIX threads, UCRT runtime)
* **Build System:** `Makefile` (run via `mingw32-make` or `gcc`)
* **Core Source Files:**
  * `sharus.h`: Core data structures (`Entry`, `Database`, `FilterRule`), memory constants, and prototypes.
  * `sharus.c`: Implementation of dynamic memory, recursive crawler, filter engine, binary magic byte detector, and CLI.
  * `birchutils/`: Auxiliary low-level memory utilities.
