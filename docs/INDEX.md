# Sharus Antivirus Documentation Index

Welcome to the engineering documentation for **Sharus**, a high-performance, real-time antivirus engine written in C.

---

## 📚 Document Navigation

| Document | Purpose | Who Should Read It? |
| :--- | :--- | :--- |
| **[PRD.md](PRD.md)** | **Product Requirements Document:** Vision, core features, functional & non-functional requirements, and personas. | Anyone building or planning new features for Sharus. |
| **[SAD.md](SAD.md)** | **Software Architecture Document:** High-level system architecture, subsystem decomposition, data flow pipelines, and Architectural Decision Records (ADRs). | System architects and core engine developers. |
| **[SDD.md](SDD.md)** | **Software Design Document:** Detailed data structures, struct memory footprints, function signatures, and algorithm designs. | Developers writing and implementing C code. |
| **[SECURITY.md](SECURITY.md)** | **Security Architecture & Threat Model:** STRIDE threat analysis, memory safety rules in C, safe malware quarantine protocols, and self-defense strategies. | Security engineers and code auditors. |
| **[ROADMAP.md](ROADMAP.md)** | **Development Roadmap:** 4-phase master plan guiding evolution from the initial tutorial scanner to a complete Windows real-time protection suite. | Developers tracking milestones and project progression. |

---

## 🛠️ Project Quick Reference

* **Language:** C (C11 standard)
* **Compiler:** MinGW-w64 GCC (POSIX threads, UCRT runtime)
* **Build System:** `Makefile` (run via `mingw32-make` or `gcc`)
* **Source Files:**
  * `sharus.h`: Data structures (`Database`, `Entry`), macros, and function prototypes.
  * `sharus.c`: Implementation of database operations, directory crawler, and entry point.
  * `birchutils/`: Auxiliary utility library for low-level memory helpers.

