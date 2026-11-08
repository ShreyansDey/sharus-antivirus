# Sharus - C Antivirus

A lightweight, signature-based and real-time antivirus engine written in C.

## Overview
**Sharus** is an open, educational yet production-aimed antivirus program. It starts with low-level systems programming fundamentals (custom dynamic databases, binary I/O buffers, directory crawlers) and evolves into a full-featured, real-time Windows antivirus and endpoint detection engine.

## Features (In Progress)
- [x] Custom memory-efficient database structure (`Database`, `Entry`)
- [x] Cross-platform directory crawler (`adddir`)
- [ ] Chunked sliding window file I/O buffer
- [ ] Binary signature database & pattern matching
- [ ] Real-time Windows file-system watcher (`ReadDirectoryChangesW`)
- [ ] Secure quarantine vault (AES/XOR encryption)

## Build & Run
```powershell
gcc sharus.c -o sharus.exe
.\sharus.exe
```

## 📖 Engineering Documentation
Detailed architectural and engineering documentation is available in the [`docs/`](docs/) directory:
- **[Documentation Index](docs/INDEX.md)**: Master directory and guide to all docs
- **[Product Requirements Document (PRD)](docs/PRD.md)**: Product goals, vision, and feature specifications
- **[Software Architecture Document (SAD)](docs/SAD.md)**: Subsystem decomposition, component diagrams, and data flow
- **[Software Design Document (SDD)](docs/SDD.md)**: Data structures, struct memory footprints, and algorithm designs
- **[Security Architecture & Threat Model](docs/SECURITY.md)**: STRIDE threat model, memory safety in C, and safe quarantine protocols
- **[Development Roadmap](docs/ROADMAP.md)**: The 4-phase evolution from tutorial to real-time security suite
