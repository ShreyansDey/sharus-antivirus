# Security & Threat Modeling Document
## Project Name: Sharus Antivirus
**Document Version:** 2.0.0  
**Status:** Active Security Guidelines  
**Author:** Shreyans Dey & Antigravity  

---

## 1. Threat Modeling (STRIDE Analysis)

An antivirus runs with elevated privileges and inspects hostile, untrusted binary files. Therefore, **the antivirus itself is a prime target for malware authors**.

We apply Microsoft's **STRIDE** model to evaluate threats against Sharus:

| Threat Category | Potential Attack Vector | Sharus Mitigation Strategy |
| :--- | :--- | :--- |
| **Spoofing** | Attacker creates a malicious file named `sharus.exe` or fakes the digital signature. | Self-integrity verification using a cryptographic hash check of the running executable. |
| **Tampering** | Malware attempts to modify the signature database (`threats.db`) or unquarantine itself. | Store signature database with a cryptographic HMAC signature; lock the quarantine folder with Windows ACL permissions (`SYSTEM` and `Administrators` only). |
| **Repudiation** | User claims Sharus deleted a legitimate file without permission. | Immutable, timestamped JSON scan logs recording original path, detection reason, file hash, and user confirmation. |
| **Information Disclosure** | Memory dumps or crash logs leaking sensitive user file contents. | Zero telemetry; zero network sockets; files are scanned in memory streaming buffers and never written to temporary unencrypted caches. |
| **Denial of Service (DoS)** | **Decompression Bombs (Zip Bombs)** or deeply nested recursive directories designed to cause stack overflow / RAM exhaustion. | Bounded path depth limits (maximum recursion depth of 32 levels); sliding window file streaming (max 64 KB per read block). |
| **Elevation of Privilege** | Malware exploits a buffer overflow in Sharus's PE parser to execute arbitrary code with antivirus privileges. | Bounded memory operations (`snprintf`, `strncpy`); validation of all PE header offsets before dereferencing pointers. |

---

## 2. Learning From Industry Catastrophes: The CrowdStrike Lesson

On July 19, 2024, CrowdStrike pushed an invalid channel file update to its kernel-mode sensor (`csagent.sys`), causing an unhandled memory exception inside Windows kernel ring 0. Because kernel mode has no crash protection, **over 8.5 million Windows computers instantly crashed with a Blue Screen of Death (BSOD)**, crippling airlines, hospitals, and banks worldwide.

### Sharus Architectural Safeguards:
1. **User-Space First:** All analysis, crawling, and heuristics run strictly in **User Mode (Ring 3)**. An unhandled error in Sharus will never crash the Windows operating system.
2. **Defensive Pointer Validation:** Never trust offsets inside an untrusted binary. Before reading any offset in a PE header (`e_lfanew` or section pointers), verify:
   $$\text{offset} + \text{size} \le \text{Total File Size}$$
3. **Structured Exception Handling / Return Codes:** Every function returns a `bool` status and validates pointers against `NULL` before proceeding.

---

## 3. Safe Malware Quarantine Architecture

When an antivirus finds a dangerous Trojan, deleting it permanently can cause accidental data loss (false positives). However, leaving it on disk allows the user or another virus to run it.

### Sharus 3-Step Neutralization Protocol:

```
[ Active Trojan (trojan.exe) ]
             |
             v
   1. Byte 0 Header Neutralization:
      XOR first 16 bytes with 0xAA (MZ -> 0xE7 0xF0)
      Windows kernel now CANNOT execute it!
             |
             v
   2. Secure File Isolation:
      Move to %PROGRAMDATA%\Sharus\Quarantine\
      Rename to <hash>.quarantine
             |
             v
   3. File ACL Lockout:
      Remove Execute (X) permissions via Windows DACL
```

---

## 4. Coding Safety Invariants in Pure C

To ensure memory safety in C without garbage collection:

1. **The Allocation Invariant:** Every `malloc()` and `realloc()` call must be checked immediately:
   ```c
   void *ptr = malloc(size);
   if (!ptr) { /* Handle out-of-memory gracefully */ }
   ```
2. **The Cleanup Invariant:** For every allocation, designate a single owner responsible for calling `free()`. In Sharus:
   * `mkdatabase()` creates the database.
   * `filter()` absorbs and frees the input database.
   * `destroydb()` permanently cleans up the output database.
3. **The Buffer Safety Invariant:** Ban `sprintf`, `strcpy`, and `gets`. Use `snprintf(buf, sizeof(buf), ...)` and `strncpy` with trailing null guarantees:
   ```c
   strncpy(dest, src, sizeof(dest) - 1);
   dest[sizeof(dest) - 1] = '\0';
   ```
