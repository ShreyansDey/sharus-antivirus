# Security Architecture & Threat Model (SECURITY.md)
## Project Name: Sharus Antivirus
**Document Version:** 1.0.0  
**Focus:** Self-Defense, Safe Malware Handling & Threat Mitigation  

---

## 1. Threat Modeling (STRIDE Analysis)

An antivirus program itself is a high-value target for malware. If the antivirus engine crashes or has memory vulnerabilities, malicious programs can exploit it to achieve kernel or system-level privileges.

| Threat Category | Potential Attack Vector | Sharus Mitigation Strategy |
| :--- | :--- | :--- |
| **Spoofing** | Malicious file impersonating a safe system file (e.g. `svchost.exe` placed in temp folder) | Never rely on filename alone; inspect full path, file headers (PE), and cryptographic hashes. |
| **Tampering** | Malware attempting to delete `sharus.exe` or modify signature databases | Secure file permissions (ACLs), read-only signature verification, running as a protected Windows Service. |
| **Repudiation** | Malware wiping log events to cover its tracks | Append-only tamper-resistant audit logs; write directly to Windows Event Log. |
| **Information Disclosure** | Leakage of quarantined personal data | Encrypt all quarantined items with AES-256 before storing them in the vault. |
| **Denial of Service** | "Zip Bombs" (42.zip), recursive folder loops, or giant files exhausting RAM | Hard maximum file scan limits; chunk-based streaming buffer; recursion depth limits. |
| **Elevation of Privilege** | Buffer overflow in file path parsing (`strcpy` exploit) | Strictly avoid unsafe C library functions (`strcpy`, `sprintf`); enforce bounded alternatives (`strncpy`, `snprintf`). |

---

## 2. Memory Safety in Pure C

Because Sharus is written in C, memory safety is enforced through strict coding standards:

1. **Zero Unchecked Pointers:**
   * Every memory allocation (`malloc`, `realloc`) must be immediately validated with assertions or graceful fallback handlers (`assert(p)`).
2. **Buffer Overflow Prevention:**
   * Never use `gets()`, `strcpy()`, or `scanf("%s")`.
   * Enforce bounded string operations:
     ```c
     strncpy((char *)e.dir, (char *)path, sizeof(e.dir) - 1);
     e.dir[sizeof(e.dir) - 1] = '\0'; /* Guaranteed null-termination */
     ```
3. **Double-Free & Use-After-Free Prevention:**
   * Immediately set pointers to `NULL` after freeing:
     ```c
     free(db.entries);
     db.entries = NULL;
     ```

---

## 3. Safe Malware Handling & Quarantine Protocol

When Sharus detects a malicious file, it must never allow accidental execution:

```text
[ Infected File Detected ]
         |
         v
1. Acquire exclusive lock (prevent any other process from launching it)
         |
         v
2. XOR/AES encrypt file content in-place (renders binary un-executable)
         |
         v
3. Move to isolated vault: .quarantine/<sha256>.vir
         |
         v
4. Write audit metadata: .quarantine/<sha256>.meta
         |
         v
5. Set restrictive Windows ACLs (SYSTEM & Administrator only)
```

---

## 4. Privilege Boundary & Execution Model
* **Scanning Mode:** Runs with standard user privileges when auditing user directories; requests Administrator elevation (`runas`) when scanning system directories (`C:\Windows`, `Program Files`).
* **Real-Time Guard:** Runs as a native background **Windows Service** under `NT AUTHORITY\SYSTEM` to ensure continuous background protection even when users log off.

