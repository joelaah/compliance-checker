# Regulatory Compliance Policy: PCI-DSS v4.0 Payment Card Industry Standard

**Identifier**: `POL-PCI-DSS-V4-2024-V1`  
**Standard**: Payment Card Industry Data Security Standard (PCI-DSS) Version 4.0  
**Classification**: Global Financial & Payment Card Security Standard  
**Enforcement Authority**: Major Card Brands (Visa, MasterCard, Amex, Discover, JCB) & Qualified Security Assessors (QSA)

---

## 1. Scope & Objective
This specification mandates baseline architectural controls for all systems, networks, and applications that store, process, or transmit Cardholder Data (CHD) or Sensitive Authentication Data (SAD). Failure to comply results in merchant fines (up to $100,000/month), increased transaction processing fees, and mandatory forensic audit mandates.

---

## 2. Technical Security Requirements

### Requirement 3: Protect Stored Account Data
- **3.2**: Do not store sensitive authentication data (SAD) after authorization (card verification code, full track data, PIN).
- **3.3 / 3.4**: Mask Primary Account Numbers (PAN) when displayed (show maximum first 6 and last 4 digits). Render PAN unreadable anywhere it is stored using strong one-way hash functions, truncation, tokenization, or strong cryptography with associated key-management processes.
- **Rule Association**:
  - `SEC-SECRET-AWS`, `SEC-SECRET-DB`, `SEC-SECRET-JWT`: Zero plaintext credentials, database secrets, or master encryption keys in repositories.
  - `SEC-FLUTTER-SHARED-PREFS`: Prohibit storing sensitive financial records or account identifiers in unencrypted mobile storage (`SharedPreferences` / `UserDefaults`).

### Requirement 4: Protect Cardholder Data with Strong Cryptography in Transit
- **4.1 / 4.2**: Use strong cryptography and security protocols to safeguard sensitive cardholder data during transmission over open, public networks.
- **Implementation Specifications**:
  - TLS 1.2 or TLS 1.3 with AEAD cipher suites (ECDHE-RSA-AES256-GCM, ChaCha20-Poly1305).
  - Obsolete protocols (SSL, TLS 1.0, TLS 1.1) and broken hashes (MD5, SHA-1) are strictly prohibited (`SEC-CRYPTO-WEAK`).

### Requirement 6: Develop and Maintain Secure Systems and Software
- **6.2**: Bespoke and custom software must be developed securely, adhering to secure software development lifecycles (SSDLC).
- **6.3**: Security vulnerabilities in software must be identified and managed prior to deployment.
- **6.4**: Public-facing web applications must be protected against attacks continuously via automated technical solutions (SAST / DAST / Agentic RAG).
- **6.5 - Common Coding Vulnerabilities**:
  - **Injection Flaws (`SEC-SQLI-01`, `SEC-SQLI-02`)**: Mandatory parameterized queries across all database drivers. Dynamic string concatenation in SQL queries is strictly prohibited.
  - **OS Command Injection (`SEC-CMD-INJECT`)**: Parameterize all system executions; do not pass user data to command shells.
  - **Cross-Site Scripting (`SEC-XSS-DOM`)**: Sanitize and HTML-encode all user input before rendering in DOM structures (`innerHTML`).
  - **Buffer Overflows (`SEC-C-BUFFER`, `SEC-CPP-BUFFER`)**: Ban deprecated unsafe C/C++ memory functions (`strcpy`, `sprintf`, `gets`). Use bounds-checked functions (`strncpy`, `snprintf`).
  - **Broken Access Control (`SEC-AUTH-01`, `SEC-CSHARP-AUTH`)**: Validate server-side authorization tokens on all payment processing and transaction history endpoints.

### Requirement 8: Identify Users and Authenticate Access to System Components
- **8.2**: Ensure strong authentication for all system access.
- **8.4**: Multi-Factor Authentication (MFA) is required for all access into the Cardholder Data Environment (CDE).
- **8.5**: Prohibit hardcoded administrative credentials or default passwords in source code or deployment manifests.

### Requirement 10: Log and Monitor All Access to System Components and Cardholder Data
- **10.2**: Implement automated audit trails for all system components to reconstruct events (individual user access to CHD, invalid logical access attempts, elevation of privileges).
- **10.5**: Secure audit trail records so they cannot be altered. Silent exception handling or discarding error telemetry is prohibited (`SEC-GO-ERROR`).

### Requirement 11: Regularly Test Security of Systems and Networks
- Automated code reviews and compliance gating must execute on pull requests prior to merging into production branches.
