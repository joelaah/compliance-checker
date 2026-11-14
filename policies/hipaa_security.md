# Regulatory Compliance Policy: HIPAA Security Rule & HITECH Act

**Identifier**: `POL-HIPAA-HITECH-2024-V1`  
**Standard**: Health Insurance Portability and Accountability Act (45 CFR Part 160 & Part 164 Subparts A, C, E) & HITECH Act  
**Classification**: Protected Health Information (ePHI) Statutory Mandate  
**Enforcement Authority**: U.S. Department of Health and Human Services (HHS) Office for Civil Rights (OCR)

---

## 1. Scope & Objective
This specification mandates administrative, technical, and physical safeguards for systems that create, receive, maintain, or transmit electronic Protected Health Information (ePHI). Any compromise of ePHI triggers statutory reporting and severe tiered penalties under the HITECH Act (up to $2,000,000+ annually).

---

## 2. Technical Safeguards (§164.312)

### §164.312(a)(1) - Access Control & Least Privilege
- **Requirement**: Implement technical policies and procedures for electronic information systems that maintain ePHI to allow access only to those persons or software programs that have been granted access rights.
- **Implementation Specifications**:
  - Unique User Identification (§164.312(a)(2)(i)): Assign a unique name and/or number for identifying and tracking user identity.
  - Emergency Access Procedure (§164.312(a)(2)(ii)): Establish procedures for obtaining necessary ePHI during an emergency.
  - Automatic Logoff (§164.312(a)(2)(iii)): Terminate electronic sessions after a predetermined time of inactivity.
- **Rule Association**:
  - `SEC-AUTH-01`, `SEC-CSHARP-AUTH`: Enforce strict authentication on all APIs and endpoints handling patient medical records.
  - `SEC-SUPABASE-RLS`: Database tables storing health records must enforce Row Level Security (RLS) restricting reads to authorized patients and care providers.

### §164.312(a)(2)(iv) - Cryptographic Protection at Rest
- **Requirement**: Implement a mechanism to encrypt and decrypt ePHI whenever deemed reasonable and appropriate. In cloud architectures, encryption at rest is mandatory to meet the safe harbor breach standard.
- **Implementation Specifications**:
  - Symmetric encryption with AES-256-GCM or AES-256-CBC with authenticated MAC.
  - Cryptographic keys must never be hardcoded in source code or client bundles.
- **Rule Association**:
  - `SEC-SECRET-AWS`, `SEC-SECRET-DB`, `SEC-SECRET-JWT`, `SEC-SECRET-OPENAI`: Zero plaintext secrets or credentials in source code.
  - `SEC-CRYPTO-WEAK`: Obsolete algorithms (MD5, SHA-1, DES, RC4) are strictly prohibited.

### §164.312(b) - Audit Controls & Activity Logging
- **Requirement**: Implement hardware, software, and/or procedural mechanisms that record and examine activity in information systems that contain or use electronic protected health information.
- **Implementation Specifications**:
  - All read, write, modification, and deletion access to ePHI must generate immutable, tamper-resistant audit logs.
  - Logs must record user identity, timestamp, action type, IP address, and resource accessed.
  - Silent error suppression (`_ = err` or empty `catch`) is strictly prohibited (`SEC-GO-ERROR`).

### §164.312(c)(1) - Integrity & Taint Defense
- **Requirement**: Implement policies and procedures to protect electronic protected health information from improper alteration or destruction.
- **Rule Association**:
  - `SEC-SQLI-01`, `SEC-SQLI-02`: Parameterized queries are mandatory to prevent SQL injection and data tampering across healthcare databases.
  - `SEC-CMD-INJECT`: Prohibit dynamic command execution on medical devices or server infrastructure.
  - `SEC-RUST-UNWRAP`: Prevent denial-of-service crashes on input boundaries handling clinical data.

### §164.312(d) - Person or Entity Authentication
- **Requirement**: Implement procedures to verify that a person or entity seeking access to electronic protected health information is the one claimed.
- **Implementation Specifications**:
  - Multi-Factor Authentication (MFA) must be enforced for all administrative and remote clinical portal access.

### §164.312(e)(1) - Transmission Security
- **Requirement**: Implement technical security measures to guard against unauthorized access to electronic protected health information that is being transmitted over an electronic communications network.
- **Implementation Specifications**:
  - End-to-end encryption in transit utilizing TLS 1.2 or TLS 1.3 with forward secrecy ciphers.
  - Prohibit unconsented third-party data dispatch, session recording of patient intake forms, or external dynamic font IP leaks (`SEC-PRIV-GOOGLE-FONTS`, `SEC-PRIV-SESSION-REPLAY`).

---

## 3. Privacy & Governance Safeguards (§164.502, §164.504)

### Business Associate Agreements (BAAs)
- Cloud infrastructure providers, database hosting vendors (Supabase, AWS), and third-party AI APIs (OpenAI, Anthropic) must have an executed, active Business Associate Agreement (BAA) before processing ePHI.

### §164.400 - Breach Notification Rule
- Breaches affecting 500 or more individuals must be reported to HHS OCR and prominent media outlets within 60 calendar days of discovery without unreasonable delay.
