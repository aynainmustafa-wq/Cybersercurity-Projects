# OWASP Top 10:2025 — Lab Write-Ups

Hands-on vulnerability analysis, reproduction workflows, and secure code remediation aligned with the **OWASP Top 10:2025** web application security risks.

All scenarios reference isolated, authorized training environments from **PortSwigger Web Security Academy**.

## Progress Tracker

- [x] **A01:2025** — [Broken Access Control](./A01_Broken_Access_Control/README.md) *(now includes SSRF)*
- [ ] **A02:2025** — Security Misconfiguration
- [ ] **A03:2025** — Software Supply Chain Failures
- [ ] **A04:2025** — Cryptographic Failures
- [x] **A05:2025** — [Injection](./A05_Injection/README.md)
- [ ] **A06:2025** — Insecure Design
- [x] **A07:2025** — [Authentication Failures](./A07_Authentication_Failures/README.md)
- [ ] **A08:2025** — Software or Data Integrity Failures
- [ ] **A09:2025** — Security Logging & Alerting Failures
- [ ] **A10:2025** — Mishandling of Exceptional Conditions

## Portfolio Connections

- **`A05:2025` (Injection)** connects directly to parameterized SQLite queries used to protect baseline records in [File Integrity Monitor (FIM)](../FIM%20Code).
- **`A07:2025` (Authentication Failures)** pairs with the credential-attack telemetry and MITRE ATT&CK classification in [Low-Interaction Honeypot + TTP Dashboard](../Low_Interaction_Honeypot).

## Disclaimer

All techniques, payloads, and code snippets in this folder are strictly for **educational purposes, secure coding practice, and authorized lab environments**.
