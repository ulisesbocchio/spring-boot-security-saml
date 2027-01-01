# Security Policy

## Supported Versions

| Version | Spring Boot | Spring Security | OpenSAML | Supported |
|---|---|---|---|---|
| **`2.1.x`** *(current)* | `4.2.x` | `7.2.x` | `5.2.x` | :white_check_mark: Active (new features & security fixes) |
| `2.0.x` | `4.2.x` | `7.2.x` | `5.2.x` | :x: Superseded — upgrade to the current `2.x` line |
| `1.x` | `1.4` – `2.1` | `4.x` – `5.1` | `2.x` | :x: End of life (archived on the [`1.x` branch](https://github.com/ulisesbocchio/spring-boot-security-saml/tree/1.x)) |

## Reporting a Vulnerability

Please **do not** open public GitHub issues, discussions, or pull requests for suspected security vulnerabilities.

To report a vulnerability, please use [GitHub Private Vulnerability Reporting](https://github.com/ulisesbocchio/spring-boot-security-saml/security/advisories/new) (accessible via the repository's **Security** tab → **Advisories** → **Report a vulnerability**).

### What to Include in a Report

To help us triage and resolve the issue efficiently, please include:

- **Affected Version(s) and Module(s):** The exact release version(s) (e.g., `2.1.0`) and affected module(s) (`spring-boot-security-saml-starter`, `spring-boot-security-saml`, `spring-boot-security-saml-test`).
- **Reproduction Steps or PoC:** A minimal reproducible example, SAML assertion/metadata snippet, or step-by-step instructions demonstrating the issue.
- **Impact & Threat Model Assumptions:** What an attacker could achieve (e.g., authentication bypass, signature/assertion forgery, SSRF, open redirect, privilege escalation) and required prerequisites.
- **Suggested Fix:** Any proposed patch, mitigation, or design suggestion if available.

### Response & Disclosure Expectations

- **Triage Acknowledgement:** Best-effort triage acknowledgement within a few business days.
- **Coordinated Disclosure:** We work collaboratively with reporters to verify, patch, and release fixes before public disclosure.
- **CVE Assignment:** When applicable, CVE identifiers and coordinated security advisories will be published via GitHub Security Advisories.

## Security Architecture & Hardening Guides

For security architecture details and hardening guidance, consult:

- [Architecture & Security Model](docs/explanation/architecture-and-security.md) — Auto-configuration ordering, CSRF preservation, SSRF & open-redirect defenses, credential validation, and memory hygiene.
- [Certificates, Encrypted Keys & Key Rotation](docs/how-to/certificates-and-key-rotation.md) — Hardened `Saml2CredentialLoader`, minimum key-size enforcement, encrypted PKCS#8/PKCS#12 loading, and zero-downtime key rotation.
- [Running Behind a Load Balancer / Reverse Proxy](docs/how-to/behind-load-balancer.md) — Trusted `saml.sso.proxy.base-url` configuration and `allowed-redirect-hosts` open-redirect protection.
