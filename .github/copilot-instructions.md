# GitHub Copilot instructions

This repo is a multi-module Maven build.

- Java: 17 (`--release 17`, CI tests Java 17/21/25 on Zulu and Temurin).
- Frameworks: Spring Boot 4.2.x, Spring Security 7.2.x (`spring-security-saml2-service-provider`), OpenSAML 5.
- Prefer BOM-managed dependency versions from the parent `pom.xml`; avoid adding new dependencies unless necessary.
- Preserve module boundaries (`spring-boot-security-saml`, `spring-boot-security-saml-starter`, `spring-boot-security-saml-test`).
- Keep public APIs clean, additive, and free of deprecation warnings; never globally disable CSRF or override user `SecurityFilterChain` beans unexpectedly.
- Testing: use JUnit Jupiter and AssertJ; use ephemeral runtime-generated keys from `spring-boot-security-saml-test` rather than committed private keys.
- Security: never log private keys, passwords, raw SAML tokens, or PII; guard key locations and metadata URIs against SSRF and redirect targets against open redirects.
- Documentation: keep `README.md` and Diátaxis `docs/` in sync with `SamlSsoProperties` and run `python3 scripts/verify-docs.py` after `mvn -B -ntp verify`.
- Pull requests & release notes: follow `.github/pull_request_template.md` and apply a primary label matching `.github/release.yml` (`breaking-change`, `security`, `feature`/`enhancement`, `bug`, `performance`, `doc update`, `ci`/`dependencies`, or `ignore-for-release`). See `AGENTS.md` for full guidance.
