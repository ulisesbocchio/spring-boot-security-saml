# Changelog

All notable changes to `spring-boot-security-saml` are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

---

## [2.1.0] - 2026-12-29

### Added
- Declarative `AuthnRequest` customization properties and `Saml2AuthnRequestCustomizer` hook (`saml.sso.authn-request.*`).
- Service Provider `EntityDescriptor` metadata extension hooks and declarative `<md:AttributeConsumingService>` configuration (`saml.sso.metadata.*`).
- Selective route protection (`saml.sso.protected-paths`) without replacing the auto-configured `SecurityFilterChain`.
- End-to-end real-Chromium Playwright browser test suite in `spring-boot-security-saml-samples` (`spring-boot-security-saml-demo-browser-e2e`).

---

## [2.0.0] - 2026-12-29

### Changed
- Complete modernization to Java 17+, Spring Boot `4.2.x`, Spring Security `7.2.x` (`spring-security-saml2-service-provider`), and OpenSAML `5.2.x`.
- Split into three focused modules: `spring-boot-security-saml-starter`, `spring-boot-security-saml`, and `spring-boot-security-saml-test`.
- Archived legacy Spring Boot 1.x/2.x + OpenSAML 2 line on the `1.x` branch.

### Added
- Hardened `Saml2CredentialLoader` supporting PKCS#8 (plain & encrypted), PKCS#1, SEC1, DER, PKCS#12/JKS, RSA & EC keys, minimum key-size and keypair verification, and SSRF location guards.
- Immutable PII-redacted `Saml2UserDetails`, `@SAMLUser` argument resolver, attribute-to-authority extraction with allowlisting, and optional `UserDetailsService` bridge.
- Multi-IdP `IdpDiscoveryService`, TTL-cached `RefreshingRelyingPartyRegistrationRepository`, and SSRF-hardened `MetadataUriValidator`.
- Trusted reverse-proxy `saml.sso.proxy.base-url` resolution and `allowed-redirect-hosts` open-redirect protection.
- Offline `InMemorySamlTestIdp`, `SamlTestCredentials`, and `Saml2MockMvcHelper` in `spring-boot-security-saml-test`.
- GraalVM Native Image AOT hints and Diátaxis documentation with automated `scripts/verify-docs.py`.

[Unreleased]: https://github.com/ulisesbocchio/spring-boot-security-saml/compare/spring-boot-security-saml-parent-2.1.0...master
[2.1.0]: https://github.com/ulisesbocchio/spring-boot-security-saml/compare/spring-boot-security-saml-parent-2.0.0...spring-boot-security-saml-parent-2.1.0
[2.0.0]: https://github.com/ulisesbocchio/spring-boot-security-saml/releases/tag/spring-boot-security-saml-parent-2.0.0
