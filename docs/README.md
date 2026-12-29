# Documentation Index

Documentation for `spring-boot-security-saml` 2.x is organized by **what you are trying to do** (following [Diátaxis](https://diataxis.fr/)):

---

## Tutorials *(Learn by doing — one clear path)*

- [Your First SAML 2.0 Spring Boot App](tutorials/first-saml2-app.md) — 5-minute end-to-end walkthrough from adding the starter to running a passing offline `@SpringBootTest` against `InMemorySamlTestIdp`.

---

## How-To Guides *(Focused, self-contained recipes)*

- [Multi-IdP Discovery & Dynamic Metadata Refresh](how-to/multi-idp-and-discovery.md) — Configure multiple Identity Providers, build an `/idpselection` chooser with `IdpDiscoveryService`, and refresh remote metadata safely with `RefreshingRelyingPartyRegistrationRepository` and `MetadataUriValidator`.
- [Certificates, Encrypted Keys & Key Rotation](how-to/certificates-and-key-rotation.md) — Load PEM, encrypted PKCS#8, DER, PKCS#12, and JKS signing/decryption credentials (RSA & EC) via `Saml2CredentialLoader` and rotate keys with zero downtime.
- [Mapping Users, Attributes & Roles](how-to/mapping-users-and-roles.md) — Inject `@SAMLUser Saml2UserDetails`, map assertion attributes to Spring Security roles with allowlisting, bridge to a local `UserDetailsService`, or plug in custom mappers.
- [Running Behind a Load Balancer or Reverse Proxy](how-to/behind-load-balancer.md) — Configure trusted external `saml.sso.proxy.base-url` URLs across `AuthnRequest`, ACS, SP metadata, and SLO, and allowlist external redirect hosts.
- [Customizing `AuthnRequest`, SP Metadata & Selective Route Protection](how-to/customizing-authn-metadata-and-routes.md) — Protect selected routes (`authorize-any-request-authenticated=false`), override `saml2:Issuer`/`ForceAuthn`/`IsPassive`, and add `<md:AttributeConsumingService>` or custom OpenSAML 5 metadata extensions.
- [Testing End-to-End with the In-Process Test IdP](how-to/testing-with-local-idp.md) — Write fast, deterministic, offline SAML 2.0 integration tests (signed & encrypted assertions) using `spring-boot-security-saml-test`.

---

## Reference *(Authoritative lookup tables)*

- [Configuration Properties Reference](reference/configuration-properties.md) — Every `saml.sso.*` property, Java type, default value, and behavior (CI-verified against `spring-configuration-metadata.json`).
- [Extension Points & Auto-Configured Beans](reference/extension-points-and-beans.md) — Every auto-configured bean, `@ConditionalOnMissingBean` override contract, `@EnableSAMLSSO`, `SamlServiceProviderCustomizer`, and AOT runtime hints.

---

## Migration & Upgrading

- [Migrating from `1.x` to `2.0`](migration/migrating-from-1.x-to-2.0.md) — Clean-break migration guide from legacy `1.x` (Spring Boot 1.x/2.x, OpenSAML 2) to `2.0` (Spring Boot 4, Spring Security 7, OpenSAML 5).

---

## Explanation *(Design & security deep dive)*

- [Architecture & Security Model](explanation/architecture-and-security.md) — Layering on Spring Security 7, auto-configuration ordering, CSRF preservation, SSRF & open-redirect defenses, secret hygiene, thundering-herd-free metadata refresh, and GraalVM Native Image support.

---

[← Back to Project README](../README.md)
