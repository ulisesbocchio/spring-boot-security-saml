<div align="center">

# spring-boot-security-saml

**Zero-boilerplate SAML 2.0 Service Provider for Spring Boot 4 — built on Spring Security 7 and OpenSAML 5, with hardened credential loading, `@SAMLUser` & role mapping, multi-IdP discovery, reverse-proxy support, and an in-process Test IdP.**

[![Java CI](https://github.com/ulisesbocchio/spring-boot-security-saml/actions/workflows/maven.yml/badge.svg?branch=master)](https://github.com/ulisesbocchio/spring-boot-security-saml/actions/workflows/maven.yml)
[![Maven Central](https://img.shields.io/maven-central/v/com.github.ulisesbocchio/spring-boot-security-saml-starter?style=flat-square&label=Maven%20Central)](https://central.sonatype.com/artifact/com.github.ulisesbocchio/spring-boot-security-saml-starter)
[![Java](https://img.shields.io/badge/Java-17%20%7C%2021%20%7C%2025-ED8B00?style=flat-square)](https://adoptium.net/)
[![Spring Boot](https://img.shields.io/badge/Spring%20Boot-4.2%2B-6DB33F?style=flat-square&logo=springboot&logoColor=white)](https://spring.io/projects/spring-boot)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue?style=flat-square)](LICENSE)

[60-Second Quick Start](#quick-start) · [Documentation Index](docs/README.md) · [Configuration Reference](docs/reference/configuration-properties.md) · [1.x → 2.0 Migration](docs/migration/migrating-from-1.x-to-2.0.md) · [Samples](https://github.com/ulisesbocchio/spring-boot-security-saml-samples)

</div>

---

`spring-boot-security-saml` 2.x layers cleanly on top of Spring Security's first-party `spring-security-saml2-service-provider` and OpenSAML 5 to eliminate repetitive Service Provider boilerplate without hiding or weakening Spring Security's cryptographic validation or CSRF protection.

> **Looking for legacy `1.x` (Spring Boot 1.x / 2.x & OpenSAML 2)?**
> The legacy line is archived on the [`1.x` branch](https://github.com/ulisesbocchio/spring-boot-security-saml/tree/1.x). `2.0` is a clean-break modernization on Spring Boot 4, Spring Security 7, and OpenSAML 5. See [Migrating from `1.x` to `2.0`](docs/migration/migrating-from-1.x-to-2.0.md).

## Table of Contents

- [Quick Start](#quick-start)
- [Features & How-To Guides](#features--how-to-guides)
- [Modules](#modules)
- [Reference, Migration & Architecture](#reference-migration--architecture)
- [Sample Projects](#sample-projects)
- [Compatibility & Versions](#compatibility--versions)
- [Support & License](#support--license)

---

## Quick Start

Complete loop in under 60 seconds: **add starter → configure IdP & `saml.sso.*` → inject `@SAMLUser`**.

### 1. Add the Shibboleth repository and starter dependency

OpenSAML 5 artifacts are published in the Shibboleth Maven repository, so declare it alongside the starter:

<details open>
<summary><b>Maven (<code>pom.xml</code>)</b></summary>

```xml
<repositories>
    <repository>
        <id>shibboleth-releases</id>
        <url>https://build.shibboleth.net/maven/releases/</url>
        <snapshots>
            <enabled>false</enabled>
        </snapshots>
    </repository>
</repositories>

<dependencies>
    <dependency>
        <groupId>com.github.ulisesbocchio</groupId>
        <artifactId>spring-boot-security-saml-starter</artifactId>
        <version>2.1.0</version>
    </dependency>
</dependencies>
```

</details>

<details>
<summary><b>Gradle (<code>build.gradle</code>)</b></summary>

```groovy
repositories {
    mavenCentral()
    maven { url 'https://build.shibboleth.net/maven/releases/' }
}

dependencies {
    implementation 'com.github.ulisesbocchio:spring-boot-security-saml-starter:2.1.0'
}
```

</details>

### 2. Configure your Identity Provider & `saml.sso.*`

Use standard Spring Boot `spring.security.saml2.relyingparty.*` for your IdP registration and `saml.sso.*` for endpoints, attribute-to-role mapping, and defaults:

```yaml
spring:
  security:
    saml2:
      relyingparty:
        registration:
          okta:
            assertingparty:
              metadata-uri: https://idp.example.com/app/metadata

saml:
  sso:
    default-success-url: /home
    permit-all-paths:
      - /
      - /error
    user:
      username-attribute: email
      authority-attributes:
        - groups
```

### 3. Inject `@SAMLUser` in your controller

```java
@RestController
public class HomeController {

    @GetMapping("/home")
    public Map<String, Object> home(@SAMLUser Saml2UserDetails user) {
        return Map.of(
                "username", user.getUsername(),
                "idp", user.getRegistrationId(),
                "authorities", user.getAuthorities().stream()
                        .map(GrantedAuthority::getAuthority)
                        .toList()
        );
    }
}
```

Want a full 5-minute guided walkthrough with a passing offline `@SpringBootTest`? Follow [Your First SAML 2.0 Spring Boot App →](docs/tutorials/first-saml2-app.md).

---

## Features & How-To Guides

Every guide is self-contained and backed by runnable tests in [`spring-boot-security-saml-samples`](https://github.com/ulisesbocchio/spring-boot-security-saml-samples):

| Area | What You Get | Guide |
|---|---|---|
| **Multi-IdP Discovery & Metadata Refresh** | `IdpDiscoveryService`, custom `/idpselection` login page, lock-free TTL-cached `RefreshingRelyingPartyRegistrationRepository` with stale-on-error fallback, and SSRF-hardened `MetadataUriValidator` | [Multi-IdP Discovery & Metadata Refresh](docs/how-to/multi-idp-and-discovery.md) |
| **Credentials & Key Rotation** | Hardened `Saml2CredentialLoader` supporting unencrypted/encrypted PKCS#8 PEM, PKCS#1, SEC1, DER, PKCS#12/JKS, RSA & EC keys, cert chains, minimum key-size & keypair-match checks, and SSRF location guards | [Certificates, Encrypted Keys & Key Rotation](docs/how-to/certificates-and-key-rotation.md) |
| **Users, `@SAMLUser` & Authorities** | Immutable PII-redacted `Saml2UserDetails`, `@SAMLUser` MVC resolver, declarative attribute-to-authority extraction with allowlisting, and optional `UserDetailsService` bridge with account status checks | [Mapping Users, Attributes & Roles](docs/how-to/mapping-users-and-roles.md) |
| **Reverse Proxies & Load Balancers** | Trusted external `saml.sso.proxy.base-url` resolution across `AuthnRequest`, ACS `Destination`, SP metadata, and SLO, plus open-redirect protection via `allowed-redirect-hosts` | [Running Behind a Load Balancer / Reverse Proxy](docs/how-to/behind-load-balancer.md) |
| **Offline End-to-End Testing** | `InMemorySamlTestIdp` (ephemeral RSA/EC keys, signed & AES-256-GCM+RSA-OAEP encrypted assertions) and `Saml2MockMvcHelper` with zero external IdP or committed keys | [Testing End-to-End with the In-Process Test IdP](docs/how-to/testing-with-local-idp.md) |

---

## Modules

| Artifact | Purpose |
|---|---|
| `spring-boot-security-saml-starter` | Drop-in Spring Boot starter (`AutoConfiguration.imports`) pulling in `spring-boot-starter-security-saml2`, `spring-boot-starter-webmvc`, and core. |
| `spring-boot-security-saml` | Core library: `SamlSsoProperties`, `@EnableSAMLSSO`, non-invasive `SecurityFilterChain` auto-configuration, `SamlServiceProviderCustomizer`, `Saml2CredentialLoader`, `@SAMLUser`, `IdpDiscoveryService`, `RefreshingRelyingPartyRegistrationRepository`, reverse-proxy resolver, and GraalVM AOT hints. |
| `spring-boot-security-saml-test` | Test-scoped utilities: `InMemorySamlTestIdp`, `SamlTestCredentials`, and `Saml2MockMvcHelper` for offline OpenSAML 5 integration tests. |

---

## Reference, Migration & Architecture

- [Documentation Index (Diátaxis)](docs/README.md) — Full table of tutorials, how-to guides, references, migration notes, and architecture deep dives.
- [Configuration Properties Reference](docs/reference/configuration-properties.md) — Every `saml.sso.*` property, type, and default (automatically verified in CI against `spring-configuration-metadata.json`).
- [Extension Points & Auto-Configured Beans](docs/reference/extension-points-and-beans.md) — Every overridable bean, customizer hook, and back-off condition.
- [Migrating from `1.x` to `2.0`](docs/migration/migrating-from-1.x-to-2.0.md) — Complete upgrade path from legacy Spring Boot 1.x/2.x + OpenSAML 2.
- [Architecture & Security Model](docs/explanation/architecture-and-security.md) — Auto-configuration ordering, CSRF preservation, SSRF/open-redirect defenses, memory hygiene, and GraalVM Native Image support.

---

## Sample Projects

[`spring-boot-security-saml-samples`](https://github.com/ulisesbocchio/spring-boot-security-saml-samples) is the library's coupled application-level integration test suite, verified on every CI commit across Java 17, 21, and 25 (Zulu & Temurin) plus real-Chromium Playwright E2E:

- [`spring-boot-security-saml-demo-starter`](https://github.com/ulisesbocchio/spring-boot-security-saml-samples/tree/master/spring-boot-security-saml-demo-starter) — Minimal zero-boilerplate starter + SP metadata + signed SAML 2.0 SSO.
- [`spring-boot-security-saml-demo-dsl`](https://github.com/ulisesbocchio/spring-boot-security-saml-samples/tree/master/spring-boot-security-saml-demo-dsl) — Explicit `@EnableSAMLSSO` + `SamlServiceProviderCustomizer` DSL + preserved CSRF.
- [`spring-boot-security-saml-demo-multi-idp`](https://github.com/ulisesbocchio/spring-boot-security-saml-samples/tree/master/spring-boot-security-saml-demo-multi-idp) — Multi-IdP discovery page (`/idpselection`) with `IdpDiscoveryService` and `RefreshingRelyingPartyRegistrationRepository`.
- [`spring-boot-security-saml-demo-user-authorities`](https://github.com/ulisesbocchio/spring-boot-security-saml-samples/tree/master/spring-boot-security-saml-demo-user-authorities) — `@SAMLUser`, attribute-to-role allowlisting, and `UserDetailsService` bridging.
- [`spring-boot-security-saml-demo-credentials-encrypted`](https://github.com/ulisesbocchio/spring-boot-security-saml-samples/tree/master/spring-boot-security-saml-demo-credentials-encrypted) — Encrypted PKCS#8 PEM + PKCS#12 credentials + XML-encrypted assertions.
- [`spring-boot-security-saml-demo-reverse-proxy`](https://github.com/ulisesbocchio/spring-boot-security-saml-samples/tree/master/spring-boot-security-saml-demo-reverse-proxy) — TLS-terminating reverse proxy (`saml.sso.proxy.base-url`).
- [`spring-boot-security-saml-demo-browser-e2e`](https://github.com/ulisesbocchio/spring-boot-security-saml-samples/tree/master/spring-boot-security-saml-demo-browser-e2e) — Runnable SP + embedded loopback HTTP SAML 2.0 IdP with real-Chromium Playwright E2E tests (selective routes, discovery, HTTP-POST & HTTP-Redirect bindings, encrypted assertions, `AuthnRequest` customization, SP `AttributeConsumingService` metadata, and Single Logout).

---

## Compatibility & Versions

| `spring-boot-security-saml` | Spring Boot | Spring Security | OpenSAML | Java | Status |
|---|---|---|---|---|---|
| `2.x` (`master`) | `4.2.x` | `7.2.x` | `5.2.x` | `17+` (CI: 17, 21, 25) | Active |
| `1.x` ([`1.x` branch](https://github.com/ulisesbocchio/spring-boot-security-saml/tree/1.x)) | `1.4` – `2.1` | `4.x` – `5.1` | `2.x` | `8` | Archived (EOL) |

---

## Support & License

- **Security Policy:** [Report a Vulnerability](SECURITY.md)
- **Changelog:** [CHANGELOG.md](CHANGELOG.md)
- **Issues & Discussions:** [GitHub Issues](https://github.com/ulisesbocchio/spring-boot-security-saml/issues)
- **License:** [MIT License](LICENSE)
