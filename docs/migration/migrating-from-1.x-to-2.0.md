# Migrating from `1.x` to `2.0`

`spring-boot-security-saml` `2.0` is a **clean-break modernization** built on **Spring Boot 4.2+**, **Spring Security 7.2+** (`spring-security-saml2-service-provider`), **OpenSAML 5**, and **Java 17+**.

The legacy `1.x` line (Spring Boot 1.4–2.1, EOL `spring-security-saml2-core` 1.0.x, OpenSAML 2, `javax.servlet`) is archived on the [`1.x` branch](https://github.com/ulisesbocchio/spring-boot-security-saml/tree/1.x) and receives no further updates.

---

## 1. Prerequisites & Dependencies

| Concern | `1.x` (Archived) | `2.0` (Current) |
|---|---|---|
| Java | Java 8 | **Java 17+** (`--release 17`; tested on 17, 21, 25) |
| Spring Boot | `1.4` – `2.1` | **`4.2.x`** |
| Spring Security | `4.x` – `5.1` + EOL `spring-security-saml2-core` | **`7.2.x`** (`spring-security-saml2-service-provider`) |
| OpenSAML | `2.x` (EOL) | **`5.2.x`** (Shibboleth releases repository) |
| Servlet API | `javax.servlet.*` | **`jakarta.servlet.*`** |
| Starter artifact | `spring-boot-security-saml` (single module) | **`spring-boot-security-saml-starter`** (recommended) + `spring-boot-security-saml` + `spring-boot-security-saml-test` |

### Update `pom.xml`

Add the Shibboleth releases repository and replace the `1.x` dependency with `spring-boot-security-saml-starter`:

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
        <version>2.0.0</version>
    </dependency>
</dependencies>
```

---

## 2. Configuration Property Mapping

In `2.0`, Identity Provider metadata and SP key registration use Spring Boot's standard `spring.security.saml2.relyingparty.*` properties, while opinionated Service Provider behavior lives under `saml.sso.*`:

| `1.x` Property | `2.0` Equivalent |
|---|---|
| `saml.sso.idp.metadata-location` | `spring.security.saml2.relyingparty.registration.<id>.assertingparty.metadata-uri` |
| `saml.sso.key-manager.*` (JKS store/alias/pass) | `spring.security.saml2.relyingparty.registration.<id>.signing.credentials` / `decryption.credentials`, or `Saml2CredentialLoader` (PEM, encrypted PKCS#8, DER, PKCS#12, JKS) |
| `saml.sso.default-success-url` | `saml.sso.default-success-url` |
| `saml.sso.default-failure-url` | `saml.sso.default-failure-url` |
| `saml.sso.logout.default-target-url` | `saml.sso.logout-success-url` |
| `saml.sso.idp-selection-page-url` | `saml.sso.discovery.enabled=true` + `saml.sso.discovery.login-page` |
| `saml.sso.context-provider.lb.*` (load balancer) | `saml.sso.proxy.enabled=true` + `saml.sso.proxy.base-url` |
| `saml.sso.profile-options.*` / `saml.sso.extended-metadata.*` | Standard Spring Security `RelyingPartyRegistration` properties / builder (`wantAuthnRequestsSigned`, `authnRequestsSigned`, bindings, SLO) |
| `saml.sso.enable-sso` / `saml.sso.sso-processing-url` | Auto-configured by Spring Security (`/saml2/authenticate?registrationId={id}`, `/login/saml2/sso/{registrationId}`) |

See the complete [Configuration Properties Reference](../reference/configuration-properties.md).

---

## 3. Java Configuration: `ServiceProviderConfigurerAdapter` → `SamlServiceProviderCustomizer`

Spring Security 6/7 removed `WebSecurityConfigurerAdapter`. Replace `ServiceProviderConfigurerAdapter` with either:

### Option A — Refine the auto-configured chain with `SamlServiceProviderCustomizer`

```java
@Configuration
public class SamlSecurityConfig {

    @Bean
    SamlServiceProviderCustomizer customizer() {
        return http -> http.authorizeHttpRequests(auth -> auth
                .requestMatchers("/admin/**").hasRole("ADMIN")
        );
    }
}
```

### Option B — Define your own `SecurityFilterChain` bean

Whenever you define your own `@Bean SecurityFilterChain`, `SamlServiceProviderAutoConfiguration` automatically backs off its default filter chain while still providing `Saml2CredentialLoader`, `IdpDiscoveryService`, `OpenSaml5AuthenticationProvider`, and `@SAMLUser`.

---

## 4. User Principal & `@SAMLUser`

| `1.x` | `2.0` |
|---|---|
| `@SAMLUser SAMLUserDetails` (`org.springframework.security.saml.SAMLUserDetails` / `SAMLCredential`) | `@SAMLUser Saml2UserDetails` (`com.github.ulisesbocchio.spring.boot.security.saml.user.Saml2UserDetails`) |
| Custom `SAMLUserDetailsService` | Declarative `saml.sso.user.*` properties, optional `UserDetailsService` bridge (`saml.sso.user.use-user-details-service=true`), or custom `Saml2UserDetailsMapper` / `Saml2AuthoritiesExtractor` beans |

`Saml2UserDetails` implements both `UserDetails` and `AuthenticatedPrincipal`, exposes `getUsername()`, `getRegistrationId()`, `getAttributes()`, `getFirstAttributeAsString(name)`, `getAttributeAsStrings(name)`, `getSessionIndexes()`, and `getAuthorities()`, and redacts raw attribute values in `toString()`.

---

## 5. Endpoint URL Changes

Spring Security 7 uses standardized SAML 2.0 Service Provider paths:

| Endpoint | `1.x` Path | `2.0` Path |
|---|---|---|
| SP-initiated SSO login | `/saml/login` | `/saml2/authenticate?registrationId={registrationId}` |
| Assertion Consumer Service (ACS) | `/saml/SSO` | `/login/saml2/sso/{registrationId}` |
| SP Metadata | `/saml/metadata` | `/saml2/service-provider-metadata/{registrationId}` |
| Single Logout (SLO) | `/saml/SingleLogout` | `/logout/saml2/slo` |

> **Action Required in IdP:** Update your Identity Provider's ACS URL, SP Entity ID, and Single Logout URL (or re-import SP metadata from `/saml2/service-provider-metadata/{registrationId}`).

---

## 6. Security Improvements in `2.0`

- **CSRF is preserved by default** (never globally disabled).
- **Open-redirect protection** validates `default-success-url`, `default-failure-url`, `logout-success-url`, and `discovery.login-page`.
- **SSRF protection** restricts private-key/keystore locations to local resources (`KeyResourceLocations`) and blocks link-local/cloud-metadata hosts on remote metadata URIs (`MetadataUriValidator`).
- **Minimum key strength & keypair matching** enforced by default (`>= 2048`-bit RSA, `>= 256`-bit EC) for credentials loaded via `Saml2CredentialLoader` (Spring Boot's built-in `spring.security.saml2.relyingparty.*` property loader does not run those checks; see [Certificates, Encrypted Keys & Key Rotation](../how-to/certificates-and-key-rotation.md)).
- **No committed test keys**: `spring-boot-security-saml-test` generates fresh ephemeral keys per test run.

---

[← Back to Documentation Index](../README.md)
