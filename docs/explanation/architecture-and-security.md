# Architecture & Security Model

This document explains the architectural design and security invariants behind `spring-boot-security-saml` 2.x.

---

## 1. Layering on Spring Security 7 & OpenSAML 5

Rather than re-implementing XML canonicalization, signature validation, or SAML protocol state machines, `spring-boot-security-saml` 2.x layers strictly on top of Spring Security's first-party `spring-security-saml2-service-provider` and OpenSAML 5:

- **XML parsing, signature validation, assertion decryption, `InResponseTo` correlation, `Audience`/`Destination` checks, and `NotBefore`/`NotOnOrAfter` clock-skew validation** remain 100% handled by Spring Security's `OpenSaml5AuthenticationProvider` and OpenSAML 5.
- This library adds the **operational ergonomics** Spring Boot teams repeatedly build around SAML 2.0: declarative `saml.sso.*` defaults, hardened PEM/DER/PKCS#12 credential loading, `@SAMLUser` & role mapping, multi-IdP discovery, resilient TTL-cached metadata refresh, trusted reverse-proxy URL resolution, and an in-process OpenSAML 5 Test IdP.

---

## 2. Auto-Configuration Ordering & Non-Invasive Back-Off

`SamlServiceProviderAutoConfiguration` is declared with:

```java
@AutoConfiguration(before = {
    Saml2RelyingPartyAutoConfiguration.class,
    SecurityAutoConfiguration.class
})
```

Why this ordering matters:
1. Spring Boot's `Saml2RelyingPartyAutoConfiguration` registers a default `SecurityFilterChain` via its imported `Saml2LoginConfiguration` whenever no user `SecurityFilterChain` exists.
2. By ordering `SamlServiceProviderAutoConfiguration` **before** `Saml2RelyingPartyAutoConfiguration`, our `samlServiceProviderSecurityFilterChain` bean (guarded by `@ConditionalOnMissingBean(SecurityFilterChain.class)` and `RelyingPartyConfiguredCondition`) takes precedence over Boot's bare default chain — while still backing off completely if the application defines its own `SecurityFilterChain` bean.
3. `RelyingPartyConfiguredCondition` is an `AnyNestedCondition` evaluated at `ConfigurationPhase.REGISTER_BEAN` that matches if **either** a `RelyingPartyRegistrationRepository` bean exists **or** at least one `spring.security.saml2.relyingparty.registration.*` property is bound in the `Environment`. That lets Boot's `Saml2RelyingPartyRegistrationConfiguration` create `RelyingPartyRegistrationRepository` from properties while our `SecurityFilterChain` still wins.
4. `@EnableSAMLSSO` uses `@ImportAutoConfiguration(SamlServiceProviderAutoConfiguration.class)` rather than `@Import(...)`, ensuring deferred auto-configuration ordering when users opt in without the starter.

---

## 3. Security Invariants

### CSRF Protection Preserved
The auto-configured `SecurityFilterChain` **never** calls `csrf.disable()`. Spring Security automatically exempts the SAML 2.0 ACS callback (`/login/saml2/sso/{registrationId}`) and SLO callback endpoints while keeping CSRF protection active for all application endpoints.

### SSRF Defenses
- **Credential resources (`KeyResourceLocations`)**: Private keys and keystores may only be loaded from `classpath:` or local `file:` URIs. Remote schemes (`http:`, `https:`, `ftp:`, `jar:`, `ldap:`), remote-host `file://host/...` UNC/authority paths, and control characters are rejected before Spring's `ResourceLoader` touches them.
- **Metadata URIs (`MetadataUriValidator`)**: Allows `https:`, `classpath:`, and local `file:` URIs by default. Rejects plain `http:` unless explicitly enabled (`saml.sso.metadata.allow-insecure-http=true`), rejects embedded HTTP userinfo (`user:pass@host`), strips trailing DNS dots (`metadata.google.internal.`), and blocks cloud-metadata / link-local / multicast / unspecified addresses (`169.254.0.0/16`, `fe80::/10`, `0.0.0.0`, `metadata.google.internal`, decimal integer IPs, IPv4-mapped IPv6 `::ffff:169.254.169.254`, and hex/octal obfuscations like `0xa9fea9fe` and `0251.0376.0251.0376`).

### Open-Redirect & Header Injection Defenses
- `RedirectUrlValidator` validates `default-success-url`, `default-failure-url`, `logout-success-url`, and `discovery.login-page` at startup, blocking protocol-relative URLs (`//evil.example`), backslash confusion (`/\evil.example`), non-HTTPS schemes (`javascript:`, `http:`), CRLF characters, and unapproved hosts not listed in `saml.sso.proxy.allowed-redirect-hosts`.
- `ProxyUrlRelyingPartyRegistrationResolver` expands `{baseUrl}` from an explicitly configured trusted URL (`saml.sso.proxy.base-url`) rather than blindly trusting mutable `X-Forwarded-*` headers.

### Credential & Secret Hygiene
- Private-key reads in `Saml2CredentialLoader` are bounded to `1 MiB` (`MAX_PRIVATE_KEY_BYTES`), and intermediate byte arrays + passphrase `char[]` copies are zeroed in `finally` blocks.
- Minimum key strengths (`>= 2048`-bit RSA, `>= 256`-bit EC) and private-key-to-certificate cryptographic matching (O(1) RSA CRT modulus+exponent fast path; sign/verify fallback for EC/non-CRT) are enforced by default.
- `Saml2CredentialException` never echoes passphrases or key material; `Saml2UserDetails.toString()` redacts raw SAML attribute values so PII is not leaked into logs.

### Assertion Hardening & Account Status Enforcement
- `Saml2ResponseAuthenticationConverter` locates the first assertion containing a non-blank `NameID` and throws `Saml2AuthenticationException(Saml2ErrorCodes.USERNAME_NOT_FOUND)` rather than `NullPointerException` when `NameID` is absent.
- When bridged to a local `UserDetailsService`, `AccountStatusUserDetailsChecker` rejects disabled, locked, or expired local accounts during SAML login.
- Optional `saml.sso.user.allowed-authorities` prevents unexpected IdP groups from granting unintended Spring Security roles.

---

## 4. Concurrency & Metadata Availability

`RefreshingRelyingPartyRegistrationRepository` stores an immutable `Snapshot(Map<String, RelyingPartyRegistration>, loadedAt, nextRefreshAt)` in a `volatile` field:
- **Hot-path reads** are completely lock-free (`O(1)` volatile read + `Map.get`).
- **TTL expiry under concurrency**: When `serveStaleOnError=true` and a snapshot already exists, the first thread to observe expiry acquires `refreshLock.tryLock()` and reloads metadata; concurrent threads that fail `tryLock()` immediately receive the existing snapshot rather than blocking behind network I/O (preventing thundering-herd thread exhaustion).
- **Outage resilience**: Failed refreshes keep serving the last known-good snapshot and schedule the next attempt after `retryBackoff`.

---

## 5. GraalVM Native Image & Spring AOT

`SamlServiceProviderAutoConfiguration` imports `SamlServiceProviderRuntimeHints`, which registers Spring AOT / GraalVM reflection hints for `Saml2UserDetails`, `IdentityProviderSummary`, and `SamlSsoProperties` using non-deprecated Spring Framework 7 APIs.

---

[← Back to Documentation Index](../README.md)
