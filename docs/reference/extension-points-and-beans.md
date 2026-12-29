# Extension Points & Auto-Configured Beans

Every component registered by `com.github.ulisesbocchio.spring.boot.security.saml.configuration.SamlServiceProviderAutoConfiguration` is guarded by `@ConditionalOnMissingBean` (or an explicit opt-out property), so you can refine individual behaviors without re-writing the entire SAML 2.0 setup.

---

## Auto-Configured Beans

| Bean / Type | Default Implementation | Condition / Back-Off |
|---|---|---|
| `SecurityFilterChain` | `samlServiceProviderSecurityFilterChain` | Registers only when a `RelyingPartyRegistrationRepository` bean or `spring.security.saml2.relyingparty.registration.*` property is present, `saml.sso.security-filter-chain-enabled=true`, and **no** user `SecurityFilterChain` bean exists. |
| `com.github.ulisesbocchio.spring.boot.security.saml.credential.Saml2CredentialLoader` | `Saml2CredentialLoader` | `@ConditionalOnMissingBean`; initialized from `saml.sso.credentials.*`. |
| `com.github.ulisesbocchio.spring.boot.security.saml.user.Saml2AuthoritiesExtractor` | `com.github.ulisesbocchio.spring.boot.security.saml.user.DefaultSaml2AuthoritiesExtractor` | `@ConditionalOnMissingBean`; initialized from `saml.sso.user.*`. |
| `com.github.ulisesbocchio.spring.boot.security.saml.user.Saml2UserDetailsMapper` | `com.github.ulisesbocchio.spring.boot.security.saml.user.DefaultSaml2UserDetailsMapper` | `@ConditionalOnMissingBean`; bridges optional `UserDetailsService` when `saml.sso.user.use-user-details-service=true`. |
| `com.github.ulisesbocchio.spring.boot.security.saml.user.Saml2ResponseAuthenticationConverter` | `Saml2ResponseAuthenticationConverter` | `@ConditionalOnMissingBean`; combines `Saml2AuthoritiesExtractor`, `Saml2UserDetailsMapper`, and `AccountStatusUserDetailsChecker`. |
| `OpenSaml5AuthenticationProvider` | `openSaml5AuthenticationProvider` | `@ConditionalOnMissingBean`; wires `Saml2ResponseAuthenticationConverter` when `saml.sso.user.map-response-authentication=true`. |
| `com.github.ulisesbocchio.spring.boot.security.saml.discovery.IdpDiscoveryService` | `IdpDiscoveryService` | `@ConditionalOnMissingBean` when relying party registrations exist; initialized from `saml.sso.discovery.display-names`. |
| `com.github.ulisesbocchio.spring.boot.security.saml.web.SamlUserArgumentResolver` | `SamlUserArgumentResolver` | `@ConditionalOnMissingBean` when Spring MVC (`WebMvcConfigurer`) is on the classpath; registered automatically via `WebMvcConfigurer`. |

---

## Customizer Hook: `SamlServiceProviderCustomizer`

To refine the auto-configured `HttpSecurity` chain without replacing the entire `SecurityFilterChain`, declare one or more `com.github.ulisesbocchio.spring.boot.security.saml.configurer.SamlServiceProviderCustomizer` beans (optionally ordered with `@Order`):

```java
@Configuration
public class SamlDslConfig {

    @Bean
    @Order(10)
    SamlServiceProviderCustomizer authorizeAdminRoutes() {
        return http -> http.authorizeHttpRequests(auth -> auth
                .requestMatchers("/admin/**").hasRole("ADMIN")
                .requestMatchers("/health").permitAll()
        );
    }
}
```

Customizers execute **after** `saml2Login`, `saml2Metadata`, `saml2Logout`, and `logout` are configured, and **before** the fallback `permitAllPaths` + `anyRequest().authenticated()` rules are appended.

---

## Explicit Opt-In Annotation: `@EnableSAMLSSO`

When using the core `spring-boot-security-saml` module without `spring-boot-security-saml-starter`, annotate a `@Configuration` class with `com.github.ulisesbocchio.spring.boot.security.saml.annotation.EnableSAMLSSO`:

```java
@Configuration
@EnableSAMLSSO
public class SamlConfig {
}
```

`@EnableSAMLSSO` uses `@ImportAutoConfiguration(SamlServiceProviderAutoConfiguration.class)` so auto-configuration conditions evaluate in the normal deferred auto-configuration phase — after user `@Bean RelyingPartyRegistrationRepository` and `SecurityFilterChain` beans are registered.

---

## Controller Annotation: `@SAMLUser`

Annotate Spring MVC handler parameters with `com.github.ulisesbocchio.spring.boot.security.saml.annotation.SAMLUser` to inject the authenticated SAML principal (`com.github.ulisesbocchio.spring.boot.security.saml.user.Saml2UserDetails`, `UserDetails`, `AuthenticatedPrincipal`, `String`, `Authentication`, or `Optional<...>`).

---

## Programmatic Utilities & Validators

- `com.github.ulisesbocchio.spring.boot.security.saml.authn.Saml2AuthnRequestCustomizer` — Functional interface bean hook for customizing outgoing OpenSAML 5 `AuthnRequest` messages (`saml2:Issuer`, `ForceAuthn`, `IsPassive`, `NameIDPolicy`, etc.).
- `com.github.ulisesbocchio.spring.boot.security.saml.authn.PropertiesSaml2AuthnRequestCustomizer` — Property-driven `Saml2AuthnRequestCustomizer` applying `saml.sso.authn-request.*`.
- `com.github.ulisesbocchio.spring.boot.security.saml.credential.KeyResourceLocations` — SSRF location validator for private keys and keystores.
- `com.github.ulisesbocchio.spring.boot.security.saml.credential.Saml2CredentialBundle` — Immutable record pairing a `Saml2X509Credential` with its validated X.509 certificate chain.
- `com.github.ulisesbocchio.spring.boot.security.saml.credential.Saml2CredentialException` — Runtime exception for credential loading/validation failures (never leaks secrets).
- `com.github.ulisesbocchio.spring.boot.security.saml.discovery.IdentityProviderSummary` — Immutable DTO record returned by `IdpDiscoveryService`.
- `com.github.ulisesbocchio.spring.boot.security.saml.metadata.Saml2MetadataCustomizer` — Functional interface bean hook for customizing the OpenSAML 5 `EntityDescriptor` emitted by the SP metadata endpoint.
- `com.github.ulisesbocchio.spring.boot.security.saml.metadata.AttributeConsumingServiceMetadataCustomizer` — Property-driven `Saml2MetadataCustomizer` appending `<md:AttributeConsumingService>` and `<md:RequestedAttribute>` entries.
- `com.github.ulisesbocchio.spring.boot.security.saml.metadata.MetadataUriValidator` — SSRF and transport validator for SAML metadata URIs.
- `com.github.ulisesbocchio.spring.boot.security.saml.metadata.RefreshingRelyingPartyRegistrationRepository` — Lock-free cached, stale-while-error `IterableRelyingPartyRegistrationRepository`.
- `com.github.ulisesbocchio.spring.boot.security.saml.web.ProxyUrlRelyingPartyRegistrationResolver` — Trusted external `baseUrl` resolver and repository view for reverse-proxy deployments.
- `com.github.ulisesbocchio.spring.boot.security.saml.web.RedirectUrlValidator` — Open-redirect & CRLF validator for redirect URLs.
- `com.github.ulisesbocchio.spring.boot.security.saml.aot.SamlServiceProviderRuntimeHints` — GraalVM Native Image / Spring AOT `RuntimeHintsRegistrar` imported automatically by `SamlServiceProviderAutoConfiguration`.

---

## Test Utilities (`spring-boot-security-saml-test`)

- `com.github.ulisesbocchio.spring.boot.security.saml.test.InMemorySamlTestIdp` — In-process OpenSAML 5 Test IdP (RSA & EC signing, AES-256-GCM + RSA-OAEP assertion encryption, metadata XML).
- `com.github.ulisesbocchio.spring.boot.security.saml.test.SamlTestCredentials` — Ephemeral runtime-generated RSA/EC keypairs, self-signed certificates, PEM/encrypted-PEM/PKCS#12 exporters.
- `com.github.ulisesbocchio.spring.boot.security.saml.test.Saml2MockMvcHelper` — MockMvc SP-initiated SSO `AuthnRequest` capture & ACS POST helpers.

---

[← Back to Documentation Index](../README.md)
