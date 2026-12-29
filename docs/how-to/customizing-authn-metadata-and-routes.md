# Customizing `AuthnRequest`, SP Metadata & Selective Route Protection

`spring-boot-security-saml` `2.1.0+` provides declarative properties and clean functional hooks to customize outgoing SAML 2.0 `AuthnRequest` messages, extend Service Provider `EntityDescriptor` metadata (including `<md:AttributeConsumingService>`), and protect only selected URL paths without replacing the entire `SecurityFilterChain`.

---

## 1. Selective Route Protection (`authorize-any-request-authenticated`)

By default, the auto-configured `SecurityFilterChain` appends `anyRequest().authenticated()` after running `SamlServiceProviderCustomizer` beans. If your app has mostly public pages and only a few SAML-protected paths (for example `/protected/**` and `/admin/**`), set `saml.sso.authorize-any-request-authenticated: false` and define your own `anyRequest()` rule in a `SamlServiceProviderCustomizer` bean:

```yaml
saml:
  sso:
    authorize-any-request-authenticated: false
```

```java
@Bean
SamlServiceProviderCustomizer selectiveRouteProtection() {
    return http -> http.authorizeHttpRequests(auth -> auth
            .requestMatchers("/protected/**", "/admin/**").authenticated()
            .anyRequest().permitAll());
}
```

> **Note:** Any paths listed in `saml.sso.permit-all-paths` and your discovery login page (`saml.sso.discovery.login-page`) are registered **before** your customizer runs so they remain reachable even when your customizer defines custom matchers.

---

## 2. Customizing Outgoing `AuthnRequest` (`saml2:Issuer`, `ForceAuthn`, `IsPassive`)

### Property-driven configuration

Use `saml.sso.authn-request.*` when your Identity Provider expects a specific `saml2:Issuer` (either globally or per registration) or explicit `ForceAuthn` / `IsPassive` flags:

```yaml
saml:
  sso:
    authn-request:
      issuer: urn:example:default-sp-issuer
      issuers:
        partner-idp: urn:example:partner-specific-issuer
      force-authn: true
      is-passive: false
```

Per-registration entries in `saml.sso.authn-request.issuers.<registrationId>` take precedence over the default `saml.sso.authn-request.issuer`.

### Programmatic OpenSAML 5 hook (`Saml2AuthnRequestCustomizer`)

Register one or more `@Bean Saml2AuthnRequestCustomizer` beans (supports `@Order`) for full access to OpenSAML 5's `AuthnRequest` object (such as setting `NameIDPolicy`, `RequestedAuthnContext`, or `Extensions`):

```java
@Bean
Saml2AuthnRequestCustomizer nameIdPolicyCustomizer() {
    return context -> {
        AuthnRequest authnRequest = context.getAuthenticationRequest();
        authnRequest.setForceAuthn(true);
    };
}
```

> **Override safety:** If you explicitly configure a `Saml2AuthenticationRequestResolver` via the `http.saml2Login(...)` DSL or register a unique `Saml2AuthenticationRequestResolver` bean, the library preserves your resolver untouched.

---

## 3. Extending SP Metadata (`<md:AttributeConsumingService>` & `Saml2MetadataCustomizer`)

### Declarative `<md:AttributeConsumingService>`

Advertise the SAML attributes your application requests directly on `/saml2/service-provider-metadata/{registrationId}`:

```yaml
saml:
  sso:
    metadata:
      attribute-consuming-service:
        index: 0
        default-service: true
        service-name: My SAML Service Provider
        service-name-lang: en
        requested-attributes:
          - name: email
            friendly-name: Email
            required: true
          - name: groups
            friendly-name: Groups
            required: false
```

### Programmatic OpenSAML 5 hook (`Saml2MetadataCustomizer`)

Register one or more `@Bean Saml2MetadataCustomizer` beans (supports `@Order`) to add `<md:Organization>`, `<md:ContactPerson>`, custom `<md:Extensions>`, or adjust `<md:SPSSODescriptor>` directly on the generated OpenSAML 5 `EntityDescriptor`:

```java
@Bean
Saml2MetadataCustomizer organizationMetadataCustomizer() {
    return params -> {
        EntityDescriptor descriptor = params.getEntityDescriptor();
        // Customize descriptor or descriptor.getSPSSODescriptor(SAMLConstants.SAML20P_NS)
    };
}
```

> **Override safety:** Metadata customizer wiring runs **after** `SamlServiceProviderCustomizer` beans so any customizer-replaced `RelyingPartyRegistrationRepository` is honored automatically, while any explicit `metadataUrl(...)`, `metadataResponseResolver(...)`, or unique `Saml2MetadataResponseResolver` bean is preserved untouched.

---

## Related

- Working end-to-end sample (verified in real Chromium): [`spring-boot-security-saml-demo-browser-e2e`](https://github.com/ulisesbocchio/spring-boot-security-saml-samples/tree/master/spring-boot-security-saml-demo-browser-e2e) in [`spring-boot-security-saml-samples`](https://github.com/ulisesbocchio/spring-boot-security-saml-samples)
- [Configuration Properties Reference](../reference/configuration-properties.md)
- [Extension Points & Auto-Configured Beans](../reference/extension-points-and-beans.md)
