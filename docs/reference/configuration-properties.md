# Configuration Properties Reference

`spring-boot-security-saml` binds all library configuration under the `saml.sso.*` prefix (`SamlSsoProperties`). It complements Spring Boot's first-party `spring.security.saml2.relyingparty.*` properties without duplicating them.

> **CI Guarantee:** Every property in this document is automatically verified against `META-INF/spring-configuration-metadata.json` by `scripts/verify-docs.py` on every pull request.

---

## Core Service Provider Properties (`saml.sso.*`)

| Property | Type | Default | Description |
|---|---|---|---|
| `saml.sso.enabled` | `boolean` | `true` | Master switch to enable or disable `spring-boot-security-saml` auto-configuration. |
| `saml.sso.security-filter-chain-enabled` | `boolean` | `true` | Whether to register the default SAML 2.0 `SecurityFilterChain` bean when the application does not define its own `SecurityFilterChain`. |
| `saml.sso.default-success-url` | `String` | `"/"` | Default redirect URL after successful SAML 2.0 authentication when no saved request exists (or always when `always-use-default-success-url=true`). Validated by `RedirectUrlValidator`. |
| `saml.sso.always-use-default-success-url` | `boolean` | `false` | Whether to always redirect to `default-success-url` after authentication, ignoring any saved request. |
| `saml.sso.default-failure-url` | `String` | `null` | Redirect URL used when SAML 2.0 authentication fails. When `null` or blank, Spring Security's default failure handling is used. Validated by `RedirectUrlValidator`. |
| `saml.sso.logout-success-url` | `String` | `"/"` | Redirect URL after logout completes. Validated by `RedirectUrlValidator`. |
| `saml.sso.metadata-enabled` | `boolean` | `true` | Whether to expose Spring Security's SAML 2.0 Service Provider metadata endpoint (`/saml2/service-provider-metadata/{registrationId}`) via `http.saml2Metadata(...)`. |
| `saml.sso.single-logout-enabled` | `boolean` | `true` | Whether to enable SAML 2.0 Single Logout via `http.saml2Logout(...)`. |
| `saml.sso.permit-all-paths` | `List<String>` | `["/", "/error"]` | Request path patterns permitted without authentication on the default SAML 2.0 `SecurityFilterChain`. When discovery is enabled, `saml.sso.discovery.login-page` is automatically permitted as well. |
| `saml.sso.authorize-any-request-authenticated` | `boolean` | `true` | Whether the default SAML 2.0 `SecurityFilterChain` appends `anyRequest().authenticated()` after `SamlServiceProviderCustomizer` beans run. Set to `false` when defining your own `anyRequest()` rule (such as selective `/api/secured/**` protection + `anyRequest().permitAll()`) inside a `SamlServiceProviderCustomizer`. |

---

## Outgoing `AuthnRequest` Customization (`saml.sso.authn-request.*`)

Overrides applied to outgoing SAML 2.0 `AuthnRequest` messages via `PropertiesSaml2AuthnRequestCustomizer` (in addition to any custom `Saml2AuthnRequestCustomizer` beans).

| Property | Type | Default | Description |
|---|---|---|---|
| `saml.sso.authn-request.issuer` | `String` | `null` | Optional default `saml2:Issuer` value applied to outgoing `AuthnRequest` messages across all registrations (overriding the registration's SP entity ID). |
| `saml.sso.authn-request.issuers` | `Map<String, String>` | `{}` | Optional per-registration map of `registrationId -> saml2:Issuer` values applied to outgoing `AuthnRequest` messages (takes precedence over `saml.sso.authn-request.issuer`). |
| `saml.sso.authn-request.force-authn` | `Boolean` | `null` | Optional `ForceAuthn` flag applied to outgoing `AuthnRequest` messages. |
| `saml.sso.authn-request.is-passive` | `Boolean` | `null` | Optional `IsPassive` flag applied to outgoing `AuthnRequest` messages. |

---

## Cryptographic Credentials (`saml.sso.credentials.*`)

Applied to the auto-configured `Saml2CredentialLoader` bean. See [Certificates, Encrypted Keys & Key Rotation](../how-to/certificates-and-key-rotation.md).

| Property | Type | Default | Description |
|---|---|---|---|
| `saml.sso.credentials.min-rsa-key-bits` | `int` | `2048` | Minimum allowed RSA private key size in bits when loading keys via `Saml2CredentialLoader`. |
| `saml.sso.credentials.min-ec-key-bits` | `int` | `256` | Minimum allowed EC private key size in bits when loading keys via `Saml2CredentialLoader`. |
| `saml.sso.credentials.verify-key-pair-match` | `boolean` | `true` | Whether to verify that a loaded private key matches the public key in the leaf X.509 certificate. |

---

## User Principal & Authority Mapping (`saml.sso.user.*`)

Controls `Saml2ResponseAuthenticationConverter`, `DefaultSaml2AuthoritiesExtractor`, and `DefaultSaml2UserDetailsMapper`. See [Mapping Users, Attributes & Roles](../how-to/mapping-users-and-roles.md).

| Property | Type | Default | Description |
|---|---|---|---|
| `saml.sso.user.map-response-authentication` | `boolean` | `true` | Whether to wire the library's `Saml2ResponseAuthenticationConverter` into `OpenSaml5AuthenticationProvider` so SAML logins produce `Saml2UserDetails` with mapped authorities. |
| `saml.sso.user.username-attribute` | `String` | `null` | Optional SAML assertion attribute name to use as the principal's username instead of the assertion's `NameID`. Falls back to `NameID` when blank or absent. |
| `saml.sso.user.authority-attributes` | `List<String>` | `[]` | SAML assertion attribute names whose values are mapped to Spring Security `GrantedAuthority` entries (for example `groups` or `roles`). |
| `saml.sso.user.authority-prefix` | `String` | `"ROLE_"` | Prefix prepended to extracted authority values when not already present. |
| `saml.sso.user.uppercase-authorities` | `boolean` | `true` | Whether extracted authority values are converted to uppercase using `Locale.ROOT`. |
| `saml.sso.user.default-authorities` | `List<String>` | `["ROLE_USER"]` | Default authorities granted to authenticated SAML users (applied always when `include-default-authorities=true`, or as fallback when no mapped authorities are extracted). |
| `saml.sso.user.include-default-authorities` | `boolean` | `true` | Whether `default-authorities` are always included alongside mapped assertion authorities. When `false`, default authorities are used only if no authorities were extracted from assertion attributes. |
| `saml.sso.user.allowed-authorities` | `List<String>` | `[]` | Optional allowlist of normalized authority names (after prefix and casing normalization). When non-empty, only extracted assertion authorities present in this list are granted. |
| `saml.sso.user.use-user-details-service` | `boolean` | `false` | Whether to bridge to an application-provided Spring Security `UserDetailsService` bean (when present) to merge local authorities and enforce local account status checks (`AccountStatusUserDetailsChecker`). |

---

## Multi-IdP Discovery (`saml.sso.discovery.*`)

Controls `IdpDiscoveryService` and custom login-page wiring. See [Multi-IdP Discovery & Dynamic Metadata Refresh](../how-to/multi-idp-and-discovery.md).

| Property | Type | Default | Description |
|---|---|---|---|
| `saml.sso.discovery.enabled` | `boolean` | `false` | Whether to configure a custom IdP discovery / selection login page via `saml2Login.loginPage(...)` and permit unauthenticated access to it. |
| `saml.sso.discovery.login-page` | `String` | `"/idpselection"` | Relative path of the IdP selection page (for example `/idpselection`). Validated by `RedirectUrlValidator`. |
| `saml.sso.discovery.display-names` | `Map<String, String>` | `{}` | Optional map of `registrationId -> human-friendly display name` exposed by `IdpDiscoveryService`. |

---

## Dynamic Metadata Refresh (`saml.sso.metadata.*`)

Recommended defaults for `RefreshingRelyingPartyRegistrationRepository` and `MetadataUriValidator`. See [Multi-IdP Discovery & Dynamic Metadata Refresh](../how-to/multi-idp-and-discovery.md).

| Property | Type | Default | Description |
|---|---|---|---|
| `saml.sso.metadata.refresh-interval` | `Duration` | `1h` (`PT1H`) | TTL between automatic IdP metadata refreshes in `RefreshingRelyingPartyRegistrationRepository`. |
| `saml.sso.metadata.retry-backoff` | `Duration` | `1m` (`PT1M`) | Backoff before retrying a failed metadata refresh when serving a stale snapshot. |
| `saml.sso.metadata.serve-stale-on-error` | `boolean` | `true` | Whether to keep serving the last known-good metadata snapshot if a refresh fails. |
| `saml.sso.metadata.allow-insecure-http` | `boolean` | `false` | Whether to allow plain `http://` metadata URIs in `MetadataUriValidator` (intended for local development only). |
| `saml.sso.metadata.attribute-consuming-service.index` | `int` | `0` | Zero-based `index` attribute on `<md:AttributeConsumingService>` in SP metadata. |
| `saml.sso.metadata.attribute-consuming-service.default-service` | `boolean` | `true` | Whether `isDefault="true"` is set on `<md:AttributeConsumingService>`. |
| `saml.sso.metadata.attribute-consuming-service.language` | `String` | `"en"` | XML language tag (`xml:lang`) applied to `<md:ServiceName>` and `<md:ServiceDescription>`. |
| `saml.sso.metadata.attribute-consuming-service.service-name` | `String` | `null` | Human-readable `<md:ServiceName>` advertised in SP metadata (defaults to the registration ID when blank). |
| `saml.sso.metadata.attribute-consuming-service.service-description` | `String` | `null` | Optional `<md:ServiceDescription>` advertised in SP metadata. |
| `saml.sso.metadata.attribute-consuming-service.requested-attributes` | `List<RequestedAttributeProperties>` | `[]` | List of `<md:RequestedAttribute>` entries (`name`, `friendly-name`, `name-format`, `required`) advertised inside `<md:AttributeConsumingService>`. |

---

## Reverse Proxy & Redirect Security (`saml.sso.proxy.*`)

Controls `ProxyUrlRelyingPartyRegistrationResolver` and `RedirectUrlValidator`. See [Running Behind a Load Balancer or Reverse Proxy](../how-to/behind-load-balancer.md).

| Property | Type | Default | Description |
|---|---|---|---|
| `saml.sso.proxy.enabled` | `boolean` | `false` | Whether to resolve `{baseUrl}` placeholders against `saml.sso.proxy.base-url` instead of the servlet request origin (recommended behind TLS-terminating load balancers). |
| `saml.sso.proxy.base-url` | `String` | `null` | Trusted external base URL (for example `https://app.example.com`) used when `saml.sso.proxy.enabled=true`. |
| `saml.sso.proxy.allowed-redirect-hosts` | `List<String>` | `[]` | Allowlist of hostnames permitted in absolute `https://` redirect properties (`default-success-url`, `default-failure-url`, `logout-success-url`). |

---

## Companion Spring Boot Properties (`spring.security.saml2.relyingparty.*`)

Identity Provider registrations and SP endpoints are configured via Spring Boot's standard properties:

```yaml
spring:
  security:
    saml2:
      relyingparty:
        registration:
          okta:
            entity-id: "{baseUrl}/saml2/service-provider-metadata/{registrationId}"
            acs:
              location: "{baseUrl}/login/saml2/sso/{registrationId}"
            signing:
              credentials:
                - private-key-location: file:/etc/saml/sp-signing.key
                  certificate-location: file:/etc/saml/sp-signing.crt
            decryption:
              credentials:
                - private-key-location: file:/etc/saml/sp-decrypt.key
                  certificate-location: file:/etc/saml/sp-decrypt.crt
            assertingparty:
              metadata-uri: https://idp.example.com/app/metadata
```

---

[← Back to Documentation Index](../README.md)
