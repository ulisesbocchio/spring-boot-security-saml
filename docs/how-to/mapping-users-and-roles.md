# Mapping Users, Attributes & Roles

Extract Spring Security `GrantedAuthority` roles declaratively from SAML 2.0 assertion attributes, restrict granted roles with an allowlist, inject immutable `Saml2UserDetails` with `@SAMLUser`, or bridge to a local `UserDetailsService` to enforce local account status (disabled / locked / expired).

---

## 1. Declarative Role & Username Mapping (`saml.sso.user.*`)

By default (`saml.sso.user.map-response-authentication=true`), `SamlServiceProviderAutoConfiguration` wires `Saml2ResponseAuthenticationConverter` into `OpenSaml5AuthenticationProvider` so every authenticated SAML login produces a `Saml2UserDetails` principal.

```yaml
saml:
  sso:
    user:
      username-attribute: email         # Falls back to assertion NameID if absent
      authority-attributes:
        - groups
        - roles
      authority-prefix: ROLE_           # Default: ROLE_ (not duplicated if already present)
      uppercase-authorities: true       # Default: true (Locale.ROOT)
      default-authorities:
        - ROLE_USER
      include-default-authorities: true # Set false to use defaults only as fallback
      allowed-authorities:              # Optional allowlist (after prefix + uppercase normalization)
        - ROLE_ENGINEERING
        - ROLE_ADMIN
```

### How Allowlisting Prevents Role Escalation
When `saml.sso.user.allowed-authorities` is non-empty, **only** assertion-derived authorities matching the normalized allowlist are granted (for example an IdP group `super_root` that is not in `allowed-authorities` is silently dropped). Default authorities and any authorities returned by a bridged local `UserDetailsService` are merged according to your configuration.

---

## 2. Inject `@SAMLUser` in Spring MVC Controllers

`SamlUserArgumentResolver` is auto-registered via `WebMvcConfigurer`. Use `@SAMLUser` on controller handler parameters:

```java
@RestController
public class ProfileController {

    @GetMapping("/me")
    public Map<String, Object> me(@SAMLUser Saml2UserDetails user) {
        return Map.of(
                "username", user.getUsername(),
                "registrationId", user.getRegistrationId(),
                "email", user.getFirstAttributeAsString("email").orElse(""),
                "groups", user.getAttributeAsStrings("groups"),
                "sessionIndexes", user.getSessionIndexes(),
                "authorities", user.getAuthorities().stream()
                        .map(GrantedAuthority::getAuthority)
                        .toList()
        );
    }
}
```

`@SAMLUser` supports multiple parameter types cleanly:
- `Saml2UserDetails` (or `UserDetails` / `AuthenticatedPrincipal` / custom `UserDetails` returned by a custom mapper)
- `String` (resolves to the authenticated principal's username / `NameID`)
- `Authentication` (resolves to the current `SecurityContext` authentication)
- `Optional<Saml2UserDetails>` (returns `Optional.empty()` on unauthenticated routes instead of `null`)

> **PII Safety:** `Saml2UserDetails.toString()` intentionally omits raw attribute values (logging only username, registration ID, attribute count, and authorities) so sensitive SAML claims never leak into application logs.

---

## 3. Bridge to a Local `UserDetailsService`

If your application stores local roles or account flags (`enabled`, `accountNonLocked`, `accountNonExpired`, `credentialsNonExpired`) in a database or LDAP directory, enable bridging:

```yaml
saml:
  sso:
    user:
      username-attribute: email
      authority-attributes:
        - groups
      use-user-details-service: true
```

Provide a standard Spring Security `UserDetailsService` bean:

```java
@Bean
UserDetailsService localUserDetailsService(UserRepository repo) {
    return username -> repo.findByEmail(username)
            .map(u -> User.withUsername(u.getEmail())
                    .password("")
                    .authorities(u.getLocalAuthorities())
                    .disabled(!u.isActive())
                    .accountLocked(u.isLocked())
                    .build())
            .orElseThrow(() -> new UsernameNotFoundException(username));
}
```

When `use-user-details-service=true`:
1. `DefaultSaml2UserDetailsMapper` looks up the resolved username in your `UserDetailsService`.
2. Local authorities are merged with the SAML assertion authorities (deduplicated, preserving order).
3. `Saml2ResponseAuthenticationConverter` runs Spring Security's `AccountStatusUserDetailsChecker`, automatically rejecting disabled (`DisabledException`), locked (`LockedException`), or expired (`AccountExpiredException` / `CredentialsExpiredException`) accounts during SAML login.

---

## 4. Custom Authority Extraction or Principal Mapping

Every step in the user pipeline is backed by `@ConditionalOnMissingBean`:

- **Custom authority extractor:** Define a `Saml2AuthoritiesExtractor` bean to replace `DefaultSaml2AuthoritiesExtractor`.
- **Custom principal mapper:** Define a `Saml2UserDetailsMapper` bean to customize how assertion attributes, username, and local account flags are populated into the final `Saml2UserDetails` principal. (If you need a completely different `UserDetails` subclass, register a custom `OpenSaml5AuthenticationProvider` bean with your own response authentication converter — `@SAMLUser` injects any principal instance matching your parameter type.)
- **Disable library mapping entirely:** Set `saml.sso.user.map-response-authentication=false` (or register your own `OpenSaml5AuthenticationProvider` bean) to use Spring Security 7's raw `Saml2AssertionAuthentication` directly.

---

## Related

- Working sample: [`spring-boot-security-saml-demo-user-authorities`](https://github.com/ulisesbocchio/spring-boot-security-saml-samples/tree/master/spring-boot-security-saml-demo-user-authorities) in [`spring-boot-security-saml-samples`](https://github.com/ulisesbocchio/spring-boot-security-saml-samples)
- [Configuration Properties Reference](../reference/configuration-properties.md)
- [Extension Points & Auto-Configured Beans](../reference/extension-points-and-beans.md)
