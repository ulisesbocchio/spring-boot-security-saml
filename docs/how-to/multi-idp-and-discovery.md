# Multi-IdP Discovery & Dynamic Metadata Refresh

Configure a single Spring Boot Service Provider to authenticate users against multiple SAML 2.0 Identity Providers (for example Okta + Microsoft Entra ID + Keycloak), present a branded login chooser page, and safely refresh remote IdP metadata without thundering-herd outages.

---

## 1. Register Multiple Identity Providers

Declare each Identity Provider under `spring.security.saml2.relyingparty.registration.<id>` and enable discovery under `saml.sso.discovery.*`:

```yaml
spring:
  security:
    saml2:
      relyingparty:
        registration:
          okta:
            assertingparty:
              metadata-uri: https://corp.okta.com/app/metadata
          entra:
            assertingparty:
              metadata-uri: https://login.microsoftonline.com/<tenant-id>/federationmetadata/2007-06/federationmetadata.xml

saml:
  sso:
    discovery:
      enabled: true
      login-page: /idpselection
      display-names:
        okta: "Corporate Okta"
        entra: "Microsoft Entra ID"
```

When `saml.sso.discovery.enabled=true`:
1. `SamlServiceProviderAutoConfiguration` configures `http.saml2Login(saml2 -> saml2.loginPage("/idpselection"))`.
2. `/idpselection` is automatically added to `permitAll()` (after open-redirect validation by `RedirectUrlValidator`).
3. An `IdpDiscoveryService` bean is auto-configured and ready to inject into your controller.

---

## 2. Build the IdP Selection Controller

Inject `IdpDiscoveryService` to list all configured Identity Providers with their human-readable labels, SP-initiated login URLs (`/saml2/authenticate?registrationId=<id>`), and SP metadata URLs (`/saml2/service-provider-metadata/<id>`):

```java
@Controller
public class IdpSelectionController {

    private final IdpDiscoveryService discoveryService;

    public IdpSelectionController(IdpDiscoveryService discoveryService) {
        this.discoveryService = discoveryService;
    }

    @GetMapping("/idpselection")
    public String idpSelection(Model model) {
        model.addAttribute("idps", discoveryService.listIdentityProviders());
        return "idpselection";
    }
}
```

With `spring-boot-starter-thymeleaf`, create `src/main/resources/templates/idpselection.html`:

```html
<!DOCTYPE html>
<html xmlns:th="http://www.thymeleaf.org">
<body>
<h1>Sign in with your organization</h1>
<ul>
    <li th:each="idp : ${idps}">
        <a th:href="${idp.loginUrl()}" th:text="${idp.displayName()}">Sign in</a>
    </li>
</ul>
</body>
</html>
```

Or expose JSON for a SPA frontend:

```java
@GetMapping("/api/idps")
@ResponseBody
public List<IdentityProviderSummary> idps() {
    return discoveryService.listIdentityProviders();
}
```

Each `IdentityProviderSummary` record contains:
- `registrationId()` — Spring Security registration ID (`okta`)
- `entityId()` — Asserting Party entity ID
- `displayName()` — Configured display name from `saml.sso.discovery.display-names` (defaults to `registrationId`)
- `loginUrl()` — `/saml2/authenticate?registrationId=okta` (automatically prefixed with `server.servlet.context-path` when configured)
- `metadataUrl()` — `/saml2/service-provider-metadata/okta` (automatically prefixed with `server.servlet.context-path` when configured)

> **Note:** `IdpDiscoveryService` enumerates registrations whenever the underlying `RelyingPartyRegistrationRepository` implements `Iterable<RelyingPartyRegistration>` (such as Spring Security's `InMemoryRelyingPartyRegistrationRepository` or this library's `RefreshingRelyingPartyRegistrationRepository`).

---

## 3. Refresh Remote IdP Metadata Safely

Spring Boot's default `InMemoryRelyingPartyRegistrationRepository` fetches IdP metadata once at startup. When an IdP rotates its signing certificate, your Service Provider will fail signature verification until restarted unless you refresh metadata dynamically.

Wrap your metadata loader in `RefreshingRelyingPartyRegistrationRepository` and validate remote URIs with `MetadataUriValidator`:

```java
@Configuration
public class MetadataConfig {

    @Bean
    RelyingPartyRegistrationRepository relyingPartyRegistrationRepository(
            SamlSsoProperties props,
            Saml2CredentialLoader credentialLoader) {
        SamlSsoProperties.MetadataProperties meta = props.getMetadata();
        String oktaUri = MetadataUriValidator.validate(
                "https://corp.okta.com/app/metadata", meta.isAllowInsecureHttp());
        String entraUri = MetadataUriValidator.validate(
                "https://login.microsoftonline.com/<tenant-id>/federationmetadata/2007-06/federationmetadata.xml",
                meta.isAllowInsecureHttp());

        // Load SP signing credentials once (if your IdPs require signed AuthnRequests or SLO)
        var spSigning = credentialLoader.loadSigningCredential(
                "file:/etc/saml/sp-signing.pem", "file:/etc/saml/sp-signing.crt", null);

        return new RefreshingRelyingPartyRegistrationRepository(
                () -> List.of(
                        RelyingPartyRegistrations.fromMetadataLocation(oktaUri)
                                .registrationId("okta")
                                .signingX509Credentials(c -> c.add(spSigning.credential()))
                                .build(),
                        RelyingPartyRegistrations.fromMetadataLocation(entraUri)
                                .registrationId("entra")
                                .signingX509Credentials(c -> c.add(spSigning.credential()))
                                .build()
                ),
                meta.getRefreshInterval(),
                meta.getRetryBackoff(),
                meta.isServeStaleOnError(),
                Clock.systemUTC()
        );
    }
}
```

### How `RefreshingRelyingPartyRegistrationRepository` Behaves Under Load
- **Lock-free hot path:** Reads within the TTL (`saml.sso.metadata.refresh-interval`, default `1h`) read a `volatile` immutable snapshot with zero locking.
- **No thundering herd:** When the TTL expires and `serve-stale-on-error=true`, only one thread acquires the refresh lock while concurrent request threads continue receiving the last known-good snapshot immediately without blocking on HTTP I/O.
- **Stale-while-error fallback:** If the IdP metadata endpoint returns 5xx or times out, the repository logs a warning, keeps serving the last valid snapshot, and backs off retries by `saml.sso.metadata.retry-backoff` (default `1m`).
- **On-demand reload:** Call `repository.refreshNow()` from an admin endpoint or scheduled task to force an immediate synchronous refresh.

### SSRF Protection in `MetadataUriValidator`
`MetadataUriValidator.validate(uri, allowInsecureHttp)` defends metadata loading against SSRF and transport downgrades:
- Permits `https:`, `classpath:`, and local `file:` URIs by default.
- Rejects plain `http:` unless `saml.sso.metadata.allow-insecure-http=true` (local development only).
- Rejects embedded HTTP userinfo (`https://user:pass@...`), control characters, remote-host `file://attacker/...`, and cloud-metadata / link-local hosts (`169.254.0.0/16`, `fe80::/10`, `metadata.google.internal` with or without trailing dots, and hex/octal/decimal/IPv4-mapped IPv6 obfuscations).

---

## Related

- Working sample: [`spring-boot-security-saml-demo-multi-idp`](https://github.com/ulisesbocchio/spring-boot-security-saml-samples/tree/master/spring-boot-security-saml-demo-multi-idp) in [`spring-boot-security-saml-samples`](https://github.com/ulisesbocchio/spring-boot-security-saml-samples)
- [Configuration Properties Reference](../reference/configuration-properties.md)
- [Architecture & Security Model](../explanation/architecture-and-security.md)
