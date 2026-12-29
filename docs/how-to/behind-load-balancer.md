# Running Behind a Load Balancer or Reverse Proxy

When a Spring Boot SAML 2.0 Service Provider runs behind a TLS-terminating reverse proxy (AWS ALB, NGINX, Envoy, Kubernetes Ingress), the servlet container sees an internal request origin such as `http://10.0.1.42:8080`, while users and Identity Providers communicate with `https://app.example.com`. If `{baseUrl}` resolves to the internal HTTP origin, SAML login fails with `Destination` or `AssertionConsumerServiceURL` mismatches.

---

## 1. Configure Trusted External Base URL (`saml.sso.proxy.*`)

Instead of blindly trusting mutable `X-Forwarded-Host` / `X-Forwarded-Proto` headers, configure an explicit, trusted external base URL:

```yaml
spring:
  security:
    saml2:
      relyingparty:
        registration:
          corp:
            entity-id: "{baseUrl}/saml2/service-provider-metadata/{registrationId}"
            acs:
              location: "{baseUrl}/login/saml2/sso/{registrationId}"
            assertingparty:
              metadata-uri: https://idp.example.com/saml/metadata

saml:
  sso:
    proxy:
      enabled: true
      base-url: https://app.example.com
```

When `saml.sso.proxy.enabled=true`, `SamlServiceProviderAutoConfiguration` wraps your `RelyingPartyRegistrationRepository` with `ProxyUrlRelyingPartyRegistrationResolver` and wires it consistently across **all four** SAML 2.0 flows:

1. **Outgoing `AuthnRequest`** (`OpenSaml5AuthenticationRequestResolver`): `AssertionConsumerServiceURL` and `Issuer` (`entityId`) use `https://app.example.com/...`.
2. **Incoming ACS POST verification** (`OpenSaml5AuthenticationTokenConverter`): OpenSAML validates the IdP's `Destination` and `Audience` against `https://app.example.com/...`, even though the internal servlet request arrived over `http://10.0.1.42:8080`.
3. **SP Metadata endpoint** (`RequestMatcherMetadataResponseResolver`): `/saml2/service-provider-metadata/{registrationId}` advertises `https://app.example.com/...`.
4. **Single Logout (SLO)** (`saml2Logout`): Logout endpoints and `Issuer` match `https://app.example.com/...`.

> **Static Entity IDs Preserved:** Only `{baseUrl}` and `{registrationId}` placeholders are expanded. If you configured a static URN or external entity ID such as `urn:corp:my-service`, it is preserved verbatim.

---

## 2. External Redirects & Open-Redirect Protection

By default, `RedirectUrlValidator` permits only **relative paths** starting with a single `/` (rejecting `//evil.example`, `/\evil.example`, `javascript:...`, CRLF characters, and arbitrary external hosts) for:
- `saml.sso.default-success-url`
- `saml.sso.default-failure-url`
- `saml.sso.logout-success-url`
- `saml.sso.discovery.login-page`

If your SPA or portal lives on a separate HTTPS origin and you need an absolute redirect target after login or logout, explicitly allowlist its hostname:

```yaml
saml:
  sso:
    default-success-url: https://portal.example.com/dashboard
    logout-success-url: https://portal.example.com/signed-out
    proxy:
      enabled: true
      base-url: https://api.example.com
      allowed-redirect-hosts:
        - portal.example.com
```

Absolute redirects must use `https://` and match `allowed-redirect-hosts` (case-insensitively). Any other scheme (`http://`, `javascript:`) or unapproved host fails fast at startup with `IllegalArgumentException`.

---

## 3. Interaction with `server.forward-headers-strategy`

- **`saml.sso.proxy.enabled=true`** is recommended whenever your application has a fixed canonical external URL (`https://app.example.com`), because SAML URLs never depend on incoming `X-Forwarded-*` headers — even if a misconfigured proxy omits or strips headers.
- If you also need Spring MVC redirects (for example relative `default-success-url: /home` redirected by Tomcat/Jetty) to emit `https://app.example.com/home`, configure Spring Boot's `server.forward-headers-strategy=framework` (or `native`) **and** restrict your proxy/load balancer so untrusted clients cannot spoof `X-Forwarded-*` headers.

---

## Related

- Working sample: [`spring-boot-security-saml-demo-reverse-proxy`](https://github.com/ulisesbocchio/spring-boot-security-saml-samples/tree/master/spring-boot-security-saml-demo-reverse-proxy) in [`spring-boot-security-saml-samples`](https://github.com/ulisesbocchio/spring-boot-security-saml-samples)
- [Configuration Properties Reference](../reference/configuration-properties.md)
- [Architecture & Security Model](../explanation/architecture-and-security.md)
