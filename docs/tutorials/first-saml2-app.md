# Your First SAML 2.0 Spring Boot App

In this 5-minute tutorial you will build a Spring Boot 4 application protected by SAML 2.0 SSO, inject the authenticated user with `@SAMLUser`, and verify the full cryptographic SAML 2.0 login round-trip offline with an automated `@SpringBootTest`.

## Prerequisites

- **Java 17+** (17, 21, or 25)
- **Maven 3.9+** (or Gradle 8.x+)

---

## Step 1: Create the Maven project

Add the Shibboleth releases repository (for OpenSAML 5), `spring-boot-security-saml-starter`, and `spring-boot-security-saml-test` (test scope):

```xml
<parent>
    <groupId>org.springframework.boot</groupId>
    <artifactId>spring-boot-starter-parent</artifactId>
    <version>4.2.0</version>
</parent>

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

    <dependency>
        <groupId>org.springframework.boot</groupId>
        <artifactId>spring-boot-starter-webmvc-test</artifactId>
        <scope>test</scope>
    </dependency>
    <dependency>
        <groupId>com.github.ulisesbocchio</groupId>
        <artifactId>spring-boot-security-saml-test</artifactId>
        <version>2.1.0</version>
        <scope>test</scope>
    </dependency>
</dependencies>
```

---

## Step 2: Configure `application.yml`

Configure your Identity Provider using standard Spring Boot `spring.security.saml2.relyingparty.*` properties and customize endpoints and role mapping via `saml.sso.*`:

```yaml
spring:
  security:
    saml2:
      relyingparty:
        registration:
          demo:
            assertingparty:
              metadata-uri: https://idp.example.com/saml/metadata

saml:
  sso:
    default-success-url: /home
    always-use-default-success-url: true
    permit-all-paths:
      - /
      - /error
    user:
      username-attribute: email
      authority-attributes:
        - groups
```

> **Note:** When you run locally or in tests without an external IdP, you can override `RelyingPartyRegistrationRepository` with `InMemorySamlTestIdp` (Step 4).

---

## Step 3: Add a controller using `@SAMLUser`

Create a standard Spring Boot application and controller:

```java
package com.example.saml;

import com.github.ulisesbocchio.spring.boot.security.saml.annotation.SAMLUser;
import com.github.ulisesbocchio.spring.boot.security.saml.user.Saml2UserDetails;
import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.Map;

@SpringBootApplication
public class DemoSamlApplication {

    public static void main(String[] args) {
        SpringApplication.run(DemoSamlApplication.class, args);
    }

    @RestController
    static class HomeController {

        @GetMapping("/")
        public String index() {
            return "Public landing page";
        }

        @GetMapping("/home")
        public Map<String, Object> home(@SAMLUser Saml2UserDetails user) {
            return Map.of(
                    "username", user.getUsername(),
                    "registrationId", user.getRegistrationId(),
                    "authorities", user.getAuthorities().stream()
                            .map(GrantedAuthority::getAuthority)
                            .toList()
            );
        }
    }
}
```

You do **not** need to write a `SecurityFilterChain` bean or manually register `SamlUserArgumentResolver` — `spring-boot-security-saml-starter` auto-configures:

- SAML 2.0 login (`/saml2/authenticate?registrationId=demo` and `/login/saml2/sso/demo`)
- SP metadata endpoint (`/saml2/service-provider-metadata/demo`)
- SAML 2.0 Single Logout (`/logout/saml2/slo`)
- CSRF protection (preserved by default)
- `OpenSaml5AuthenticationProvider` wired with `Saml2ResponseAuthenticationConverter`
- `@SAMLUser` argument resolution

---

## Step 4: Verify end-to-end with an offline `@SpringBootTest`

Use `InMemorySamlTestIdp` and `Saml2MockMvcHelper` from `spring-boot-security-saml-test` to run a genuine SP-initiated SAML 2.0 login with ephemeral runtime-generated RSA keys:

```java
package com.example.saml;

import com.github.ulisesbocchio.spring.boot.security.saml.test.InMemorySamlTestIdp;
import com.github.ulisesbocchio.spring.boot.security.saml.test.Saml2MockMvcHelper;
import com.github.ulisesbocchio.spring.boot.security.saml.test.SamlTestCredentials;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.context.TestConfiguration;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Import;
import org.springframework.context.annotation.Primary;
import org.springframework.mock.web.MockHttpSession;
import org.springframework.security.saml2.provider.service.registration.InMemoryRelyingPartyRegistrationRepository;
import org.springframework.security.saml2.provider.service.registration.RelyingPartyRegistrationRepository;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;

import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.redirectedUrl;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@SpringBootTest
@AutoConfigureMockMvc
@Import(DemoSamlApplicationTests.TestIdpConfig.class)
class DemoSamlApplicationTests {

    static final InMemorySamlTestIdp IDP = InMemorySamlTestIdp.create("https://idp.test.local");
    static final SamlTestCredentials SP_CREDS = SamlTestCredentials.generateRsa("CN=demo-sp");

    @TestConfiguration
    static class TestIdpConfig {
        @Bean
        @Primary
        RelyingPartyRegistrationRepository relyingPartyRegistrationRepository() {
            return new InMemoryRelyingPartyRegistrationRepository(
                    IDP.relyingPartyRegistration("demo", SP_CREDS));
        }
    }

    @Autowired
    MockMvc mockMvc;

    @Test
    void fullSpInitiatedSamlLoginFlow() throws Exception {
        // 1. Public route is accessible without login
        mockMvc.perform(get("/"))
                .andExpect(status().isOk());

        // 2. SP-initiated SSO generates a genuine SAML AuthnRequest
        var authn = Saml2MockMvcHelper.initiatePostSso(mockMvc, "demo");

        // 3. In-memory IdP signs a SAML 2.0 Response bound to that AuthnRequest ID
        String samlResponse = IDP.responseBuilder()
                .nameId("sub-42")
                .audience("http://localhost/saml2/service-provider-metadata/demo")
                .destination("http://localhost/login/saml2/sso/demo")
                .inResponseTo(authn.requestId())
                .attribute("email", "alice@example.org")
                .attribute("groups", "engineering", "admins")
                .buildBase64();

        // 4. POST the SAMLResponse to Spring Security's real ACS endpoint
        MvcResult acsResult = Saml2MockMvcHelper.postSamlResponse(
                mockMvc, "/login/saml2/sso/demo", samlResponse, authn.relayState(), authn.session());
        MockHttpSession authedSession = (MockHttpSession) acsResult.getRequest().getSession(false);

        // 5. Access the protected endpoint with the authenticated session
        mockMvc.perform(get("/home").session(authedSession))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.username").value("alice@example.org"))
                .andExpect(jsonPath("$.registrationId").value("demo"))
                .andExpect(jsonPath("$.authorities[0]").value("ROLE_ENGINEERING"));
    }
}
```

Run `mvn test` — no Docker container, no external Okta/Keycloak tenant, and no committed keystores required.

---

## Next Steps

- [Mapping Users, Attributes & Roles](../how-to/mapping-users-and-roles.md) — Allowlist roles or merge local database roles via `UserDetailsService`.
- [Certificates, Encrypted Keys & Key Rotation](../how-to/certificates-and-key-rotation.md) — Load encrypted PEM/PKCS#12 SP keys cleanly.
- [Multi-IdP Discovery & Dynamic Metadata Refresh](../how-to/multi-idp-and-discovery.md) — Support multiple Identity Providers with a custom login selector.
- [Running Behind a Load Balancer or Reverse Proxy](../how-to/behind-load-balancer.md) — Configure `saml.sso.proxy.base-url` for TLS-terminating ingress.
- [Configuration Properties Reference](../reference/configuration-properties.md) — Full list of `saml.sso.*` properties.
