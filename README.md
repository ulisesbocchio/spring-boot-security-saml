[![Java CI](https://github.com/ulisesbocchio/spring-boot-security-saml/actions/workflows/maven.yml/badge.svg?branch=master)](https://github.com/ulisesbocchio/spring-boot-security-saml/actions/workflows/maven.yml)
[![Maven Central](https://img.shields.io/maven-central/v/com.github.ulisesbocchio/spring-boot-security-saml)](https://central.sonatype.com/artifact/com.github.ulisesbocchio/spring-boot-security-saml)

# spring-boot-security-saml

Opinionated SAML 2.0 Service Provider starter, properties, customizers, and test utilities built on **Spring Boot 4**, **Spring Security 7** (`spring-security-saml2-service-provider`), and **OpenSAML 5**.

> **Legacy `1.x` line (Spring Boot 1.x / 2.x & OpenSAML 2):** Archived on the [`1.x` branch](https://github.com/ulisesbocchio/spring-boot-security-saml/tree/1.x). `2.x` is a clean-break modernization layered on Spring Security's first-party SAML 2.0 Service Provider support.

## Compatibility

| `spring-boot-security-saml` | Spring Boot | Spring Security | OpenSAML | Java |
|---|---|---|---|---|
| `2.x` (`master`) | `4.2.x` | `7.2.x` | `5.x` | `17+` (CI: 17, 21, 25) |
| `1.x` (archived EOL) | `1.4` – `2.1` | `4.x` – `5.1` | `2.x` | `8` |

## Modules

- **`spring-boot-security-saml-starter`** — Drop-in Spring Boot starter with auto-configuration (`AutoConfiguration.imports`), pulling in `spring-boot-starter-security-saml2` and `spring-boot-starter-web`.
- **`spring-boot-security-saml`** — Core properties (`saml.sso.*`), `@EnableSAMLSSO`, non-invasive `SecurityFilterChain` auto-configuration, and `SamlServiceProviderCustomizer` hooks.
- **`spring-boot-security-saml-test`** — Ephemeral runtime-generated X.509 credentials and SAML 2.0 testing helpers (no expired committed keystores).

## Quickstart

1. Add the Shibboleth releases repository (required for OpenSAML 5 artifacts) and the starter dependency:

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

2. Configure your Identity Provider via standard Spring Boot SAML2 properties and customize behavior with `saml.sso.*`:

```yaml
spring:
  security:
    saml2:
      relyingparty:
        registration:
          demo:
            assertingparty:
              metadata-uri: classpath:idp-metadata.xml

saml:
  sso:
    default-success-url: /home
    permit-all-paths:
      - /
      - /error
```

3. Optionally refine the auto-configured `SecurityFilterChain` via a `SamlServiceProviderCustomizer` bean (or supply your own `SecurityFilterChain` bean and auto-configuration backs off cleanly).

## Samples

See [`spring-boot-security-saml-samples`](https://github.com/ulisesbocchio/spring-boot-security-saml-samples) for runnable applications and integration tests.

## License

Licensed under the [MIT License](LICENSE).
