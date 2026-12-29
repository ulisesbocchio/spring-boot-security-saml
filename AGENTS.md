# Agent guide

## Scope and sources of truth
This repository provides Spring Boot 4 / Spring Security 7 SAML 2.0 Service Provider auto-configuration, properties, credential loading, user/attribute mapping, IdP discovery, metadata refresh helpers, reverse-proxy URL resolution, GraalVM AOT hints, and an in-process OpenSAML 5 Test IdP. Keep changes focused on the requested behavior.

- Read the root `pom.xml`, relevant module POM, and tests before changing behavior. POMs and source are authoritative for versions and defaults.
- Consult `README.md` and `docs/` (Diátaxis structure indexed at `docs/README.md`) for the public configuration and compatibility contract.
- Existing contributor guidance: `.github/copilot-instructions.md`.
- `CLAUDE.md` imports this file. Keep shared instructions here rather than duplicating them.

## Toolchain and compatibility
- Maven multi-module build; use an installed Maven (`mvn`), not an assumed wrapper.
- Java source/release baseline is 17 (`--release 17`). CI tests Java 17, 21, and 25 on Zulu and Temurin; a successful run on one JDK is not the full matrix.
- The `2.x` line builds against Spring Boot `4.2.0`, Spring Security `7.2.0` (`spring-security-saml2-service-provider`), and OpenSAML `5.x`. Check the root `pom.xml` for exact versions.
- The legacy `1.x` line (Spring Boot 1.x/2.x, EOL `spring-security-saml2-core` 1.0.x / OpenSAML 2) is archived on the `1.x` branch; do not mix `javax.servlet` or `WebSecurityConfigurerAdapter` patterns into `2.x`.
- Use BOM-managed dependencies and existing test utilities. Preserve Java 17 compatibility, zero deprecation warnings (`-Dmaven.compiler.showDeprecation=true`), and the explicit `<annotationProcessorPaths>` configuration for JDK 23+.

## Repository map
- `spring-boot-security-saml/`: core library (`com.github.ulisesbocchio.spring.boot.security.saml`); `@EnableSAMLSSO`, `SamlSsoProperties`, auto-configuration, `Saml2CredentialLoader`, `@SAMLUser` & user mapping, `IdpDiscoveryService`, `RefreshingRelyingPartyRegistrationRepository`, `ProxyUrlRelyingPartyRegistrationResolver`, `SamlServiceProviderCustomizer`, and `SamlServiceProviderRuntimeHints`.
- `spring-boot-security-saml-starter/`: Spring Boot starter packaging (`META-INF/spring/org.springframework.boot.autoconfigure.AutoConfiguration.imports`) pulling in `spring-boot-starter-security-saml2`, `spring-boot-starter-webmvc`, and core.
- `spring-boot-security-saml-test/`: in-process OpenSAML 5 Test IdP (`InMemorySamlTestIdp`), ephemeral certificate/keypair generators (`SamlTestCredentials`), and MockMvc SAML 2.0 test utilities (`Saml2MockMvcHelper`).
- `docs/`: Diátaxis documentation (`tutorials/`, `how-to/`, `reference/`, `migration/`, `explanation/`).
- `scripts/verify-docs.py`: automated documentation verifier checking relative Markdown links, strict GitHub heading anchors, 100% parity between `spring-configuration-metadata.json` and `docs/reference/configuration-properties.md`, and class references in `docs/reference/extension-points-and-beans.md`.
- The separate `../spring-boot-security-saml-samples` repository is the library's application-level integration-test suite, not merely optional demos. Read its `AGENTS.md` when working across repositories.

## Coupled repositories and CI
Both repositories are integral to library validation. Library unit tests alone are not sufficient evidence that application integrations work.

- Library CI (`.github/workflows/maven.yml`) checks out the same-named samples branch when it exists, otherwise samples `master`. It runs library `verify`, runs `python3 scripts/verify-docs.py`, installs with `-DskipTests`, then runs the samples reactor against that exact build (`-Dspring.boot.security.saml.version=<version>`). A dedicated `Browser E2E (Chromium / Java 21)` job also runs `spring-boot-security-saml-demo-browser-e2e` (`-Pbrowser-e2e`) in headless Chromium against the built library, and `release-ready` requires both `build` and `browser-e2e` to pass.
- Samples CI (`../spring-boot-security-saml-samples/.github/workflows/test.yml`) builds library `master` for samples `master`. Other branches build a matching library branch if present, otherwise use the release pinned in the parent POM. Selected library commits and versions are logged.
- Both workflows use Java 17, 21, and 25 on Zulu and Temurin, with actions pinned to immutable commit SHAs and `persist-credentials: false`.
- For changes affecting application behavior, validate the locally built library against the samples and extend the relevant integration test.

## Architecture and security invariants
- Layer cleanly on top of Spring Security's first-party `spring-security-saml2-service-provider` and Spring Boot's `Saml2RelyingPartyAutoConfiguration` — never re-implement OpenSAML 5 protocol parsing or weaken Spring Security's signature/assertion validation.
- Keep `META-INF/spring/org.springframework.boot.autoconfigure.AutoConfiguration.imports` in `spring-boot-security-saml-starter` consistent with auto-configuration classes.
- Never globally disable CSRF or silently clobber user-defined `SecurityFilterChain` beans. Use `@ConditionalOnMissingBean` and explicit `SamlServiceProviderCustomizer` hooks.
- Never introduce circular bean dependencies.
- Never log private keys, keystore passwords, raw SAML assertion tokens/secrets, or user PII/attributes. Use ephemeral runtime-generated keypairs in tests rather than committed private keys.
- Restrict private key/keystore resource locations against unsafe remote URL schemes (`KeyResourceLocations`), validate metadata URIs against SSRF/link-local/obfuscated IPs (`MetadataUriValidator`), and validate redirect URLs against open-redirect attacks (`RedirectUrlValidator`).
- Whenever adding, removing, or renaming a `saml.sso.*` property, update `docs/reference/configuration-properties.md` and run `python3 scripts/verify-docs.py`.

## Build and validation
Run from this repository root; `-B -ntp` makes output suitable for automation.

```sh
mvn -B -ntp test
mvn -B -ntp -pl spring-boot-security-saml -am test
mvn -B -ntp verify -Dmaven.compiler.showDeprecation=true
python3 scripts/verify-docs.py
```

To exercise the paired samples checkout against this exact library:

```sh
mvn -B -ntp install -DskipTests
LIBRARY_VERSION=$(mvn -q -DforceStdout help:evaluate -Dexpression=project.version)
mvn -B -ntp -f ../spring-boot-security-saml-samples/pom.xml test "-Dspring.boot.security.saml.version=$LIBRARY_VERSION"
```

When changing redirect, cookie, metadata, AuthnRequest, or SLO behavior, also run the real-Chromium Playwright E2E test in the paired samples checkout (one-time Chromium install: `mvn -B -ntp -f ../spring-boot-security-saml-samples/pom.xml -pl spring-boot-security-saml-demo-browser-e2e test-compile exec:java -Dexec.classpathScope=test -Dexec.mainClass=com.microsoft.playwright.CLI -Dexec.args="install chromium"` — use `"install --with-deps chromium"` on Linux with root/`sudo`, or provision Chromium's OS shared libraries separately):

```sh
mvn -B -ntp -f ../spring-boot-security-saml-samples/pom.xml -pl spring-boot-security-saml-demo-browser-e2e -Pbrowser-e2e test "-Dspring.boot.security.saml.version=$LIBRARY_VERSION"
```

## Pull requests & release notes
- Follow `.github/pull_request_template.md` (`Summary`, `Compatibility / Migration`, `Validation`, `Documentation Checklist`, `Release Notes`).
- Write clear, user-facing PR titles and apply the primary label matching `.github/release.yml` (`breaking-change`, `security`, `feature`/`enhancement`, `bug`, `performance`, `doc update`, `ci`/`dependencies`, or `ignore-for-release`) so `gh release create --generate-notes` categorizes changes accurately.
- Address, reply to, and resolve review threads before merging.
- Do not deploy, publish, trigger a release, commit, or push unless explicitly requested. Read `.github/workflows/release.yml` before any release work.
- Finish with a concise summary of changes and actual validation. Never describe unrun tests as passing.
