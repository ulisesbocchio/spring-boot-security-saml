# Testing End-to-End with the In-Process Test IdP

`spring-boot-security-saml-test` lets you run authentic, cryptographically verified OpenSAML 5 integration tests — including RSA/ECDSA signatures, XML-encrypted assertions, `@SAMLUser` injection, role mapping, multi-IdP discovery, and reverse-proxy URLs — completely offline with zero committed private keys.

---

## 1. Add the Test Dependency

```xml
<dependency>
    <groupId>com.github.ulisesbocchio</groupId>
    <artifactId>spring-boot-security-saml-test</artifactId>
    <version>2.1.0</version>
    <scope>test</scope>
</dependency>
```

---

## 2. Core Testing Building Blocks

### `SamlTestCredentials`
Generates fresh ephemeral X.509 credentials in memory per test run (never commit test private keys to Git):

```java
SamlTestCredentials rsaSp = SamlTestCredentials.generateRsa("CN=test-sp");
SamlTestCredentials ecSp  = SamlTestCredentials.generateEc("CN=test-ec-sp");

// Export to PEM / encrypted PKCS#8 PEM / PKCS#12 in @TempDir for testing Saml2CredentialLoader
String pemCert = rsaSp.certificatePem();
String encryptedPemKey = rsaSp.encryptedPrivateKeyPem("test-pass".toCharArray());
byte[] p12Bytes = rsaSp.toKeyStoreBytes("PKCS12", "sp-alias", "storepass".toCharArray(), "storepass".toCharArray());
```

### `InMemorySamlTestIdp`
Pure-Java OpenSAML 5 Identity Provider that:
- Generates an ephemeral RSA-2048 (`InMemorySamlTestIdp.create(entityId)`) or EC P-256 (`InMemorySamlTestIdp.createEc(entityId)`) signing identity.
- Builds matching Spring Security `RelyingPartyRegistration` definitions (`idp.relyingPartyRegistration(regId, spCreds)`).
- Produces valid SAML 2.0 IdP `EntityDescriptor` metadata XML (`idp.metadataXml()`).
- Issues cryptographically signed (RSA-SHA256 / ECDSA-SHA256) and optionally XML-encrypted (AES-256-GCM + RSA-OAEP) SAML 2.0 `Response` payloads via `idp.responseBuilder()`.

### `Saml2MockMvcHelper`
Drives Spring Security's real `Saml2WebSsoAuthenticationRequestFilter` and `Saml2WebSsoAuthenticationFilter` through `MockMvc`:

```java
// 1. Trigger SP-initiated SSO (GET /saml2/authenticate?registrationId=demo)
Saml2MockMvcHelper.AuthnRequestCapture authn =
        Saml2MockMvcHelper.initiatePostSso(mockMvc, "demo");

// 2. Build a signed (and optionally encrypted) SAML 2.0 Response
String base64Response = idp.responseBuilder()
        .nameId("alice@example.org")
        .audience("http://localhost/saml2/service-provider-metadata/demo")
        .destination("http://localhost/login/saml2/sso/demo")
        .inResponseTo(authn.requestId())
        .attribute("groups", "admins", "finance")
        .buildBase64();

// 3. POST SAMLResponse + RelayState + session to ACS
MvcResult acsResult = Saml2MockMvcHelper.postSamlResponse(
        mockMvc, "/login/saml2/sso/demo", base64Response, authn.relayState(), authn.session());
MockHttpSession authedSession = (MockHttpSession) acsResult.getRequest().getSession(false);
```

---

## 3. Testing Encrypted Assertions (AES-256-GCM + RSA-OAEP)

Pass your Service Provider's decryption X.509 certificate to `.encryptAssertionFor(...)`:

```java
String encryptedResponse = idp.responseBuilder()
        .nameId("alice@example.org")
        .audience("http://localhost/saml2/service-provider-metadata/encrypted")
        .destination("http://localhost/login/saml2/sso/encrypted")
        .inResponseTo(authn.requestId())
        .attribute("clearance", "secret")
        .encryptAssertionFor(spCredentials.certificate())
        .buildBase64();
```

`InMemorySamlTestIdp` signs the inner `Assertion`, encrypts it into `<saml2:EncryptedAssertion>` using AES-256-GCM data encryption and RSA-OAEP key transport for `spCredentials.certificate()`, and signs the outer `<saml2p:Response>`. Spring Security's `OpenSaml5AuthenticationProvider` decrypts the assertion with the SP's decryption private key and validates both signatures end-to-end.

---

## 4. Testing Failure Modes

You can also test negative security cases directly:
- **Expired assertion:** `.issueInstant(Instant.now().minus(Duration.ofHours(2))).validity(Duration.ofMinutes(5))`
- **Wrong audience / destination:** `.audience("https://wrong-sp.example.org")` or `.destination("https://wrong-sp/acs")`
- **Tampered / untrusted IdP signature:** Issue the response from a second `InMemorySamlTestIdp.create("https://attacker.example")` whose certificate is not registered on the SP.
- **Wrong `InResponseTo`:** Pass a different request ID than `authn.requestId()`.

---

## Related

- All 7 modules in [`spring-boot-security-saml-samples`](https://github.com/ulisesbocchio/spring-boot-security-saml-samples) use `InMemorySamlTestIdp` — including [`spring-boot-security-saml-demo-browser-e2e`](https://github.com/ulisesbocchio/spring-boot-security-saml-samples/tree/master/spring-boot-security-saml-demo-browser-e2e), a runnable SP + embedded loopback HTTP IdP demo with real-Chromium Playwright E2E tests (`mvn -pl spring-boot-security-saml-demo-browser-e2e -Pbrowser-e2e test` or interactive `mvn -pl spring-boot-security-saml-demo-browser-e2e spring-boot:run`).
- [Your First SAML 2.0 Spring Boot App](../tutorials/first-saml2-app.md)
