# Certificates, Encrypted Keys & Key Rotation

Load Service Provider signing and decryption credentials from PEM (unencrypted or passphrase-encrypted PKCS#8, PKCS#1, SEC1), DER, PKCS#12, or JKS stores — supporting both RSA and EC keys — with built-in key-strength checks, keypair-to-certificate matching, SSRF guards, and zero-downtime key rotation.

---

## 1. Supported Formats & Defaults

`Saml2CredentialLoader` is auto-configured as a Spring bean using `saml.sso.credentials.*`:

```yaml
saml:
  sso:
    credentials:
      min-rsa-key-bits: 2048      # Rejects weak RSA keys (< 2048 bits)
      min-ec-key-bits: 256        # Rejects weak EC curves (< 256 bits)
      verify-key-pair-match: true # Verifies private key matches leaf X.509 certificate
```

Supported inputs:
- **Private keys**: PEM PKCS#8 (`BEGIN PRIVATE KEY`), passphrase-encrypted PEM PKCS#8 (`BEGIN ENCRYPTED PRIVATE KEY`), PEM PKCS#1 RSA (`BEGIN RSA PRIVATE KEY`), PEM SEC1 EC (`BEGIN EC PRIVATE KEY`), and raw DER PKCS#8 (RSA & EC).
- **Certificates**: Single or chained X.509 PEM certificates, or DER X.509 certificates.
- **Keystores**: `PKCS12` (`.p12` / `.pfx`, recommended) and `JKS` (`.jks`) with full certificate chain preservation.

---

## 2. Load Encrypted PEM or PKCS#12 Credentials

Inject the auto-configured `Saml2CredentialLoader` into your `RelyingPartyRegistrationRepository` configuration:

```java
@Configuration
public class SamlCredentialsConfig {

    @Bean
    RelyingPartyRegistrationRepository relyingPartyRegistrationRepository(
            Saml2CredentialLoader loader,
            @Value("${app.saml.signing-key-passphrase}") char[] signingPassphrase,
            @Value("${app.saml.keystore-password}") char[] keystorePassword) {

        // Encrypted PKCS#8 PEM signing credential
        Saml2CredentialBundle signing = loader.loadSigningCredential(
                "file:/etc/saml/sp-signing-enc.pem",
                "file:/etc/saml/sp-signing.crt",
                signingPassphrase
        );

        // PKCS#12 decryption credential (for XML-encrypted SAML assertions)
        Saml2CredentialBundle decryption = loader.loadDecryptionCredentialFromKeyStore(
                "file:/etc/saml/sp-decrypt.p12",
                "PKCS12",
                keystorePassword,
                "sp-decrypt",
                keystorePassword
        );

        RelyingPartyRegistration registration = RelyingPartyRegistrations
                .fromMetadataLocation("https://idp.example.com/saml/metadata")
                .registrationId("corp")
                .signingX509Credentials(c -> c.add(signing.credential()))
                .decryptionX509Credentials(c -> c.add(decryption.credential()))
                .build();

        return new InMemoryRelyingPartyRegistrationRepository(registration);
    }
}
```

### Security Guarantees Built Into `Saml2CredentialLoader`
- **SSRF location guard (`KeyResourceLocations`)**: Private keys and keystores are restricted to local `classpath:` and local `file:` locations. Remote schemes (`http:`, `https:`, `ftp:`, `jar:`, `ldap:`, remote-host `file://host/...`) and control characters are rejected before `ResourceLoader` is ever invoked.
- **Bounded memory reads**: Private key resources are capped at 1 MiB (`MAX_PRIVATE_KEY_BYTES`), and temporary byte buffers + passphrase `char[]` copies are zeroed in `finally` blocks.
- **No secret leakage in exceptions**: `Saml2CredentialException` messages never include passphrases, raw key bytes, or keystore passwords.
- **Cryptographic mismatch detection**: Before returning a `Saml2CredentialBundle`, the loader verifies that the private key matches the leaf X.509 certificate (using an O(1) RSA CRT modulus+exponent fast path for RSA keys and a sign/verify check for EC/non-CRT keys).

---

## 3. Zero-Downtime SP Certificate Rotation

Spring Security's `RelyingPartyRegistration` supports multiple credentials per usage type, which makes zero-downtime rotation straightforward:

### Phase A — Publish the new certificate alongside the current one
Add the **new** decryption credential first (or both current and next decryption credentials) and publish both certificates in SP metadata:

```java
Saml2CredentialBundle currentDecrypt = loader.loadDecryptionCredential(
        "file:/etc/saml/decrypt-2026.pem", "file:/etc/saml/decrypt-2026.crt", currentPass);
Saml2CredentialBundle nextDecrypt = loader.loadDecryptionCredential(
        "file:/etc/saml/decrypt-2027.pem", "file:/etc/saml/decrypt-2027.crt", nextPass);

RelyingPartyRegistration registration = RelyingPartyRegistrations
        .fromMetadataLocation("https://idp.example.com/saml/metadata")
        .registrationId("corp")
        // Keep signing with current key until IdP imports next cert; advertise both in metadata
        .signingX509Credentials(c -> {
            c.add(currentSigning.credential());
            c.add(nextSigning.credential());
        })
        // Accept assertions encrypted with either current or next key
        .decryptionX509Credentials(c -> {
            c.add(nextDecrypt.credential());
            c.add(currentDecrypt.credential());
        })
        .build();
```

### Phase B — Switch primary signing key & update IdP
1. Re-import SP metadata (`/saml2/service-provider-metadata/corp`) into your Identity Provider so the IdP trusts the new signing cert and encrypts with the new encryption cert.
2. Put `nextSigning` first in `signingX509Credentials` so outgoing `AuthnRequest` / `LogoutRequest` messages are signed with the new key.

### Phase C — Retire the old key
Once the IdP has switched over and active sessions have aged out, remove `currentSigning` / `currentDecrypt` and revoke/delete the old key material.

---

## Related

- Working sample: [`spring-boot-security-saml-demo-credentials-encrypted`](https://github.com/ulisesbocchio/spring-boot-security-saml-samples/tree/master/spring-boot-security-saml-demo-credentials-encrypted) in [`spring-boot-security-saml-samples`](https://github.com/ulisesbocchio/spring-boot-security-saml-samples)
- [Configuration Properties Reference](../reference/configuration-properties.md)
- [Testing End-to-End with the In-Process Test IdP](testing-with-local-idp.md)
