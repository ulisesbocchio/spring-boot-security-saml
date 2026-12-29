package com.github.ulisesbocchio.spring.boot.security.saml.test;

import org.junit.jupiter.api.Test;
import org.springframework.security.saml2.provider.service.authentication.Saml2AssertionAuthentication;
import org.springframework.security.saml2.provider.service.registration.RelyingPartyRegistration;

import java.security.interfaces.RSAPrivateKey;
import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;

class SamlTestCredentialsTest {

    @Test
    void generatesValidEphemeralRsaCredentialsAndRegistration() throws Exception {
        SamlTestCredentials sp = SamlTestCredentials.generateRsa("CN=test-sp");
        SamlTestCredentials idp = SamlTestCredentials.generateRsa("CN=test-idp");

        sp.certificate().checkValidity();
        idp.certificate().checkValidity();
        assertThat(sp.privateKey()).isInstanceOf(RSAPrivateKey.class);
        assertThat(((RSAPrivateKey) sp.privateKey()).getModulus().bitLength()).isEqualTo(2048);
        assertThat(sp.certificate().getSigAlgName()).isEqualTo("SHA256withRSA");

        RelyingPartyRegistration registration = sp.relyingPartyRegistration("demo", idp);
        assertThat(registration.getRegistrationId()).isEqualTo("demo");
        assertThat(registration.getSigningX509Credentials()).hasSize(1);
        assertThat(registration.getDecryptionX509Credentials()).hasSize(1);
        assertThat(registration.getAssertingPartyMetadata().getVerificationX509Credentials()).hasSize(1);
    }

    @Test
    void buildsSaml2AssertionAuthenticationFixture() {
        Saml2AssertionAuthentication auth = SamlTestCredentials.saml2Authentication(
                "demo",
                "alice@example.org",
                Map.of("groups", List.of("admins", "devs")),
                List.of()
        );

        assertThat(auth.isAuthenticated()).isTrue();
        assertThat(auth.getName()).isEqualTo("alice@example.org");
        assertThat(auth.getRelyingPartyRegistrationId()).isEqualTo("demo");
        assertThat(auth.getCredentials().getAttribute("groups")).containsExactly("admins", "devs");
        assertThat(auth.getAuthorities()).extracting("authority").containsExactly("ROLE_USER");
    }

    @Test
    void generatesEcCredentialsAndPemDerKeystoreExports() throws Exception {
        SamlTestCredentials ec = SamlTestCredentials.generateEc("CN=ec-test");
        ec.certificate().checkValidity();
        assertThat(ec.certificate().getSigAlgName()).isEqualTo("SHA256withECDSA");
        assertThat(ec.privateKeyPem()).contains("-----BEGIN PRIVATE KEY-----");
        assertThat(ec.encryptedPrivateKeyPem("secret".toCharArray())).contains("-----BEGIN ENCRYPTED PRIVATE KEY-----");
        assertThat(ec.certificatePem()).contains("-----BEGIN CERTIFICATE-----");
        assertThat(ec.privateKeyDer()).isNotEmpty();
        assertThat(ec.toKeyStoreBytes("PKCS12", "ec", "pass".toCharArray(), "pass".toCharArray())).isNotEmpty();
    }
}
