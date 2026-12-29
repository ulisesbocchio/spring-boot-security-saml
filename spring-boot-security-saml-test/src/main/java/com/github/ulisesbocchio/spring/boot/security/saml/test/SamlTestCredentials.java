package com.github.ulisesbocchio.spring.boot.security.saml.test;

import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.cert.X509CertificateHolder;
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter;
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder;
import org.bouncycastle.operator.ContentSigner;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.saml2.core.Saml2X509Credential;
import org.springframework.security.saml2.provider.service.authentication.Saml2AssertionAuthentication;
import org.springframework.security.saml2.provider.service.authentication.Saml2ResponseAssertion;
import org.springframework.security.saml2.provider.service.registration.RelyingPartyRegistration;
import org.springframework.security.saml2.provider.service.registration.Saml2MessageBinding;

import java.math.BigInteger;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PrivateKey;
import java.security.SecureRandom;
import java.security.cert.X509Certificate;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.Collection;
import java.util.Date;
import java.util.List;
import java.util.Map;

/**
 * Generates ephemeral, runtime self-signed X.509 credentials and {@link RelyingPartyRegistration}
 * fixtures for tests, eliminating committed expired keystores and static private keys.
 *
 * @author Ulises Bocchio
 */
public final class SamlTestCredentials {

    private static final SecureRandom SECURE_RANDOM = new SecureRandom();
    private static final int DEFAULT_RSA_KEY_BITS = 2048;

    private final KeyPair keyPair;
    private final X509Certificate certificate;

    private SamlTestCredentials(KeyPair keyPair, X509Certificate certificate) {
        this.keyPair = keyPair;
        this.certificate = certificate;
    }

    /**
     * Generate a fresh 2048-bit RSA keypair and self-signed SHA256withRSA X.509 certificate valid
     * around the current clock.
     *
     * @param subjectDn X.500 subject distinguished name (e.g. {@code "CN=test-idp"})
     * @return freshly generated ephemeral credentials
     */
    public static SamlTestCredentials generateRsa(String subjectDn) {
        try {
            KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
            generator.initialize(DEFAULT_RSA_KEY_BITS, SECURE_RANDOM);
            KeyPair pair = generator.generateKeyPair();

            Instant now = Instant.now();
            Date notBefore = Date.from(now.minus(1, ChronoUnit.HOURS));
            Date notAfter = Date.from(now.plus(365, ChronoUnit.DAYS));
            BigInteger serial = new BigInteger(128, SECURE_RANDOM).abs();
            X500Name name = new X500Name(subjectDn);

            JcaX509v3CertificateBuilder certBuilder = new JcaX509v3CertificateBuilder(
                    name, serial, notBefore, notAfter, name, pair.getPublic());
            ContentSigner signer = new JcaContentSignerBuilder("SHA256withRSA").build(pair.getPrivate());
            X509CertificateHolder holder = certBuilder.build(signer);
            X509Certificate cert = new JcaX509CertificateConverter().getCertificate(holder);
            return new SamlTestCredentials(pair, cert);
        } catch (Exception ex) {
            throw new IllegalStateException("Failed to generate ephemeral SAML test credentials", ex);
        }
    }

    public KeyPair keyPair() {
        return keyPair;
    }

    public PrivateKey privateKey() {
        return keyPair.getPrivate();
    }

    public X509Certificate certificate() {
        return certificate;
    }

    public Saml2X509Credential signingCredential() {
        return Saml2X509Credential.signing(privateKey(), certificate);
    }

    public Saml2X509Credential decryptionCredential() {
        return Saml2X509Credential.decryption(privateKey(), certificate);
    }

    public Saml2X509Credential verificationCredential() {
        return Saml2X509Credential.verification(certificate);
    }

    public Saml2X509Credential encryptionCredential() {
        return Saml2X509Credential.encryption(certificate);
    }

    /**
     * Build a ready-to-use {@link RelyingPartyRegistration} for local tests using ephemeral
     * SP and IdP credentials.
     *
     * @param registrationId registration identifier (e.g. {@code "demo"})
     * @param idpCredentials ephemeral IdP credentials for assertion signature verification
     * @return configured {@link RelyingPartyRegistration}
     */
    public RelyingPartyRegistration relyingPartyRegistration(String registrationId, SamlTestCredentials idpCredentials) {
        return RelyingPartyRegistration.withRegistrationId(registrationId)
                .entityId("{baseUrl}/saml2/service-provider-metadata/{registrationId}")
                .assertionConsumerServiceLocation("{baseUrl}/login/saml2/sso/{registrationId}")
                .signingX509Credentials(c -> c.add(signingCredential()))
                .decryptionX509Credentials(c -> c.add(decryptionCredential()))
                .assertingPartyMetadata(party -> party
                        .entityId("https://test-idp.example.org/" + registrationId)
                        .singleSignOnServiceLocation("https://test-idp.example.org/saml2/sso")
                        .singleSignOnServiceBinding(Saml2MessageBinding.POST)
                        .singleLogoutServiceLocation("https://test-idp.example.org/saml2/slo")
                        .singleLogoutServiceBinding(Saml2MessageBinding.POST)
                        .verificationX509Credentials(c -> c.add(idpCredentials.verificationCredential()))
                )
                .build();
    }

    /**
     * Build a {@link Saml2AssertionAuthentication} fixture for MockMvc / security unit tests.
     *
     * @param registrationId relying party registration identifier
     * @param nameId SAML NameID (username)
     * @param attributes SAML assertion attributes
     * @param authorities granted authorities (defaults to {@code ROLE_USER} when empty)
     * @return authenticated {@link Saml2AssertionAuthentication}
     */
    public static Saml2AssertionAuthentication saml2Authentication(
            String registrationId,
            String nameId,
            Map<String, List<Object>> attributes,
            Collection<? extends GrantedAuthority> authorities) {
        Saml2ResponseAssertion assertion = Saml2ResponseAssertion.withResponseValue("<saml2p:Response/>")
                .nameId(nameId)
                .attributes(attributes != null ? attributes : Map.of())
                .build();
        Collection<? extends GrantedAuthority> effectiveAuthorities =
                (authorities == null || authorities.isEmpty())
                        ? List.of(new SimpleGrantedAuthority("ROLE_USER"))
                        : authorities;
        return new Saml2AssertionAuthentication(nameId, assertion, effectiveAuthorities, registrationId);
    }
}
