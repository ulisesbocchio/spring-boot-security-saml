package com.github.ulisesbocchio.spring.boot.security.saml.test;

import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.cert.X509CertificateHolder;
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter;
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.openssl.PKCS8Generator;
import org.bouncycastle.openssl.jcajce.JcaPEMWriter;
import org.bouncycastle.openssl.jcajce.JcaPKCS8Generator;
import org.bouncycastle.openssl.jcajce.JceOpenSSLPKCS8EncryptorBuilder;
import org.bouncycastle.operator.ContentSigner;
import org.bouncycastle.operator.OutputEncryptor;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.saml2.core.Saml2X509Credential;
import org.springframework.security.saml2.provider.service.authentication.Saml2AssertionAuthentication;
import org.springframework.security.saml2.provider.service.authentication.Saml2ResponseAssertion;
import org.springframework.security.saml2.provider.service.registration.RelyingPartyRegistration;
import org.springframework.security.saml2.provider.service.registration.Saml2MessageBinding;

import java.io.ByteArrayOutputStream;
import java.io.StringWriter;
import java.math.BigInteger;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.KeyStore;
import java.security.PrivateKey;
import java.security.Provider;
import java.security.SecureRandom;
import java.security.Security;
import java.security.cert.Certificate;
import java.security.cert.X509Certificate;
import java.security.spec.ECGenParameterSpec;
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
    private static final Provider BC_PROVIDER = resolveBouncyCastleProvider();

    private final KeyPair keyPair;
    private final X509Certificate certificate;

    private SamlTestCredentials(KeyPair keyPair, X509Certificate certificate) {
        this.keyPair = keyPair;
        this.certificate = certificate;
    }

    /**
     * Generate a fresh 2048-bit RSA keypair and self-signed SHA256withRSA X.509 certificate.
     */
    public static SamlTestCredentials generateRsa(String subjectDn) {
        return generateRsa(subjectDn, DEFAULT_RSA_KEY_BITS);
    }

    /**
     * Generate a fresh RSA keypair of the specified bit length and self-signed SHA256withRSA certificate.
     */
    public static SamlTestCredentials generateRsa(String subjectDn, int keyBits) {
        try {
            KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
            generator.initialize(keyBits, SECURE_RANDOM);
            KeyPair pair = generator.generateKeyPair();
            return new SamlTestCredentials(pair, selfSign(subjectDn, pair, "SHA256withRSA"));
        } catch (Exception ex) {
            throw new IllegalStateException("Failed to generate ephemeral RSA SAML test credentials", ex);
        }
    }

    /**
     * Generate a fresh P-256 EC keypair and self-signed SHA256withECDSA X.509 certificate.
     */
    public static SamlTestCredentials generateEc(String subjectDn) {
        return generateEc(subjectDn, "secp256r1");
    }

    /**
     * Generate a fresh EC keypair on the named curve and self-signed SHA256withECDSA certificate.
     */
    public static SamlTestCredentials generateEc(String subjectDn, String curveName) {
        try {
            KeyPairGenerator generator = KeyPairGenerator.getInstance("EC");
            generator.initialize(new ECGenParameterSpec(curveName), SECURE_RANDOM);
            KeyPair pair = generator.generateKeyPair();
            return new SamlTestCredentials(pair, selfSign(subjectDn, pair, "SHA256withECDSA"));
        } catch (Exception ex) {
            throw new IllegalStateException("Failed to generate ephemeral EC SAML test credentials", ex);
        }
    }

    private static X509Certificate selfSign(String subjectDn, KeyPair pair, String sigAlgorithm) throws Exception {
        Instant now = Instant.now();
        Date notBefore = Date.from(now.minus(1, ChronoUnit.HOURS));
        Date notAfter = Date.from(now.plus(365, ChronoUnit.DAYS));
        BigInteger serial = new BigInteger(128, SECURE_RANDOM).abs();
        X500Name name = new X500Name(subjectDn);

        JcaX509v3CertificateBuilder certBuilder = new JcaX509v3CertificateBuilder(
                name, serial, notBefore, notAfter, name, pair.getPublic());
        ContentSigner signer = new JcaContentSignerBuilder(sigAlgorithm).build(pair.getPrivate());
        X509CertificateHolder holder = certBuilder.build(signer);
        return new JcaX509CertificateConverter().getCertificate(holder);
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

    public String privateKeyPem() {
        try (StringWriter sw = new StringWriter(); JcaPEMWriter writer = new JcaPEMWriter(sw)) {
            writer.writeObject(new JcaPKCS8Generator(privateKey(), null));
            writer.flush();
            return sw.toString();
        } catch (Exception ex) {
            throw new IllegalStateException("Failed to encode private key as PKCS#8 PEM", ex);
        }
    }

    public String encryptedPrivateKeyPem(char[] passphrase) {
        try (StringWriter sw = new StringWriter(); JcaPEMWriter writer = new JcaPEMWriter(sw)) {
            OutputEncryptor encryptor = new JceOpenSSLPKCS8EncryptorBuilder(PKCS8Generator.AES_256_CBC)
                    .setProvider(BC_PROVIDER)
                    .setPassword(passphrase)
                    .build();
            writer.writeObject(new JcaPKCS8Generator(privateKey(), encryptor));
            writer.flush();
            return sw.toString();
        } catch (Exception ex) {
            throw new IllegalStateException("Failed to encode encrypted PKCS#8 PEM private key", ex);
        }
    }

    public byte[] privateKeyDer() {
        return privateKey().getEncoded();
    }

    public String certificatePem() {
        return toCertificatePem(certificate);
    }

    public static String toCertificatePem(X509Certificate... certificates) {
        try (StringWriter sw = new StringWriter(); JcaPEMWriter writer = new JcaPEMWriter(sw)) {
            for (X509Certificate cert : certificates) {
                writer.writeObject(cert);
            }
            writer.flush();
            return sw.toString();
        } catch (Exception ex) {
            throw new IllegalStateException("Failed to encode certificate(s) as PEM", ex);
        }
    }

    public byte[] toKeyStoreBytes(String storeType, String alias, char[] storePassword, char[] keyPassword, X509Certificate... extraChain) {
        try {
            KeyStore keyStore = KeyStore.getInstance(storeType);
            keyStore.load(null, storePassword);
            Certificate[] chain = new Certificate[1 + (extraChain != null ? extraChain.length : 0)];
            chain[0] = certificate;
            if (extraChain != null) {
                System.arraycopy(extraChain, 0, chain, 1, extraChain.length);
            }
            keyStore.setKeyEntry(alias, privateKey(), keyPassword, chain);
            ByteArrayOutputStream out = new ByteArrayOutputStream();
            keyStore.store(out, storePassword);
            return out.toByteArray();
        } catch (Exception ex) {
            throw new IllegalStateException("Failed to build " + storeType + " test keystore", ex);
        }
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

    private static Provider resolveBouncyCastleProvider() {
        Provider existing = Security.getProvider(BouncyCastleProvider.PROVIDER_NAME);
        return existing != null ? existing : new BouncyCastleProvider();
    }
}
