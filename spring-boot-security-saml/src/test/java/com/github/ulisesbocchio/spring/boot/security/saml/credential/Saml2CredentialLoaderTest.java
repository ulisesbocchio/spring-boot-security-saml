package com.github.ulisesbocchio.spring.boot.security.saml.credential;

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
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.core.io.DefaultResourceLoader;

import java.io.ByteArrayOutputStream;
import java.io.StringWriter;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.KeyStore;
import java.security.PrivateKey;
import java.security.Provider;
import java.security.SecureRandom;
import java.security.Security;
import java.security.cert.Certificate;
import java.security.cert.X509Certificate;
import java.security.interfaces.ECPrivateKey;
import java.security.interfaces.RSAPrivateKey;
import java.security.spec.ECGenParameterSpec;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.Date;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class Saml2CredentialLoaderTest {

    private static final SecureRandom RANDOM = new SecureRandom();
    private static final Provider BC = Security.getProvider(BouncyCastleProvider.PROVIDER_NAME) != null
            ? Security.getProvider(BouncyCastleProvider.PROVIDER_NAME)
            : new BouncyCastleProvider();

    private final Saml2CredentialLoader loader = new Saml2CredentialLoader(new DefaultResourceLoader());

    @TempDir
    Path tempDir;

    @Test
    void loadsRsaPemAndDerSigningCredentials() throws Exception {
        KeyPair kp = rsaKeyPair(2048);
        X509Certificate cert = selfSigned(kp, "CN=rsa-sp", "SHA256withRSA");

        Path pemKey = tempDir.resolve("rsa.pem");
        Path derKey = tempDir.resolve("rsa.der");
        Path certFile = tempDir.resolve("rsa.crt");
        Files.writeString(pemKey, toPem(new JcaPKCS8Generator(kp.getPrivate(), null)), StandardCharsets.US_ASCII);
        Files.write(derKey, kp.getPrivate().getEncoded());
        Files.writeString(certFile, toPem(cert), StandardCharsets.US_ASCII);

        Saml2CredentialBundle fromPem = loader.loadSigningCredential(pemKey.toUri().toString(), certFile.toUri().toString(), null);
        assertThat(fromPem.credential().isSigningCredential()).isTrue();
        assertThat(fromPem.credential().getPrivateKey()).isInstanceOf(RSAPrivateKey.class);
        assertThat(fromPem.leafCertificate()).isEqualTo(cert);

        Saml2CredentialBundle fromDer = loader.loadDecryptionCredential(derKey.toUri().toString(), certFile.toUri().toString(), null);
        assertThat(fromDer.credential().isDecryptionCredential()).isTrue();
        assertThat(fromDer.credential().getPrivateKey()).isEqualTo(kp.getPrivate());
    }

    @Test
    void loadsEcPemAndDerCredentials() throws Exception {
        KeyPair kp = ecKeyPair("secp256r1");
        X509Certificate cert = selfSigned(kp, "CN=ec-sp", "SHA256withECDSA");

        Path pemKey = tempDir.resolve("ec.pem");
        Path derKey = tempDir.resolve("ec.der");
        Path certFile = tempDir.resolve("ec.crt");
        Files.writeString(pemKey, toPem(new JcaPKCS8Generator(kp.getPrivate(), null)), StandardCharsets.US_ASCII);
        Files.write(derKey, kp.getPrivate().getEncoded());
        Files.writeString(certFile, toPem(cert), StandardCharsets.US_ASCII);

        Saml2CredentialBundle fromPem = loader.loadSigningCredential(pemKey.toUri().toString(), certFile.toUri().toString(), null);
        assertThat(fromPem.credential().getPrivateKey()).isInstanceOf(ECPrivateKey.class);

        PrivateKey derLoaded = loader.loadPrivateKey(derKey.toUri().toString(), null);
        assertThat(derLoaded).isInstanceOf(ECPrivateKey.class);
    }

    @Test
    void loadsEncryptedPkcs8PemAndRejectsWrongOrMissingPassphraseWithoutLeakingSecret() throws Exception {
        KeyPair kp = rsaKeyPair(2048);
        X509Certificate cert = selfSigned(kp, "CN=enc-sp", "SHA256withRSA");
        char[] secret = "s3cr3t-passphrase-99".toCharArray();

        OutputEncryptor encryptor = new JceOpenSSLPKCS8EncryptorBuilder(PKCS8Generator.AES_256_CBC)
                .setProvider(BC)
                .setPassword(secret)
                .build();
        Path encKey = tempDir.resolve("enc.pem");
        Path certFile = tempDir.resolve("enc.crt");
        Files.writeString(encKey, toPem(new JcaPKCS8Generator(kp.getPrivate(), encryptor)), StandardCharsets.US_ASCII);
        Files.writeString(certFile, toPem(cert), StandardCharsets.US_ASCII);

        Saml2CredentialBundle bundle = loader.loadSigningCredential(encKey.toUri().toString(), certFile.toUri().toString(), secret);
        assertThat(bundle.credential().getPrivateKey()).isEqualTo(kp.getPrivate());

        assertThatThrownBy(() -> loader.loadPrivateKey(encKey.toUri().toString(), null))
                .isInstanceOf(Saml2CredentialException.class)
                .hasMessageContaining("Passphrase is required");

        String wrongSecret = "wrong-secret-xyz";
        assertThatThrownBy(() -> loader.loadPrivateKey(encKey.toUri().toString(), wrongSecret.toCharArray()))
                .isInstanceOf(Saml2CredentialException.class)
                .satisfies(ex -> assertThat(ex.getMessage()).doesNotContain(wrongSecret));
    }

    @Test
    void loadsPkcs12AndJksKeyStoresWithCertificateChain() throws Exception {
        KeyPair leafKp = rsaKeyPair(2048);
        KeyPair caKp = rsaKeyPair(2048);
        X509Certificate caCert = selfSigned(caKp, "CN=test-ca", "SHA256withRSA");
        X509Certificate leafCert = issuedBy(leafKp, "CN=leaf-sp", caKp, "CN=test-ca", "SHA256withRSA");

        char[] storePass = "storepass".toCharArray();
        char[] keyPass = "storepass".toCharArray();

        for (String type : new String[]{"PKCS12", "JKS"}) {
            KeyStore ks = KeyStore.getInstance(type);
            ks.load(null, storePass);
            ks.setKeyEntry("sp-key", leafKp.getPrivate(), keyPass, new Certificate[]{leafCert, caCert});
            ByteArrayOutputStream out = new ByteArrayOutputStream();
            ks.store(out, storePass);

            Path ksPath = tempDir.resolve("sp." + type.toLowerCase());
            Files.write(ksPath, out.toByteArray());

            Saml2CredentialBundle bundle = loader.loadSigningCredentialFromKeyStore(
                    ksPath.toUri().toString(), type, storePass, "sp-key", keyPass);
            assertThat(bundle.credential().isSigningCredential()).isTrue();
            assertThat(bundle.leafCertificate()).isEqualTo(leafCert);
            assertThat(bundle.certificateChain()).containsExactly(leafCert, caCert);
        }
    }

    @Test
    void loadsChainedPemCertificatesForVerification() throws Exception {
        X509Certificate leaf = selfSigned(rsaKeyPair(2048), "CN=idp-leaf", "SHA256withRSA");
        X509Certificate intermediate = selfSigned(rsaKeyPair(2048), "CN=idp-intermediate", "SHA256withRSA");

        Path chainFile = tempDir.resolve("chain.pem");
        Files.writeString(chainFile, toPem(leaf) + toPem(intermediate), StandardCharsets.US_ASCII);

        Saml2CredentialBundle verification = loader.loadVerificationCredential(chainFile.toUri().toString());
        assertThat(verification.credential().isVerificationCredential()).isTrue();
        assertThat(verification.certificateChain()).containsExactly(leaf, intermediate);
    }

    @Test
    void rejectsWeakRsaKeysAndMismatchedKeyCertificatePairs() throws Exception {
        KeyPair weakRsa = rsaKeyPair(1024);
        Path weakKeyFile = tempDir.resolve("weak.der");
        Files.write(weakKeyFile, weakRsa.getPrivate().getEncoded());

        assertThatThrownBy(() -> loader.loadPrivateKey(weakKeyFile.toUri().toString(), null))
                .isInstanceOf(Saml2CredentialException.class)
                .hasMessageContaining("below configured minimum");

        KeyPair kp1 = rsaKeyPair(2048);
        KeyPair kp2 = rsaKeyPair(2048);
        Path key1 = tempDir.resolve("k1.der");
        Path cert2 = tempDir.resolve("c2.crt");
        Files.write(key1, kp1.getPrivate().getEncoded());
        Files.writeString(cert2, toPem(selfSigned(kp2, "CN=other", "SHA256withRSA")), StandardCharsets.US_ASCII);

        assertThatThrownBy(() -> loader.loadSigningCredential(key1.toUri().toString(), cert2.toUri().toString(), null))
                .isInstanceOf(Saml2CredentialException.class)
                .hasMessageContaining("does not match");
    }

    @Test
    void rejectsRemoteUrlsBeforeResourceLoading() {
        assertThatThrownBy(() -> loader.loadPrivateKey("https://evil.example/key.pem", null))
                .isInstanceOf(Saml2CredentialException.class)
                .hasMessageContaining("Unsupported credential resource scheme");
    }

    @Test
    void rejectsOversizedPrivateKeyResource() throws Exception {
        Path oversized = tempDir.resolve("huge.pem");
        byte[] payload = new byte[Saml2CredentialLoader.MAX_PRIVATE_KEY_BYTES + 1];
        Files.write(oversized, payload);

        assertThatThrownBy(() -> loader.loadPrivateKey(oversized.toUri().toString(), null))
                .isInstanceOf(Saml2CredentialException.class)
                .hasMessageContaining("exceeds maximum allowed size");
    }

    @Test
    void loadsPemWithLongBagAttributesAndLeadingNonKeyPemBlock() throws Exception {
        KeyPair kp = ecKeyPair("secp256r1");
        X509Certificate cert = selfSigned(kp, "CN=ec-bag", "SHA256withECDSA");
        String bagPrefix = "Bag Attributes\n    friendlyName: sp-signing-key\n    localKeyID: "
                + "01 02 03 04 05 06 07 08 09 0A 0B 0C 0D 0E 0F 10 11 12 13 14\n"
                + "Key Attributes: <No Attributes>\n";
        String combined = bagPrefix + toPem(cert) + toPem(new JcaPKCS8Generator(kp.getPrivate(), null));
        Path pemFile = tempDir.resolve("bag-and-cert.pem");
        Files.writeString(pemFile, combined, StandardCharsets.US_ASCII);

        PrivateKey loaded = loader.loadPrivateKey(pemFile.toUri().toString(), null);
        assertThat(loaded).isInstanceOf(ECPrivateKey.class);
        assertThat(loaded).isEqualTo(kp.getPrivate());
    }

    @Test
    void rejectsUnsupportedEd25519PrivateKey() throws Exception {
        KeyPairGenerator edGen = KeyPairGenerator.getInstance("Ed25519");
        KeyPair edKp = edGen.generateKeyPair();
        Path edPem = tempDir.resolve("ed25519.pem");
        Files.writeString(edPem, toPem(new JcaPKCS8Generator(edKp.getPrivate(), null)), StandardCharsets.US_ASCII);

        assertThatThrownBy(() -> loader.loadPrivateKey(edPem.toUri().toString(), null))
                .isInstanceOf(Saml2CredentialException.class)
                .hasMessageContaining("Unsupported private key algorithm");
    }

    private static KeyPair rsaKeyPair(int bits) throws Exception {
        KeyPairGenerator gen = KeyPairGenerator.getInstance("RSA");
        gen.initialize(bits, RANDOM);
        return gen.generateKeyPair();
    }

    private static KeyPair ecKeyPair(String curve) throws Exception {
        KeyPairGenerator gen = KeyPairGenerator.getInstance("EC");
        gen.initialize(new ECGenParameterSpec(curve), RANDOM);
        return gen.generateKeyPair();
    }

    private static X509Certificate selfSigned(KeyPair pair, String dn, String alg) throws Exception {
        return issuedBy(pair, dn, pair, dn, alg);
    }

    private static X509Certificate issuedBy(
            KeyPair subjectPair, String subjectDn, KeyPair issuerPair, String issuerDn, String alg) throws Exception {
        Instant now = Instant.now();
        JcaX509v3CertificateBuilder builder = new JcaX509v3CertificateBuilder(
                new X500Name(issuerDn), new BigInteger(128, RANDOM).abs(),
                Date.from(now.minus(1, ChronoUnit.HOURS)),
                Date.from(now.plus(30, ChronoUnit.DAYS)),
                new X500Name(subjectDn), subjectPair.getPublic());
        ContentSigner signer = new JcaContentSignerBuilder(alg).build(issuerPair.getPrivate());
        X509CertificateHolder holder = builder.build(signer);
        return new JcaX509CertificateConverter().getCertificate(holder);
    }

    private static String toPem(Object obj) throws Exception {
        try (StringWriter sw = new StringWriter(); JcaPEMWriter writer = new JcaPEMWriter(sw)) {
            writer.writeObject(obj);
            writer.flush();
            return sw.toString();
        }
    }
}
