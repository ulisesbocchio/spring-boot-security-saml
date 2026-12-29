package com.github.ulisesbocchio.spring.boot.security.saml.credential;

import org.bouncycastle.asn1.pkcs.PrivateKeyInfo;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.openssl.PEMEncryptedKeyPair;
import org.bouncycastle.openssl.PEMKeyPair;
import org.bouncycastle.openssl.PEMParser;
import org.bouncycastle.openssl.jcajce.JcaPEMKeyConverter;
import org.bouncycastle.openssl.jcajce.JceOpenSSLPKCS8DecryptorProviderBuilder;
import org.bouncycastle.openssl.jcajce.JcePEMDecryptorProviderBuilder;
import org.bouncycastle.operator.InputDecryptorProvider;
import org.bouncycastle.pkcs.PKCS8EncryptedPrivateKeyInfo;
import org.springframework.core.io.DefaultResourceLoader;
import org.springframework.core.io.Resource;
import org.springframework.core.io.ResourceLoader;
import org.springframework.security.saml2.core.Saml2X509Credential;
import org.springframework.util.StringUtils;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.security.Key;
import java.security.KeyFactory;
import java.security.KeyStore;
import java.security.PrivateKey;
import java.security.Provider;
import java.security.PublicKey;
import java.security.Security;
import java.security.Signature;
import java.security.cert.Certificate;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.security.interfaces.ECPrivateKey;
import java.security.interfaces.RSAPrivateCrtKey;
import java.security.interfaces.RSAPrivateKey;
import java.security.interfaces.RSAPublicKey;
import java.security.spec.PKCS8EncodedKeySpec;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collection;
import java.util.List;
import java.util.Objects;

/**
 * Hardened credential loader for SAML 2.0 Service Provider and Asserting Party keys and certificates.
 * <p>
 * Supports:
 * <ul>
 *     <li>Unencrypted and passphrase-encrypted PKCS#8 PEM private keys, PKCS#1 RSA PEM keys, and SEC1 EC PEM keys</li>
 *     <li>Raw DER-encoded PKCS#8 RSA and EC private keys</li>
 *     <li>Single and chained X.509 certificates (PEM bundles or DER)</li>
 *     <li>PKCS#12 (default) and JKS keystores with alias and key-password lookup</li>
 *     <li>Minimum RSA/EC key-size enforcement and leaf certificate/private-key pair verification</li>
 *     <li>SSRF-safe local resource location validation via {@link KeyResourceLocations}</li>
 * </ul>
 *
 * @author Ulises Bocchio
 */
public class Saml2CredentialLoader {

    public static final int DEFAULT_MIN_RSA_KEY_BITS = 2048;
    public static final int DEFAULT_MIN_EC_KEY_BITS = 256;
    public static final String DEFAULT_KEYSTORE_TYPE = "PKCS12";
    static final int MAX_PRIVATE_KEY_BYTES = 1024 * 1024; // 1 MiB safety ceiling

    private static final Provider BC_PROVIDER = resolveBouncyCastleProvider();

    private final ResourceLoader resourceLoader;
    private final int minRsaKeyBits;
    private final int minEcKeyBits;
    private final boolean verifyKeyPairMatch;

    public Saml2CredentialLoader() {
        this(new DefaultResourceLoader(), DEFAULT_MIN_RSA_KEY_BITS, DEFAULT_MIN_EC_KEY_BITS, true);
    }

    public Saml2CredentialLoader(ResourceLoader resourceLoader) {
        this(resourceLoader, DEFAULT_MIN_RSA_KEY_BITS, DEFAULT_MIN_EC_KEY_BITS, true);
    }

    public Saml2CredentialLoader(
            ResourceLoader resourceLoader,
            int minRsaKeyBits,
            int minEcKeyBits,
            boolean verifyKeyPairMatch) {
        this.resourceLoader = Objects.requireNonNull(resourceLoader, "resourceLoader must not be null");
        if (minRsaKeyBits <= 0) {
            throw new IllegalArgumentException("minRsaKeyBits must be positive");
        }
        if (minEcKeyBits <= 0) {
            throw new IllegalArgumentException("minEcKeyBits must be positive");
        }
        this.minRsaKeyBits = minRsaKeyBits;
        this.minEcKeyBits = minEcKeyBits;
        this.verifyKeyPairMatch = verifyKeyPairMatch;
    }

    /**
     * Load a signing credential from a private key resource (PEM or DER) and certificate/chain resource.
     */
    public Saml2CredentialBundle loadSigningCredential(
            String privateKeyLocation,
            String certificateLocation,
            char[] privateKeyPassphrase) {
        return loadPrivateCredential(
                privateKeyLocation, certificateLocation, privateKeyPassphrase, Saml2X509Credential.Saml2X509CredentialType.SIGNING);
    }

    /**
     * Load a decryption credential from a private key resource (PEM or DER) and certificate/chain resource.
     */
    public Saml2CredentialBundle loadDecryptionCredential(
            String privateKeyLocation,
            String certificateLocation,
            char[] privateKeyPassphrase) {
        return loadPrivateCredential(
                privateKeyLocation, certificateLocation, privateKeyPassphrase, Saml2X509Credential.Saml2X509CredentialType.DECRYPTION);
    }

    /**
     * Load a signing credential from a PKCS#12 or JKS keystore.
     */
    public Saml2CredentialBundle loadSigningCredentialFromKeyStore(
            String keystoreLocation,
            String storeType,
            char[] storePassword,
            String alias,
            char[] keyPassword) {
        return loadKeyStoreCredential(
                keystoreLocation, storeType, storePassword, alias, keyPassword, Saml2X509Credential.Saml2X509CredentialType.SIGNING);
    }

    /**
     * Load a decryption credential from a PKCS#12 or JKS keystore.
     */
    public Saml2CredentialBundle loadDecryptionCredentialFromKeyStore(
            String keystoreLocation,
            String storeType,
            char[] storePassword,
            String alias,
            char[] keyPassword) {
        return loadKeyStoreCredential(
                keystoreLocation, storeType, storePassword, alias, keyPassword, Saml2X509Credential.Saml2X509CredentialType.DECRYPTION);
    }

    /**
     * Load a verification credential (IdP public certificate) from a PEM or DER certificate resource.
     */
    public Saml2CredentialBundle loadVerificationCredential(String certificateLocation) {
        List<X509Certificate> chain = loadCertificates(certificateLocation);
        return new Saml2CredentialBundle(Saml2X509Credential.verification(chain.get(0)), chain);
    }

    /**
     * Load an encryption credential (peer public certificate) from a PEM or DER certificate resource.
     */
    public Saml2CredentialBundle loadEncryptionCredential(String certificateLocation) {
        List<X509Certificate> chain = loadCertificates(certificateLocation);
        return new Saml2CredentialBundle(Saml2X509Credential.encryption(chain.get(0)), chain);
    }

    /**
     * Load a private key (RSA or EC) from a PEM (PKCS#8, encrypted PKCS#8, PKCS#1, SEC1) or raw DER PKCS#8 resource.
     */
    public PrivateKey loadPrivateKey(String privateKeyLocation, char[] passphrase) {
        String safeLocation = KeyResourceLocations.validate(privateKeyLocation);
        byte[] rawBytes = readResourceBytes(safeLocation, "private key");
        char[] passCopy = passphrase != null ? passphrase.clone() : null;
        try {
            PrivateKey key = parsePrivateKeyBytes(rawBytes, passCopy);
            validateKeyStrength(key);
            return key;
        } finally {
            Arrays.fill(rawBytes, (byte) 0);
            if (passCopy != null) {
                Arrays.fill(passCopy, '\0');
            }
        }
    }

    /**
     * Load one or more X.509 certificates (leaf followed by intermediates) from a PEM or DER resource.
     */
    public List<X509Certificate> loadCertificates(String certificateLocation) {
        String safeLocation = KeyResourceLocations.validate(certificateLocation);
        Resource resource = resourceLoader.getResource(safeLocation);
        try (InputStream in = resource.getInputStream()) {
            CertificateFactory factory = CertificateFactory.getInstance("X.509");
            Collection<? extends Certificate> certs = factory.generateCertificates(in);
            if (certs == null || certs.isEmpty()) {
                throw new Saml2CredentialException("No X.509 certificates found at location: " + safeLocation);
            }
            List<X509Certificate> result = new ArrayList<>(certs.size());
            for (Certificate cert : certs) {
                if (!(cert instanceof X509Certificate x509)) {
                    throw new Saml2CredentialException("Unsupported certificate type in location: " + safeLocation);
                }
                result.add(x509);
            }
            return List.copyOf(result);
        } catch (Saml2CredentialException ex) {
            throw ex;
        } catch (Exception ex) {
            throw new Saml2CredentialException("Failed to load X.509 certificate(s) from location: " + safeLocation, ex);
        }
    }

    /**
     * Load a Java {@link KeyStore} (defaults to {@code PKCS12} when {@code storeType} is blank).
     */
    public KeyStore loadKeyStore(String keystoreLocation, String storeType, char[] storePassword) {
        String safeLocation = KeyResourceLocations.validate(keystoreLocation);
        String effectiveType = StringUtils.hasText(storeType) ? storeType.trim() : DEFAULT_KEYSTORE_TYPE;
        Resource resource = resourceLoader.getResource(safeLocation);
        char[] passCopy = storePassword != null ? storePassword.clone() : null;
        try (InputStream in = resource.getInputStream()) {
            KeyStore keyStore = KeyStore.getInstance(effectiveType);
            keyStore.load(in, passCopy);
            return keyStore;
        } catch (Exception ex) {
            throw new Saml2CredentialException(
                    "Failed to load " + effectiveType + " keystore from location: " + safeLocation, ex);
        } finally {
            if (passCopy != null) {
                Arrays.fill(passCopy, '\0');
            }
        }
    }

    private Saml2CredentialBundle loadPrivateCredential(
            String privateKeyLocation,
            String certificateLocation,
            char[] passphrase,
            Saml2X509Credential.Saml2X509CredentialType type) {
        PrivateKey privateKey = loadPrivateKey(privateKeyLocation, passphrase);
        List<X509Certificate> chain = loadCertificates(certificateLocation);
        if (verifyKeyPairMatch) {
            verifyKeyMatchesCertificate(privateKey, chain.get(0));
        }
        return new Saml2CredentialBundle(new Saml2X509Credential(privateKey, chain.get(0), type), chain);
    }

    private Saml2CredentialBundle loadKeyStoreCredential(
            String keystoreLocation,
            String storeType,
            char[] storePassword,
            String alias,
            char[] keyPassword,
            Saml2X509Credential.Saml2X509CredentialType type) {
        if (!StringUtils.hasText(alias)) {
            throw new Saml2CredentialException("Keystore alias must not be blank");
        }
        KeyStore keyStore = loadKeyStore(keystoreLocation, storeType, storePassword);
        char[] effectiveKeyPass = keyPassword != null
                ? keyPassword.clone()
                : (storePassword != null ? storePassword.clone() : new char[0]);
        try {
            Key key = keyStore.getKey(alias, effectiveKeyPass);
            if (!(key instanceof PrivateKey privateKey)) {
                throw new Saml2CredentialException("No private key found in keystore for alias '" + alias + "'");
            }
            validateKeyStrength(privateKey);
            Certificate[] rawChain = keyStore.getCertificateChain(alias);
            List<X509Certificate> chain = new ArrayList<>();
            if (rawChain != null && rawChain.length > 0) {
                for (Certificate cert : rawChain) {
                    if (cert instanceof X509Certificate x509) {
                        chain.add(x509);
                    }
                }
            } else {
                Certificate single = keyStore.getCertificate(alias);
                if (single instanceof X509Certificate x509) {
                    chain.add(x509);
                }
            }
            if (chain.isEmpty()) {
                throw new Saml2CredentialException("No X.509 certificate found in keystore for alias '" + alias + "'");
            }
            if (verifyKeyPairMatch) {
                verifyKeyMatchesCertificate(privateKey, chain.get(0));
            }
            return new Saml2CredentialBundle(new Saml2X509Credential(privateKey, chain.get(0), type), chain);
        } catch (Saml2CredentialException ex) {
            throw ex;
        } catch (Exception ex) {
            throw new Saml2CredentialException("Failed to extract credential for keystore alias '" + alias + "'", ex);
        } finally {
            Arrays.fill(effectiveKeyPass, '\0');
        }
    }

    private byte[] readResourceBytes(String safeLocation, String label) {
        Resource resource = resourceLoader.getResource(safeLocation);
        try (InputStream in = resource.getInputStream()) {
            ByteArrayOutputStream buffer = new ByteArrayOutputStream();
            byte[] chunk = new byte[4096];
            int total = 0;
            int read;
            try {
                while ((read = in.read(chunk)) != -1) {
                    total += read;
                    if (total > MAX_PRIVATE_KEY_BYTES) {
                        throw new Saml2CredentialException(
                                "Credential " + label + " resource exceeds maximum allowed size (" + MAX_PRIVATE_KEY_BYTES + " bytes): " + safeLocation);
                    }
                    buffer.write(chunk, 0, read);
                }
            } finally {
                Arrays.fill(chunk, (byte) 0);
            }
            byte[] bytes = buffer.toByteArray();
            if (bytes.length == 0) {
                throw new Saml2CredentialException("Empty " + label + " resource at location: " + safeLocation);
            }
            return bytes;
        } catch (Saml2CredentialException ex) {
            throw ex;
        } catch (IOException ex) {
            throw new Saml2CredentialException("Failed to read " + label + " resource from location: " + safeLocation, ex);
        }
    }

    private PrivateKey parsePrivateKeyBytes(byte[] rawBytes, char[] passphrase) {
        // DER PKCS#8 keys always begin with ASN.1 SEQUENCE tag 0x30. Try DER first for binary
        // 0x30 inputs so an optional UTF8 attribute containing "-----BEGIN " never prevents DER decoding.
        if (rawBytes.length > 0 && rawBytes[0] == 0x30) {
            try {
                return parseDerPrivateKey(rawBytes);
            } catch (Saml2CredentialException derEx) {
                if (isTextualPemContent(rawBytes)) {
                    return parsePemPrivateKey(rawBytes, passphrase);
                }
                throw derEx;
            }
        }
        if (isTextualPemContent(rawBytes)) {
            return parsePemPrivateKey(rawBytes, passphrase);
        }
        return parseDerPrivateKey(rawBytes);
    }

    private boolean isTextualPemContent(byte[] bytes) {
        // Reject binary inputs containing NUL or non-whitespace control bytes before checking for PEM headers.
        for (byte b : bytes) {
            int unsigned = b & 0xFF;
            if (unsigned == 0 || (unsigned < 0x20 && unsigned != '\r' && unsigned != '\n' && unsigned != '\t')) {
                return false;
            }
        }
        // bytes is already bounded by MAX_PRIVATE_KEY_BYTES (1 MiB); scan full content so
        // openssl pkcs12 Bag Attributes preceding the PEM header are detected cleanly.
        return new String(bytes, StandardCharsets.US_ASCII).contains("-----BEGIN ");
    }

    private PrivateKey parsePemPrivateKey(byte[] pemBytes, char[] passphrase) {
        // Use the default JDK JCA provider so EC keys have standard algorithm name "EC" (compatible with SunEC/OpenSAML)
        JcaPEMKeyConverter converter = new JcaPEMKeyConverter();
        try (PEMParser parser = new PEMParser(
                new InputStreamReader(new ByteArrayInputStream(pemBytes), StandardCharsets.US_ASCII))) {
            Object object;
            String lastSkippedType = null;
            while ((object = parser.readObject()) != null) {
                if (object instanceof PrivateKeyInfo keyInfo) {
                    return converter.getPrivateKey(keyInfo);
                }
                if (object instanceof PKCS8EncryptedPrivateKeyInfo encryptedInfo) {
                    requirePassphrase(passphrase);
                    InputDecryptorProvider decryptor = new JceOpenSSLPKCS8DecryptorProviderBuilder()
                            .setProvider(BC_PROVIDER)
                            .build(passphrase);
                    return converter.getPrivateKey(encryptedInfo.decryptPrivateKeyInfo(decryptor));
                }
                if (object instanceof PEMKeyPair keyPair) {
                    return converter.getPrivateKey(keyPair.getPrivateKeyInfo());
                }
                if (object instanceof PEMEncryptedKeyPair encryptedKeyPair) {
                    requirePassphrase(passphrase);
                    var decryptor = new JcePEMDecryptorProviderBuilder()
                            .setProvider(BC_PROVIDER)
                            .build(passphrase);
                    return converter.getPrivateKey(encryptedKeyPair.decryptKeyPair(decryptor).getPrivateKeyInfo());
                }
                // Skip non-key PEM blocks such as EC PARAMETERS (ASN1ObjectIdentifier / X9ECParameters)
                // or accompanying certificates before the private key block.
                lastSkippedType = object.getClass().getSimpleName();
            }
            if (lastSkippedType != null) {
                throw new Saml2CredentialException("Unsupported PEM object type: " + lastSkippedType);
            }
            throw new Saml2CredentialException("No PEM private key object found");
        } catch (Saml2CredentialException ex) {
            throw ex;
        } catch (Exception ex) {
            throw new Saml2CredentialException("Failed to parse PEM private key (check format and passphrase)", ex);
        }
    }

    private PrivateKey parseDerPrivateKey(byte[] derBytes) {
        PKCS8EncodedKeySpec spec = new PKCS8EncodedKeySpec(derBytes);
        for (String algorithm : List.of("RSA", "EC")) {
            try {
                return KeyFactory.getInstance(algorithm).generatePrivate(spec);
            } catch (Exception ignored) {
                // Try next key algorithm
            }
        }
        throw new Saml2CredentialException("Failed to parse DER PKCS#8 private key as RSA or EC");
    }

    private void requirePassphrase(char[] passphrase) {
        if (passphrase == null || passphrase.length == 0) {
            throw new Saml2CredentialException("Passphrase is required to decrypt an encrypted private key");
        }
    }

    private void validateKeyStrength(PrivateKey privateKey) {
        if (privateKey instanceof RSAPrivateKey rsaKey) {
            int bits = rsaKey.getModulus().bitLength();
            if (bits < minRsaKeyBits) {
                throw new Saml2CredentialException(
                        "RSA private key size (" + bits + " bits) is below configured minimum (" + minRsaKeyBits + " bits)");
            }
        } else if (privateKey instanceof ECPrivateKey ecKey) {
            int bits = ecKey.getParams().getOrder().bitLength();
            if (bits < minEcKeyBits) {
                throw new Saml2CredentialException(
                        "EC private key size (" + bits + " bits) is below configured minimum (" + minEcKeyBits + " bits)");
            }
        } else {
            throw new Saml2CredentialException(
                    "Unsupported private key algorithm '" + privateKey.getAlgorithm() + "': only RSA and EC private keys are supported");
        }
    }

    private void verifyKeyMatchesCertificate(PrivateKey privateKey, X509Certificate certificate) {
        PublicKey publicKey = certificate.getPublicKey();
        if (privateKey instanceof RSAPrivateCrtKey rsaPriv && publicKey instanceof RSAPublicKey rsaPub) {
            if (!rsaPriv.getModulus().equals(rsaPub.getModulus())
                    || !rsaPriv.getPublicExponent().equals(rsaPub.getPublicExponent())) {
                throw new Saml2CredentialException(
                        "Private key does not match the public key in certificate '" + certificate.getSubjectX500Principal().getName() + "'");
            }
            return;
        }
        String sigAlg;
        if (privateKey instanceof RSAPrivateKey) {
            sigAlg = "SHA256withRSA";
        } else if (privateKey instanceof ECPrivateKey) {
            sigAlg = "SHA256withECDSA";
        } else {
            throw new Saml2CredentialException(
                    "Unsupported private key algorithm '" + privateKey.getAlgorithm() + "' for certificate keypair verification");
        }
        try {
            byte[] challenge = "spring-boot-security-saml-keypair-check".getBytes(StandardCharsets.UTF_8);
            Signature signer = Signature.getInstance(sigAlg);
            signer.initSign(privateKey);
            signer.update(challenge);
            byte[] signature = signer.sign();

            Signature verifier = Signature.getInstance(sigAlg);
            verifier.initVerify(publicKey);
            verifier.update(challenge);
            if (!verifier.verify(signature)) {
                throw new Saml2CredentialException(
                        "Private key does not match the public key in certificate '" + certificate.getSubjectX500Principal().getName() + "'");
            }
        } catch (Saml2CredentialException ex) {
            throw ex;
        } catch (Exception ex) {
            throw new Saml2CredentialException(
                    "Private key does not match the public key in certificate '" + certificate.getSubjectX500Principal().getName() + "'", ex);
        }
    }

    private static Provider resolveBouncyCastleProvider() {
        Provider existing = Security.getProvider(BouncyCastleProvider.PROVIDER_NAME);
        return existing != null ? existing : new BouncyCastleProvider();
    }
}
