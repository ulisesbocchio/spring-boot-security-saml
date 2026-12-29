package com.github.ulisesbocchio.spring.boot.security.saml.credential;

import org.springframework.security.saml2.core.Saml2X509Credential;

import java.security.cert.X509Certificate;
import java.util.List;
import java.util.Objects;

/**
 * Immutable bundle pairing a Spring Security {@link Saml2X509Credential} with its leaf
 * {@link X509Certificate} and full certificate chain (useful when intermediate CA certificates
 * must be published or inspected alongside the SAML credential).
 *
 * @param credential       the Spring Security SAML 2.0 credential
 * @param certificateChain immutable certificate chain starting with the leaf certificate
 * @author Ulises Bocchio
 */
public record Saml2CredentialBundle(
        Saml2X509Credential credential,
        List<X509Certificate> certificateChain) {

    public Saml2CredentialBundle {
        Objects.requireNonNull(credential, "credential must not be null");
        Objects.requireNonNull(certificateChain, "certificateChain must not be null");
        if (certificateChain.isEmpty()) {
            throw new IllegalArgumentException("certificateChain must not be empty");
        }
        certificateChain = List.copyOf(certificateChain);
    }

    /**
     * Return the leaf (end-entity) certificate at index 0 of {@link #certificateChain()}.
     */
    public X509Certificate leafCertificate() {
        return certificateChain.get(0);
    }
}
