package com.github.ulisesbocchio.spring.boot.security.saml.credential;

/**
 * Unchecked exception thrown when SAML 2.0 cryptographic credentials (private keys, certificates,
 * or keystores) cannot be safely loaded or fail validation.
 *
 * @author Ulises Bocchio
 */
public class Saml2CredentialException extends RuntimeException {

    public Saml2CredentialException(String message) {
        super(message);
    }

    public Saml2CredentialException(String message, Throwable cause) {
        super(message, cause);
    }
}
