package com.github.ulisesbocchio.spring.boot.security.saml.authn;

import org.springframework.security.saml2.provider.service.web.authentication.OpenSaml5AuthenticationRequestResolver;

/**
 * Callback interface for customizing outgoing OpenSAML 5 {@code AuthnRequest} objects before
 * signing and serialization.
 * <p>
 * Register one or more {@code Saml2AuthnRequestCustomizer} beans (optionally ordered with
 * {@link org.springframework.core.annotation.Order}) to customize {@code saml2:Issuer},
 * {@code ForceAuthn}, {@code IsPassive}, {@code NameIDPolicy}, {@code RequestedAuthnContext}, or
 * custom SAML extensions.
 *
 * @author Ulises Bocchio
 */
@FunctionalInterface
public interface Saml2AuthnRequestCustomizer {

    /**
     * Customize the outgoing SAML 2.0 {@code AuthnRequest}.
     *
     * @param context the OpenSAML 5 request context containing the HTTP request, registration, and AuthnRequest
     */
    void customize(OpenSaml5AuthenticationRequestResolver.AuthnRequestContext context);
}
