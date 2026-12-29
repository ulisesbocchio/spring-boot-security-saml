package com.github.ulisesbocchio.spring.boot.security.saml.discovery;

import java.util.Objects;

/**
 * Immutable summary of a registered SAML 2.0 Identity Provider (Asserting Party) for rendering
 * IdP discovery / selection pages.
 *
 * @param registrationId Spring Security relying party registration identifier
 * @param entityId       IdP entity ID
 * @param displayName    human-friendly display label
 * @param loginUrl       SP-initiated SSO initiation URL for this IdP
 * @param metadataUrl    SP metadata download URL for this registration
 * @author Ulises Bocchio
 */
public record IdentityProviderSummary(
        String registrationId,
        String entityId,
        String displayName,
        String loginUrl,
        String metadataUrl) {

    public IdentityProviderSummary {
        Objects.requireNonNull(registrationId, "registrationId must not be null");
        Objects.requireNonNull(displayName, "displayName must not be null");
        Objects.requireNonNull(loginUrl, "loginUrl must not be null");
        Objects.requireNonNull(metadataUrl, "metadataUrl must not be null");
    }
}
