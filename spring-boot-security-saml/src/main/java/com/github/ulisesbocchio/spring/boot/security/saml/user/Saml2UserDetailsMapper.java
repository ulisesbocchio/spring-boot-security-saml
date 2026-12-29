package com.github.ulisesbocchio.spring.boot.security.saml.user;

import org.springframework.security.core.GrantedAuthority;

import java.util.Collection;
import java.util.List;
import java.util.Map;

/**
 * Strategy interface for mapping a validated SAML 2.0 assertion into a {@link Saml2UserDetails}
 * principal.
 *
 * @author Ulises Bocchio
 */
@FunctionalInterface
public interface Saml2UserDetailsMapper {

    /**
     * Build a {@link Saml2UserDetails} instance from the SAML assertion and extracted authorities.
     *
     * @param registrationId       relying party registration identifier
     * @param nameId               SAML assertion NameID
     * @param attributes           unmodifiable SAML assertion attributes
     * @param sessionIndexes       SAML session indexes
     * @param extractedAuthorities authorities produced by {@link Saml2AuthoritiesExtractor}
     * @return mapped {@link Saml2UserDetails}
     */
    Saml2UserDetails mapUser(
            String registrationId,
            String nameId,
            Map<String, List<Object>> attributes,
            List<String> sessionIndexes,
            Collection<? extends GrantedAuthority> extractedAuthorities);
}
