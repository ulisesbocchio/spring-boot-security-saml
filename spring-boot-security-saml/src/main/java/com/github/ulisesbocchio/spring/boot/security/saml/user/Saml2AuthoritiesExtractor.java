package com.github.ulisesbocchio.spring.boot.security.saml.user;

import org.springframework.security.core.GrantedAuthority;

import java.util.Collection;
import java.util.List;
import java.util.Map;

/**
 * Strategy interface for deriving Spring Security {@link GrantedAuthority} instances from a
 * validated SAML 2.0 assertion.
 *
 * @author Ulises Bocchio
 */
@FunctionalInterface
public interface Saml2AuthoritiesExtractor {

    /**
     * Extract granted authorities from SAML assertion metadata and attributes.
     *
     * @param registrationId relying party registration identifier
     * @param nameId         SAML assertion NameID
     * @param attributes     unmodifiable SAML assertion attributes
     * @return granted authorities for the authenticated user
     */
    Collection<? extends GrantedAuthority> extractAuthorities(
            String registrationId,
            String nameId,
            Map<String, List<Object>> attributes);
}
