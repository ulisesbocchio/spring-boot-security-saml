package com.github.ulisesbocchio.spring.boot.security.saml.user;

import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.util.StringUtils;

import java.util.Collection;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * Default {@link Saml2UserDetailsMapper} supporting an optional custom username attribute and an
 * optional {@link UserDetailsService} bridge to merge local application roles and account-status
 * flags with SAML assertion claims.
 *
 * @author Ulises Bocchio
 */
public class DefaultSaml2UserDetailsMapper implements Saml2UserDetailsMapper {

    private final String usernameAttribute;
    private final UserDetailsService userDetailsService;

    public DefaultSaml2UserDetailsMapper(String usernameAttribute, UserDetailsService userDetailsService) {
        this.usernameAttribute = usernameAttribute;
        this.userDetailsService = userDetailsService;
    }

    @Override
    public Saml2UserDetails mapUser(
            String registrationId,
            String nameId,
            Map<String, List<Object>> attributes,
            List<String> sessionIndexes,
            Collection<? extends GrantedAuthority> extractedAuthorities) {

        String username = resolveUsername(nameId, attributes);
        if (userDetailsService == null) {
            return new Saml2UserDetails(
                    username, nameId, registrationId, attributes, sessionIndexes, extractedAuthorities,
                    true, true, true, true);
        }

        UserDetails localUser = userDetailsService.loadUserByUsername(username);
        Set<GrantedAuthority> merged = new LinkedHashSet<>();
        if (extractedAuthorities != null) {
            merged.addAll(extractedAuthorities);
        }
        if (localUser.getAuthorities() != null) {
            merged.addAll(localUser.getAuthorities());
        }
        return new Saml2UserDetails(
                localUser.getUsername(),
                nameId,
                registrationId,
                attributes,
                sessionIndexes,
                merged,
                localUser.isAccountNonExpired(),
                localUser.isAccountNonLocked(),
                localUser.isCredentialsNonExpired(),
                localUser.isEnabled()
        );
    }

    private String resolveUsername(String nameId, Map<String, List<Object>> attributes) {
        if (StringUtils.hasText(usernameAttribute) && attributes != null) {
            List<Object> values = attributes.get(usernameAttribute);
            if (values != null && !values.isEmpty() && values.get(0) != null) {
                String candidate = values.get(0).toString().trim();
                if (StringUtils.hasText(candidate)) {
                    return candidate;
                }
            }
        }
        return nameId;
    }
}
