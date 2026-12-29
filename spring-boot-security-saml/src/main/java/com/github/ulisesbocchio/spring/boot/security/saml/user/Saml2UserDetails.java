package com.github.ulisesbocchio.spring.boot.security.saml.user;

import org.springframework.security.core.AuthenticatedPrincipal;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.userdetails.UserDetails;

import java.io.Serial;
import java.io.Serializable;
import java.util.Collection;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;

/**
 * Immutable, serializable SAML 2.0 {@link UserDetails} and {@link AuthenticatedPrincipal}
 * representation preserving multi-valued assertion attributes, session indexes, registration ID,
 * and mapped authorities.
 * <p>
 * {@link #toString()} intentionally omits raw attribute values so PII/claims are not accidentally
 * leaked into application logs.
 *
 * @author Ulises Bocchio
 */
public final class Saml2UserDetails implements UserDetails, AuthenticatedPrincipal, Serializable {

    @Serial
    private static final long serialVersionUID = 1L;

    private final String username;
    private final String nameId;
    private final String registrationId;
    private final Map<String, List<Object>> attributes;
    private final List<String> sessionIndexes;
    private final List<GrantedAuthority> authorities;
    private final boolean accountNonExpired;
    private final boolean accountNonLocked;
    private final boolean credentialsNonExpired;
    private final boolean enabled;

    public Saml2UserDetails(
            String username,
            String registrationId,
            Map<String, List<Object>> attributes,
            List<String> sessionIndexes,
            Collection<? extends GrantedAuthority> authorities) {
        this(username, username, registrationId, attributes, sessionIndexes, authorities, true, true, true, true);
    }

    public Saml2UserDetails(
            String username,
            String registrationId,
            Map<String, List<Object>> attributes,
            List<String> sessionIndexes,
            Collection<? extends GrantedAuthority> authorities,
            boolean accountNonExpired,
            boolean accountNonLocked,
            boolean credentialsNonExpired,
            boolean enabled) {
        this(username, username, registrationId, attributes, sessionIndexes, authorities,
                accountNonExpired, accountNonLocked, credentialsNonExpired, enabled);
    }

    public Saml2UserDetails(
            String username,
            String nameId,
            String registrationId,
            Map<String, List<Object>> attributes,
            List<String> sessionIndexes,
            Collection<? extends GrantedAuthority> authorities,
            boolean accountNonExpired,
            boolean accountNonLocked,
            boolean credentialsNonExpired,
            boolean enabled) {
        this.username = Objects.requireNonNull(username, "username must not be null");
        this.nameId = nameId != null ? nameId : username;
        this.registrationId = registrationId;
        this.attributes = deepCopyAttributes(attributes);
        this.sessionIndexes = sessionIndexes == null ? List.of() : List.copyOf(sessionIndexes);
        this.authorities = authorities == null ? List.of() : List.copyOf(authorities);
        this.accountNonExpired = accountNonExpired;
        this.accountNonLocked = accountNonLocked;
        this.credentialsNonExpired = credentialsNonExpired;
        this.enabled = enabled;
    }

    private static Map<String, List<Object>> deepCopyAttributes(Map<String, List<Object>> raw) {
        if (raw == null || raw.isEmpty()) {
            return Map.of();
        }
        Map<String, List<Object>> copy = new LinkedHashMap<>(raw.size());
        raw.forEach((key, values) -> {
            if (key != null) {
                copy.put(key, values == null ? List.of() : Collections.unmodifiableList(List.copyOf(values)));
            }
        });
        return Collections.unmodifiableMap(copy);
    }

    @Override
    public String getName() {
        return username;
    }

    @Override
    public String getUsername() {
        return username;
    }

    /**
     * Return the raw SAML 2.0 assertion {@code NameID} (preserved separately from {@link #getUsername()}
     * when {@code saml.sso.user.username-attribute} overrides the application username, ensuring
     * SAML 2.0 Single Logout uses the assertion's original {@code NameID}).
     */
    public String getNameId() {
        return nameId;
    }

    @Override
    public String getPassword() {
        return "";
    }

    public String getRegistrationId() {
        return registrationId;
    }

    public Map<String, List<Object>> getAttributes() {
        return attributes;
    }

    public List<Object> getAttribute(String name) {
        if (name == null) {
            return List.of();
        }
        return attributes.getOrDefault(name, List.of());
    }

    public List<String> getAttributeAsStrings(String name) {
        return getAttribute(name).stream()
                .filter(Objects::nonNull)
                .map(Object::toString)
                .toList();
    }

    public Optional<Object> getFirstAttribute(String name) {
        List<Object> values = getAttribute(name);
        return values.isEmpty() ? Optional.empty() : Optional.ofNullable(values.get(0));
    }

    public Optional<String> getFirstAttributeAsString(String name) {
        return getFirstAttribute(name).map(Object::toString);
    }

    public List<String> getSessionIndexes() {
        return sessionIndexes;
    }

    @Override
    public Collection<? extends GrantedAuthority> getAuthorities() {
        return authorities;
    }

    @Override
    public boolean isAccountNonExpired() {
        return accountNonExpired;
    }

    @Override
    public boolean isAccountNonLocked() {
        return accountNonLocked;
    }

    @Override
    public boolean isCredentialsNonExpired() {
        return credentialsNonExpired;
    }

    @Override
    public boolean isEnabled() {
        return enabled;
    }

    @Override
    public boolean equals(Object o) {
        if (this == o) {
            return true;
        }
        if (!(o instanceof Saml2UserDetails that)) {
            return false;
        }
        // Stable identity fields only so Spring Security's SessionRegistryImpl links concurrent
        // sessions for the same user across logins with different assertion sessionIndexes.
        return Objects.equals(username, that.username)
                && Objects.equals(registrationId, that.registrationId);
    }

    @Override
    public int hashCode() {
        return Objects.hash(username, registrationId);
    }

    @Override
    public String toString() {
        return "Saml2UserDetails{"
                + "username='" + username + '\''
                + ", registrationId='" + registrationId + '\''
                + ", authorities=" + authorities
                + ", attributeCount=" + attributes.size()
                + '}';
    }
}
