package com.github.ulisesbocchio.spring.boot.security.saml.user;

import com.github.ulisesbocchio.spring.boot.security.saml.properties.SamlSsoProperties;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.util.StringUtils;

import java.util.Collection;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.stream.Collectors;

/**
 * Property-driven {@link Saml2AuthoritiesExtractor} that maps configured SAML assertion attributes
 * (such as {@code groups} or {@code roles}) into normalized {@link SimpleGrantedAuthority} entries,
 * with optional prefixing, uppercasing, allowlisting, and default authorities.
 *
 * @author Ulises Bocchio
 */
public class DefaultSaml2AuthoritiesExtractor implements Saml2AuthoritiesExtractor {

    private final List<String> authorityAttributes;
    private final String authorityPrefix;
    private final boolean uppercaseAuthorities;
    private final List<String> defaultAuthorities;
    private final boolean includeDefaultAuthorities;
    private final boolean allowlistConfigured;
    private final Set<String> allowedAuthorities;

    public DefaultSaml2AuthoritiesExtractor(SamlSsoProperties.UserProperties properties) {
        Objects.requireNonNull(properties, "user properties must not be null");
        this.authorityAttributes = properties.getAuthorityAttributes() == null
                ? List.of()
                : List.copyOf(properties.getAuthorityAttributes());
        this.authorityPrefix = properties.getAuthorityPrefix() == null ? "" : properties.getAuthorityPrefix();
        this.uppercaseAuthorities = properties.isUppercaseAuthorities();
        this.defaultAuthorities = properties.getDefaultAuthorities() == null
                ? List.of()
                : List.copyOf(properties.getDefaultAuthorities());
        this.includeDefaultAuthorities = properties.isIncludeDefaultAuthorities();
        List<String> rawAllowed = properties.getAllowedAuthorities();
        this.allowlistConfigured = rawAllowed != null && !rawAllowed.isEmpty();
        this.allowedAuthorities = rawAllowed == null
                ? Set.of()
                : rawAllowed.stream()
                .filter(StringUtils::hasText)
                .map(this::normalizeAuthority)
                .collect(Collectors.toUnmodifiableSet());
    }

    @Override
    public Collection<? extends GrantedAuthority> extractAuthorities(
            String registrationId,
            String nameId,
            Map<String, List<Object>> attributes) {
        Set<GrantedAuthority> granted = new LinkedHashSet<>();

        if (attributes != null && !authorityAttributes.isEmpty()) {
            for (String attrName : authorityAttributes) {
                if (!StringUtils.hasText(attrName)) {
                    continue;
                }
                List<Object> values = attributes.get(attrName);
                if (values == null) {
                    continue;
                }
                for (Object rawValue : values) {
                    if (rawValue == null) {
                        continue;
                    }
                    String text = rawValue.toString().trim();
                    if (!StringUtils.hasText(text)) {
                        continue;
                    }
                    String normalized = normalizeAuthority(text);
                    if (!allowlistConfigured || allowedAuthorities.contains(normalized)) {
                        granted.add(new SimpleGrantedAuthority(normalized));
                    }
                }
            }
        }

        if (includeDefaultAuthorities || granted.isEmpty()) {
            for (String defaultAuth : defaultAuthorities) {
                if (StringUtils.hasText(defaultAuth)) {
                    granted.add(new SimpleGrantedAuthority(defaultAuth.trim()));
                }
            }
        }

        return List.copyOf(granted);
    }

    private String normalizeAuthority(String value) {
        String trimmed = value.trim();
        String cased = uppercaseAuthorities ? trimmed.toUpperCase(Locale.ROOT) : trimmed;
        if (authorityPrefix.isEmpty()) {
            return cased;
        }
        String effectivePrefix = uppercaseAuthorities ? authorityPrefix.toUpperCase(Locale.ROOT) : authorityPrefix;
        if (cased.startsWith(effectivePrefix)) {
            return cased;
        }
        return effectivePrefix + cased;
    }
}
