package com.github.ulisesbocchio.spring.boot.security.saml.web;

import org.springframework.util.StringUtils;

import java.net.URI;
import java.util.Collection;
import java.util.Locale;
import java.util.Set;
import java.util.stream.Collectors;

/**
 * Validates configured post-login, failure, discovery, and logout redirect URLs against
 * open-redirect vulnerabilities and CRLF/header-injection attacks.
 *
 * @author Ulises Bocchio
 */
public final class RedirectUrlValidator {

    private RedirectUrlValidator() {
    }

    /**
     * Validate a redirect URL.
     * <ul>
     *     <li>Relative application paths must begin with a single {@code '/'} (protocol-relative
     *     {@code "//evil.example"} and backslash-escaped {@code "/\\evil.example"} are rejected).</li>
     *     <li>Absolute {@code https://} URLs are permitted only when their host is explicitly listed
     *     in {@code allowedHosts}.</li>
     * </ul>
     *
     * @param url          redirect URL to validate (must be non-blank)
     * @param propertyName configuration property name for diagnostic error messages
     * @param allowedHosts optional allowlist of permitted absolute HTTPS hostnames
     * @return trimmed, validated URL
     * @throws IllegalArgumentException if the URL is unsafe or malformed
     */
    public static String validate(String url, String propertyName, Collection<String> allowedHosts) {
        if (!StringUtils.hasText(url)) {
            throw new IllegalArgumentException(propertyName + " must not be blank");
        }
        String trimmed = url.trim();
        for (int i = 0; i < trimmed.length(); i++) {
            char ch = trimmed.charAt(i);
            if (Character.isISOControl(ch)) {
                throw new IllegalArgumentException(propertyName + " contains illegal control characters");
            }
        }
        if (trimmed.startsWith("/")) {
            if (trimmed.startsWith("//") || trimmed.startsWith("/\\")) {
                throw new IllegalArgumentException(
                        propertyName + " must not be a protocol-relative or backslash-prefixed URL");
            }
            return trimmed;
        }

        URI uri;
        try {
            uri = URI.create(trimmed);
        } catch (IllegalArgumentException ex) {
            throw new IllegalArgumentException(propertyName + " is not a valid URL", ex);
        }
        String scheme = uri.getScheme();
        if (!"https".equalsIgnoreCase(scheme)) {
            throw new IllegalArgumentException(
                    propertyName + " must be a relative path starting with '/' or an allowlisted https:// URL");
        }
        String host = uri.getHost();
        if (!StringUtils.hasText(host)) {
            throw new IllegalArgumentException(propertyName + " absolute URL must contain a host");
        }
        Set<String> normalizedAllowed = allowedHosts == null
                ? Set.of()
                : allowedHosts.stream()
                .filter(StringUtils::hasText)
                .map(h -> h.trim().toLowerCase(Locale.ROOT))
                .collect(Collectors.toUnmodifiableSet());
        if (!normalizedAllowed.contains(host.toLowerCase(Locale.ROOT))) {
            throw new IllegalArgumentException(
                    propertyName + " targets host '" + host + "' which is not in saml.sso.proxy.allowed-redirect-hosts");
        }
        return trimmed;
    }
}
