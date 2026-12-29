package com.github.ulisesbocchio.spring.boot.security.saml.metadata;

import com.github.ulisesbocchio.spring.boot.security.saml.credential.KeyResourceLocations;
import org.springframework.util.StringUtils;

import java.net.InetAddress;
import java.net.URI;
import java.util.Locale;

/**
 * Validates SAML 2.0 metadata resource URIs against SSRF and insecure transport misconfiguration.
 * <p>
 * Permits {@code https:}, {@code classpath:}, and local {@code file:} URIs by default. Rejects
 * plain {@code http:} unless {@code allowInsecureHttp} is explicitly enabled, and blocks
 * cloud-metadata / link-local addresses ({@code 169.254.0.0/16}, {@code fe80::/10}) on remote
 * HTTP(S) URIs.
 *
 * @author Ulises Bocchio
 */
public final class MetadataUriValidator {

    private MetadataUriValidator() {
    }

    /**
     * Validate a SAML metadata URI using strict production defaults (HTTPS or local resources only).
     */
    public static String validate(String metadataUri) {
        return validate(metadataUri, false);
    }

    /**
     * Validate a SAML metadata URI.
     *
     * @param metadataUri       URI or Spring resource location
     * @param allowInsecureHttp whether plain {@code http://} is permitted (intended for local testing only)
     * @return trimmed, validated URI string
     * @throws IllegalArgumentException if the URI is blank, malformed, uses a disallowed scheme, or targets a blocked address
     */
    public static String validate(String metadataUri, boolean allowInsecureHttp) {
        if (!StringUtils.hasText(metadataUri)) {
            throw new IllegalArgumentException("Metadata URI must not be blank");
        }
        String trimmed = metadataUri.trim();
        for (int i = 0; i < trimmed.length(); i++) {
            if (Character.isISOControl(trimmed.charAt(i))) {
                throw new IllegalArgumentException("Metadata URI contains illegal control characters");
            }
        }
        String lower = trimmed.toLowerCase(Locale.ROOT);
        if (lower.startsWith("https://") || lower.startsWith("http://")) {
            if (lower.startsWith("http://") && !allowInsecureHttp) {
                throw new IllegalArgumentException(
                        "Plain HTTP metadata URI is rejected by default; use HTTPS or explicitly opt in via saml.sso.metadata.allow-insecure-http=true");
            }
            URI uri;
            try {
                uri = URI.create(trimmed);
            } catch (IllegalArgumentException ex) {
                throw new IllegalArgumentException("Malformed metadata URI", ex);
            }
            String host = uri.getHost();
            if (!StringUtils.hasText(host)) {
                throw new IllegalArgumentException("Metadata HTTP(S) URI must specify a valid host");
            }
            if (isBlockedLinkLocalOrMetadataHost(host)) {
                throw new IllegalArgumentException(
                        "Metadata URI host '" + host + "' is blocked (link-local / cloud metadata address)");
            }
            return trimmed;
        }
        try {
            return KeyResourceLocations.validate(trimmed);
        } catch (RuntimeException ex) {
            throw new IllegalArgumentException(ex.getMessage(), ex);
        }
    }

    private static boolean isBlockedLinkLocalOrMetadataHost(String host) {
        String normalized = host.toLowerCase(Locale.ROOT);
        if (normalized.startsWith("[") && normalized.endsWith("]")) {
            normalized = normalized.substring(1, normalized.length() - 1);
        }
        if ("metadata.google.internal".equals(normalized) || "metadata".equals(normalized)) {
            return true;
        }
        // Only inspect numeric IP literals directly so validation never blocks on DNS lookups
        if (isIpLiteral(normalized)) {
            try {
                InetAddress address = InetAddress.getByName(normalized);
                return address.isLinkLocalAddress() || address.isAnyLocalAddress() || address.isMulticastAddress();
            } catch (Exception ignored) {
                return true;
            }
        }
        return false;
    }

    private static boolean isIpLiteral(String host) {
        if (host.contains(":")) {
            return true;
        }
        for (int i = 0; i < host.length(); i++) {
            char ch = host.charAt(i);
            if (!((ch >= '0' && ch <= '9') || ch == '.')) {
                return false;
            }
        }
        return !host.isEmpty();
    }
}
