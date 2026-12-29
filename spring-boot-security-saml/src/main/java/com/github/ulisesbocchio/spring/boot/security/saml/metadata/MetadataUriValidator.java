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
            if (uri.getRawUserInfo() != null) {
                throw new IllegalArgumentException("Metadata HTTP(S) URI must not contain userinfo credentials");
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
        while (normalized.endsWith(".")) {
            normalized = normalized.substring(0, normalized.length() - 1);
        }
        if ("metadata.google.internal".equals(normalized) || "metadata".equals(normalized)) {
            return true;
        }
        // Reject hex/octal obfuscated numeric IP literals (e.g. 0xa9fea9fe, 0251.0376.0251.0376)
        if (isObfuscatedNumericIp(normalized)) {
            return true;
        }
        if (isIpLiteral(normalized)) {
            try {
                InetAddress address = InetAddress.getByName(normalized);
                return isBlockedAddress(address);
            } catch (Exception ignored) {
                return true;
            }
        }
        // For DNS hostnames, check any locally resolvable addresses to catch DNS aliases pointing
        // to cloud-metadata or link-local endpoints without failing offline/unresolvable test hosts.
        try {
            for (InetAddress address : InetAddress.getAllByName(normalized)) {
                if (isBlockedAddress(address)) {
                    return true;
                }
            }
        } catch (Exception ignored) {
            // Hostname is not currently resolvable in this environment; allow syntactic validation to pass.
        }
        return false;
    }

    private static boolean isBlockedAddress(InetAddress address) {
        if (address.isLinkLocalAddress() || address.isAnyLocalAddress() || address.isMulticastAddress()) {
            return true;
        }
        // AWS EC2 IPv6 Instance Metadata Service (IMDSv2): fd00:ec2::254
        byte[] bytes = address.getAddress();
        return bytes.length == 16
                && bytes[0] == (byte) 0xfd
                && bytes[1] == 0x00
                && bytes[2] == 0x0e
                && bytes[3] == (byte) 0xc2
                && bytes[4] == 0 && bytes[5] == 0 && bytes[6] == 0 && bytes[7] == 0
                && bytes[8] == 0 && bytes[9] == 0 && bytes[10] == 0 && bytes[11] == 0
                && bytes[12] == 0 && bytes[13] == 0 && bytes[14] == 0x02 && bytes[15] == 0x54;
    }

    private static boolean isObfuscatedNumericIp(String host) {
        if (host.startsWith("0x")) {
            return true;
        }
        if (host.indexOf('.') >= 0) {
            String[] parts = host.split("\\.");
            boolean allNumericLike = true;
            boolean hasOctalOrHex = false;
            for (String part : parts) {
                if (part.isEmpty()) {
                    return false;
                }
                if (part.startsWith("0x")) {
                    hasOctalOrHex = true;
                    continue;
                }
                for (int i = 0; i < part.length(); i++) {
                    if (part.charAt(i) < '0' || part.charAt(i) > '9') {
                        allNumericLike = false;
                        break;
                    }
                }
                if (!allNumericLike) {
                    break;
                }
                if (part.length() > 1 && part.startsWith("0")) {
                    hasOctalOrHex = true;
                }
            }
            return allNumericLike && hasOctalOrHex;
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
