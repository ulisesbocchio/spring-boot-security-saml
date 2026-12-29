package com.github.ulisesbocchio.spring.boot.security.saml.credential;

import org.springframework.util.StringUtils;
import org.springframework.web.util.UriUtils;

import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.util.Locale;
import java.util.Set;
import java.util.regex.Pattern;

/**
 * Validates key, certificate, and keystore resource locations before passing them to Spring's
 * {@link org.springframework.core.io.ResourceLoader}, blocking network and remote-authority URI
 * schemes to prevent SSRF or accidental remote private-key fetching.
 *
 * @author Ulises Bocchio
 */
public final class KeyResourceLocations {

    private static final Set<String> ALLOWED_SCHEMES = Set.of("classpath", "classpath*", "file");
    private static final Pattern WINDOWS_DRIVE_PATH = Pattern.compile("^[A-Za-z]:[\\\\/].*");
    private static final Pattern URI_SCHEME_PREFIX = Pattern.compile("^([A-Za-z][A-Za-z0-9+.-]*\\*?):(.*)", Pattern.DOTALL);

    private KeyResourceLocations() {
    }

    /**
     * Validate a resource location intended for cryptographic key/certificate/keystore loading.
     *
     * @param location Spring resource location string
     * @return trimmed, validated location
     * @throws Saml2CredentialException if the location is blank, contains control characters, or
     *                                  uses a disallowed/remote scheme or remote {@code file://} host
     */
    public static String validate(String location) {
        if (!StringUtils.hasText(location)) {
            throw new Saml2CredentialException("Credential resource location must not be blank");
        }
        String trimmed = location.trim();
        for (int i = 0; i < trimmed.length(); i++) {
            char ch = trimmed.charAt(i);
            if (Character.isISOControl(ch)) {
                throw new Saml2CredentialException("Credential resource location contains illegal control characters");
            }
        }
        if (WINDOWS_DRIVE_PATH.matcher(trimmed).matches()) {
            return trimmed;
        }
        var matcher = URI_SCHEME_PREFIX.matcher(trimmed);
        if (!matcher.matches()) {
            return trimmed;
        }
        String scheme = matcher.group(1).toLowerCase(Locale.ROOT);
        if (!ALLOWED_SCHEMES.contains(scheme)) {
            throw new Saml2CredentialException(
                    "Unsupported credential resource scheme '" + scheme + "': only local classpath: and file: resources are allowed");
        }
        if ("file".equals(scheme)) {
            validateFileUri(trimmed);
        }
        return trimmed;
    }

    private static void validateFileUri(String location) {
        // Reject UNC/remote-host authorities such as file://attacker.example/key.pem,
        // file:////attacker/share/key.pem, file:///\\attacker\share, or percent-encoded UNC paths
        // (%5c%5c / %2f%2f) while allowing file:/path, file:///path, and file://localhost/path.
        String decoded;
        try {
            decoded = UriUtils.decode(location, StandardCharsets.UTF_8);
        } catch (IllegalArgumentException ex) {
            throw new Saml2CredentialException("Malformed percent-encoding in file: credential resource location", ex);
        }
        String afterScheme = decoded.substring(5); // strip "file:"
        if (afterScheme.startsWith("\\\\") || afterScheme.startsWith("/\\\\") || afterScheme.startsWith("///\\\\")
                || afterScheme.startsWith("////")) {
            throw new Saml2CredentialException(
                    "UNC / remote-share path is not allowed in file: credential resource location");
        }
        if (location.regionMatches(true, 0, "file://", 0, 7)) {
            try {
                URI uri = URI.create(location);
                String authority = uri.getRawAuthority();
                if (authority != null && !authority.isEmpty() && !"localhost".equalsIgnoreCase(authority)) {
                    throw new Saml2CredentialException(
                            "Remote host authority is not allowed in file: credential resource location");
                }
                String path = uri.getPath();
                if (path != null && (path.startsWith("//") || path.startsWith("/\\\\") || path.startsWith("\\\\"))) {
                    throw new Saml2CredentialException(
                            "UNC / remote-share path is not allowed in file: credential resource location");
                }
            } catch (IllegalArgumentException ex) {
                throw new Saml2CredentialException("Malformed file: credential resource location", ex);
            }
        }
    }
}
