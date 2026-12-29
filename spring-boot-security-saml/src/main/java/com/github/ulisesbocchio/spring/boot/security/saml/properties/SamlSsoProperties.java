package com.github.ulisesbocchio.spring.boot.security.saml.properties;

import lombok.Data;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.boot.context.properties.NestedConfigurationProperty;

import java.util.ArrayList;
import java.util.List;

/**
 * Configuration properties for Spring Boot Security SAML 2.0 Service Provider.
 * <p>
 * Complements Spring Boot's standard {@code spring.security.saml2.relyingparty.*} properties
 * with opinionated login, logout, metadata, and endpoint defaults.
 *
 * @author Ulises Bocchio
 */
@Data
@ConfigurationProperties(prefix = "saml.sso")
public class SamlSsoProperties {

    /**
     * Master switch to enable or disable {@code spring-boot-security-saml} auto-configuration.
     */
    private boolean enabled = true;

    /**
     * Whether to register the default SAML 2.0 {@code SecurityFilterChain} bean when the application
     * does not define its own {@code SecurityFilterChain}.
     */
    private boolean securityFilterChainEnabled = true;

    /**
     * Default redirect URL after successful SAML 2.0 authentication when no saved request exists
     * (or always when {@link #alwaysUseDefaultSuccessUrl} is {@code true}).
     */
    private String defaultSuccessUrl = "/";

    /**
     * Whether to always redirect to {@link #defaultSuccessUrl} after authentication, ignoring any
     * saved request.
     */
    private boolean alwaysUseDefaultSuccessUrl = false;

    /**
     * Redirect URL used when SAML 2.0 authentication fails. When {@code null} or blank, Spring
     * Security's default failure handling is used.
     */
    private String defaultFailureUrl;

    /**
     * Redirect URL after logout completes.
     */
    private String logoutSuccessUrl = "/";

    /**
     * Whether to expose Spring Security's SAML 2.0 Service Provider metadata endpoint
     * ({@code /saml2/service-provider-metadata/{registrationId}}) via {@code http.saml2Metadata(...)}.
     */
    private boolean metadataEnabled = true;

    /**
     * Whether to enable SAML 2.0 Single Logout via {@code http.saml2Logout(...)}.
     */
    private boolean singleLogoutEnabled = true;

    /**
     * Request path patterns permitted without authentication on the default SAML 2.0
     * {@code SecurityFilterChain}.
     */
    private List<String> permitAllPaths = new ArrayList<>(List.of("/", "/error"));

    /**
     * Cryptographic credential loading and key-strength validation settings.
     */
    @NestedConfigurationProperty
    private CredentialsProperties credentials = new CredentialsProperties();

    /**
     * SAML 2.0 user principal, attribute-to-authority mapping, and {@code UserDetailsService}
     * integration settings.
     */
    @NestedConfigurationProperty
    private UserProperties user = new UserProperties();

    @Data
    public static class CredentialsProperties {

        /**
         * Minimum allowed RSA private key size in bits when loading keys via {@code Saml2CredentialLoader}.
         */
        private int minRsaKeyBits = 2048;

        /**
         * Minimum allowed EC private key size in bits when loading keys via {@code Saml2CredentialLoader}.
         */
        private int minEcKeyBits = 256;

        /**
         * Whether to verify that a loaded private key matches the public key in the leaf X.509 certificate.
         */
        private boolean verifyKeyPairMatch = true;
    }

    @Data
    public static class UserProperties {

        /**
         * Whether to wire the library's {@code Saml2ResponseAuthenticationConverter} into
         * {@code OpenSaml5AuthenticationProvider} so SAML logins produce {@code Saml2UserDetails}
         * with mapped authorities.
         */
        private boolean mapResponseAuthentication = true;

        /**
         * Optional SAML assertion attribute name to use as the principal's username instead of the
         * assertion's {@code NameID}. Falls back to {@code NameID} when blank or absent.
         */
        private String usernameAttribute;

        /**
         * SAML assertion attribute names whose values are mapped to Spring Security
         * {@code GrantedAuthority} entries (for example {@code groups} or {@code roles}).
         */
        private List<String> authorityAttributes = new ArrayList<>();

        /**
         * Prefix prepended to extracted authority values when not already present.
         */
        private String authorityPrefix = "ROLE_";

        /**
         * Whether extracted authority values are converted to uppercase using {@code Locale.ROOT}.
         */
        private boolean uppercaseAuthorities = true;

        /**
         * Default authorities granted to authenticated SAML users (applied always when
         * {@link #includeDefaultAuthorities} is {@code true}, or as fallback when no mapped
         * authorities are extracted).
         */
        private List<String> defaultAuthorities = new ArrayList<>(List.of("ROLE_USER"));

        /**
         * Whether {@link #defaultAuthorities} are always included alongside mapped assertion
         * authorities. When {@code false}, default authorities are used only if no authorities
         * were extracted from assertion attributes.
         */
        private boolean includeDefaultAuthorities = true;

        /**
         * Optional allowlist of normalized authority names (after prefix and casing normalization).
         * When non-empty, only extracted assertion authorities present in this list are granted.
         */
        private List<String> allowedAuthorities = new ArrayList<>();

        /**
         * Whether to bridge to an application-provided Spring Security {@code UserDetailsService}
         * bean (when present) to merge local authorities and enforce local account status checks.
         */
        private boolean useUserDetailsService = false;
    }
}
