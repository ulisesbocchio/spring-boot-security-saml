package com.github.ulisesbocchio.spring.boot.security.saml.properties;

import lombok.Data;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.boot.context.properties.NestedConfigurationProperty;

import java.time.Duration;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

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
     * Whether the default SAML 2.0 {@code SecurityFilterChain} appends
     * {@code anyRequest().authenticated()} after {@code SamlServiceProviderCustomizer} beans run.
     * Set to {@code false} when defining your own {@code anyRequest()} authorization rule (such as
     * selective route protection with {@code anyRequest().permitAll()}) inside a
     * {@code SamlServiceProviderCustomizer}.
     */
    private boolean authorizeAnyRequestAuthenticated = true;

    /**
     * Outgoing SAML 2.0 {@code AuthnRequest} customization settings (for example custom
     * {@code saml2:Issuer}, {@code ForceAuthn}, or {@code IsPassive}).
     */
    @NestedConfigurationProperty
    private AuthnRequestProperties authnRequest = new AuthnRequestProperties();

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

    /**
     * Multi-IdP discovery and login-selection page configuration.
     */
    @NestedConfigurationProperty
    private DiscoveryProperties discovery = new DiscoveryProperties();

    /**
     * Dynamic IdP metadata refresh and transport security settings.
     */
    @NestedConfigurationProperty
    private MetadataProperties metadata = new MetadataProperties();

    /**
     * Reverse-proxy / load-balancer base URL and redirect-host allowlist settings.
     */
    @NestedConfigurationProperty
    private ProxyProperties proxy = new ProxyProperties();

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

    @Data
    public static class DiscoveryProperties {

        /**
         * Whether to configure a custom IdP discovery / selection login page via
         * {@code saml2Login.loginPage(...)} and permit unauthenticated access to it.
         */
        private boolean enabled = false;

        /**
         * Relative path of the IdP selection page (for example {@code /idpselection}).
         */
        private String loginPage = "/idpselection";

        /**
         * Optional map of {@code registrationId -> human-friendly display name} exposed by
         * {@code IdpDiscoveryService}.
         */
        private Map<String, String> displayNames = new LinkedHashMap<>();
    }

    @Data
    public static class MetadataProperties {

        /**
         * TTL between automatic IdP metadata refreshes in {@code RefreshingRelyingPartyRegistrationRepository}.
         */
        private Duration refreshInterval = Duration.ofHours(1);

        /**
         * Backoff before retrying a failed metadata refresh when serving a stale snapshot.
         */
        private Duration retryBackoff = Duration.ofMinutes(1);

        /**
         * Whether to keep serving the last known-good metadata snapshot if a refresh fails.
         */
        private boolean serveStaleOnError = true;

        /**
         * Whether to allow plain {@code http://} metadata URIs (intended for local development only).
         */
        private boolean allowInsecureHttp = false;

        /**
         * Optional SAML 2.0 {@code <md:AttributeConsumingService>} metadata section advertising
         * {@code <md:RequestedAttribute>} entries on the SP metadata endpoint.
         */
        @NestedConfigurationProperty
        private AttributeConsumingServiceProperties attributeConsumingService =
                new AttributeConsumingServiceProperties();
    }

    @Data
    public static class AttributeConsumingServiceProperties {

        /**
         * Zero-based {@code index} attribute on {@code <md:AttributeConsumingService>}.
         */
        private int index = 0;

        /**
         * Whether {@code isDefault="true"} is set on {@code <md:AttributeConsumingService>}.
         */
        private boolean defaultService = true;

        /**
         * XML language tag ({@code xml:lang}) applied to {@code <md:ServiceName>} and
         * {@code <md:ServiceDescription>}.
         */
        private String language = "en";

        /**
         * Human-readable {@code <md:ServiceName>} advertised in SP metadata (defaults to the
         * registration ID when blank).
         */
        private String serviceName;

        /**
         * Optional {@code <md:ServiceDescription>} advertised in SP metadata.
         */
        private String serviceDescription;

        /**
         * List of {@code <md:RequestedAttribute>} entries advertised inside
         * {@code <md:AttributeConsumingService>}.
         */
        private List<RequestedAttributeProperties> requestedAttributes = new ArrayList<>();
    }

    @Data
    public static class RequestedAttributeProperties {

        /**
         * SAML attribute {@code Name} (required).
         */
        private String name;

        /**
         * Optional human-friendly {@code FriendlyName}.
         */
        private String friendlyName;

        /**
         * SAML attribute {@code NameFormat} URI (defaults to
         * {@code urn:oasis:names:tc:SAML:2.0:attrname-format:uri}).
         */
        private String nameFormat = "urn:oasis:names:tc:SAML:2.0:attrname-format:uri";

        /**
         * Whether {@code isRequired="true"} is set on {@code <md:RequestedAttribute>}.
         */
        private boolean required = false;
    }

    @Data
    public static class AuthnRequestProperties {

        /**
         * Optional default {@code saml2:Issuer} value applied to outgoing {@code AuthnRequest}
         * messages across all registrations (overriding the registration's SP entity ID).
         */
        private String issuer;

        /**
         * Optional per-registration map of {@code registrationId -> saml2:Issuer} values applied
         * to outgoing {@code AuthnRequest} messages (takes precedence over {@link #issuer}).
         */
        private Map<String, String> issuers = new LinkedHashMap<>();

        /**
         * Optional {@code ForceAuthn} flag applied to outgoing {@code AuthnRequest} messages.
         */
        private Boolean forceAuthn;

        /**
         * Optional {@code IsPassive} flag applied to outgoing {@code AuthnRequest} messages.
         */
        private Boolean isPassive;
    }

    @Data
    public static class ProxyProperties {

        /**
         * Whether to resolve {@code {baseUrl}} placeholders against {@link #baseUrl} instead of
         * the servlet request origin (recommended behind TLS-terminating load balancers).
         */
        private boolean enabled = false;

        /**
         * Trusted external base URL (for example {@code https://app.example.com}) used when
         * {@link #enabled} is {@code true}.
         */
        private String baseUrl;

        /**
         * Allowlist of hostnames permitted in absolute {@code https://} redirect properties
         * ({@code default-success-url}, {@code default-failure-url}, {@code logout-success-url}).
         */
        private List<String> allowedRedirectHosts = new ArrayList<>();
    }
}
