package com.github.ulisesbocchio.spring.boot.security.saml.discovery;

import org.springframework.security.saml2.provider.service.registration.RelyingPartyRegistration;
import org.springframework.security.saml2.provider.service.registration.RelyingPartyRegistrationRepository;
import org.springframework.util.StringUtils;
import org.springframework.web.util.UriUtils;

import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;

/**
 * Enumerates registered SAML 2.0 Identity Providers for multi-IdP discovery and login-chooser pages.
 *
 * @author Ulises Bocchio
 */
public class IdpDiscoveryService {

    private static final String DEFAULT_AUTHENTICATE_URI_PREFIX = "/saml2/authenticate?registrationId=";
    private static final String DEFAULT_METADATA_URI_PREFIX = "/saml2/service-provider-metadata/";

    private final RelyingPartyRegistrationRepository registrationRepository;
    private final Map<String, String> displayNames;
    private final String contextPath;

    public IdpDiscoveryService(RelyingPartyRegistrationRepository registrationRepository) {
        this(registrationRepository, Map.of(), "");
    }

    public IdpDiscoveryService(
            RelyingPartyRegistrationRepository registrationRepository,
            Map<String, String> displayNames) {
        this(registrationRepository, displayNames, "");
    }

    public IdpDiscoveryService(
            RelyingPartyRegistrationRepository registrationRepository,
            Map<String, String> displayNames,
            String contextPath) {
        this.registrationRepository = Objects.requireNonNull(
                registrationRepository, "registrationRepository must not be null");
        this.displayNames = displayNames == null ? Map.of() : Map.copyOf(displayNames);
        this.contextPath = normalizeContextPath(contextPath);
    }

    /**
     * List all registered Identity Providers in repository iteration order.
     *
     * @return unmodifiable list of {@link IdentityProviderSummary} entries (empty if repository is not iterable)
     */
    public List<IdentityProviderSummary> listIdentityProviders() {
        if (!(registrationRepository instanceof Iterable<?> iterable)) {
            return List.of();
        }
        List<IdentityProviderSummary> summaries = new ArrayList<>();
        for (Object item : iterable) {
            if (item instanceof RelyingPartyRegistration registration) {
                summaries.add(toSummary(registration));
            }
        }
        return Collections.unmodifiableList(summaries);
    }

    /**
     * Look up a single Identity Provider summary by its Spring Security registration ID.
     */
    public Optional<IdentityProviderSummary> findIdentityProvider(String registrationId) {
        if (!StringUtils.hasText(registrationId)) {
            return Optional.empty();
        }
        RelyingPartyRegistration registration = registrationRepository.findByRegistrationId(registrationId);
        return registration == null ? Optional.empty() : Optional.of(toSummary(registration));
    }

    private IdentityProviderSummary toSummary(RelyingPartyRegistration registration) {
        String id = registration.getRegistrationId();
        String entityId = registration.getAssertingPartyMetadata() != null
                ? registration.getAssertingPartyMetadata().getEntityId()
                : "";
        String configuredName = displayNames.get(id);
        String displayName = StringUtils.hasText(configuredName) ? configuredName.trim() : id;
        // Encode '+' as '%2B' (and spaces as '%20') so servlet query parsing preserves literal '+' in registrationId
        String encodedQueryId = URLEncoder.encode(id, StandardCharsets.UTF_8).replace("+", "%20");
        String encodedPathId = UriUtils.encodePathSegment(id, StandardCharsets.UTF_8);
        return new IdentityProviderSummary(
                id,
                entityId,
                displayName,
                contextPath + DEFAULT_AUTHENTICATE_URI_PREFIX + encodedQueryId,
                contextPath + DEFAULT_METADATA_URI_PREFIX + encodedPathId
        );
    }

    private static String normalizeContextPath(String rawContextPath) {
        if (!StringUtils.hasText(rawContextPath)) {
            return "";
        }
        String trimmed = rawContextPath.trim();
        while (trimmed.endsWith("/")) {
            trimmed = trimmed.substring(0, trimmed.length() - 1);
        }
        if (trimmed.isEmpty()) {
            return "";
        }
        return trimmed.startsWith("/") ? trimmed : "/" + trimmed;
    }
}
