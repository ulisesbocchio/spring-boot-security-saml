package com.github.ulisesbocchio.spring.boot.security.saml.web;

import jakarta.servlet.http.HttpServletRequest;
import org.springframework.security.saml2.provider.service.registration.IterableRelyingPartyRegistrationRepository;
import org.springframework.security.saml2.provider.service.registration.RelyingPartyRegistration;
import org.springframework.security.saml2.provider.service.registration.RelyingPartyRegistrationRepository;
import org.springframework.security.saml2.provider.service.web.DefaultRelyingPartyRegistrationResolver;
import org.springframework.security.saml2.provider.service.web.RelyingPartyRegistrationResolver;
import org.springframework.util.StringUtils;

import java.net.URI;
import java.util.ArrayList;
import java.util.Iterator;
import java.util.List;
import java.util.Objects;

/**
 * {@link RelyingPartyRegistrationResolver} for deployments behind a TLS-terminating reverse proxy
 * or load balancer.
 * <p>
 * Rewrites {@code {baseUrl}} placeholders in {@code entityId},
 * {@code assertionConsumerServiceLocation}, and {@code singleLogoutServiceLocation} using an
 * explicitly trusted external {@code baseUrl} (for example {@code https://app.example.com}) rather
 * than blindly trusting spoofable {@code X-Forwarded-*} headers.
 *
 * @author Ulises Bocchio
 */
public class ProxyUrlRelyingPartyRegistrationResolver implements RelyingPartyRegistrationResolver {

    private final RelyingPartyRegistrationRepository repository;
    private final DefaultRelyingPartyRegistrationResolver delegate;
    private final String externalBaseUrl;
    private final String baseScheme;
    private final String baseHost;
    private final String basePort;
    private final String basePath;

    public ProxyUrlRelyingPartyRegistrationResolver(
            RelyingPartyRegistrationRepository repository,
            String externalBaseUrl) {
        this.repository = Objects.requireNonNull(repository, "repository must not be null");
        this.delegate = new DefaultRelyingPartyRegistrationResolver(repository);
        this.externalBaseUrl = normalizeBaseUrl(externalBaseUrl);
        URI parsed = URI.create(this.externalBaseUrl);
        this.baseScheme = parsed.getScheme();
        this.baseHost = parsed.getHost();
        int port = parsed.getPort();
        boolean isDefaultPort = port == -1
                || ("https".equalsIgnoreCase(this.baseScheme) && port == 443)
                || ("http".equalsIgnoreCase(this.baseScheme) && port == 80);
        this.basePort = isDefaultPort ? "" : ":" + port;
        this.basePath = parsed.getRawPath() == null ? "" : parsed.getRawPath();
    }

    @Override
    public RelyingPartyRegistration resolve(HttpServletRequest request, String relyingPartyRegistrationId) {
        String id = relyingPartyRegistrationId;
        if (!StringUtils.hasText(id)) {
            RelyingPartyRegistration resolved = delegate.resolve(request, null);
            if (resolved == null) {
                return null;
            }
            id = resolved.getRegistrationId();
        }
        RelyingPartyRegistration raw = repository.findByRegistrationId(id);
        if (raw == null) {
            return null;
        }
        return applyExternalBaseUrl(raw);
    }

    /**
     * Expose a {@link RelyingPartyRegistrationRepository} view whose lookups apply the trusted
     * external {@code baseUrl} placeholders, keeping AuthnRequest, ACS response destination
     * verification, SP metadata generation, and SLO consistent behind a reverse proxy.
     */
    public RelyingPartyRegistrationRepository asRepository() {
        if (repository instanceof Iterable<?>) {
            return new IterableRelyingPartyRegistrationRepository() {
                @Override
                public RelyingPartyRegistration findByRegistrationId(String registrationId) {
                    RelyingPartyRegistration raw = repository.findByRegistrationId(registrationId);
                    return raw != null ? applyExternalBaseUrl(raw) : null;
                }

                @Override
                public Iterator<RelyingPartyRegistration> iterator() {
                    List<RelyingPartyRegistration> resolved = new ArrayList<>();
                    for (Object item : (Iterable<?>) repository) {
                        if (item instanceof RelyingPartyRegistration reg) {
                            resolved.add(applyExternalBaseUrl(reg));
                        }
                    }
                    return resolved.iterator();
                }
            };
        }
        return registrationId -> {
            RelyingPartyRegistration raw = repository.findByRegistrationId(registrationId);
            return raw != null ? applyExternalBaseUrl(raw) : null;
        };
    }

    private RelyingPartyRegistration applyExternalBaseUrl(RelyingPartyRegistration registration) {
        String id = registration.getRegistrationId();
        String entityId = expandPlaceholders(registration.getEntityId(), id);
        String acsLocation = expandPlaceholders(registration.getAssertionConsumerServiceLocation(), id);
        String sloLocation = expandPlaceholders(registration.getSingleLogoutServiceLocation(), id);
        String sloResponseLocation = expandPlaceholders(registration.getSingleLogoutServiceResponseLocation(), id);

        return registration.mutate()
                .entityId(entityId)
                .assertionConsumerServiceLocation(acsLocation)
                .singleLogoutServiceLocation(sloLocation)
                .singleLogoutServiceResponseLocation(sloResponseLocation)
                .build();
    }

    private String expandPlaceholders(String template, String registrationId) {
        if (template == null) {
            return null;
        }
        return template
                .replace("{baseUrl}", externalBaseUrl)
                .replace("{baseScheme}", baseScheme)
                .replace("{baseHost}", baseHost)
                .replace("{basePort}", basePort)
                .replace("{basePath}", basePath)
                .replace("{registrationId}", registrationId);
    }

    private static String normalizeBaseUrl(String baseUrl) {
        if (!StringUtils.hasText(baseUrl)) {
            throw new IllegalArgumentException("saml.sso.proxy.base-url must not be blank when proxy mode is enabled");
        }
        String trimmed = baseUrl.trim();
        while (trimmed.endsWith("/")) {
            trimmed = trimmed.substring(0, trimmed.length() - 1);
        }
        URI uri = URI.create(trimmed);
        if (!"https".equalsIgnoreCase(uri.getScheme()) && !"http".equalsIgnoreCase(uri.getScheme())) {
            throw new IllegalArgumentException("saml.sso.proxy.base-url must use https:// or http://");
        }
        if (!StringUtils.hasText(uri.getHost())) {
            throw new IllegalArgumentException("saml.sso.proxy.base-url must specify a valid host");
        }
        return trimmed;
    }
}
