package com.github.ulisesbocchio.spring.boot.security.saml.authn;

import com.github.ulisesbocchio.spring.boot.security.saml.properties.SamlSsoProperties;
import org.opensaml.core.xml.XMLObjectBuilder;
import org.opensaml.core.xml.config.XMLObjectProviderRegistrySupport;
import org.opensaml.saml.saml2.core.AuthnRequest;
import org.opensaml.saml.saml2.core.Issuer;
import org.springframework.security.saml2.provider.service.web.authentication.OpenSaml5AuthenticationRequestResolver;
import org.springframework.util.StringUtils;

import java.util.Map;
import java.util.Objects;

/**
 * Property-driven {@link Saml2AuthnRequestCustomizer} that applies {@code saml.sso.authn-request.*}
 * overrides ({@code saml2:Issuer}, {@code ForceAuthn}, and {@code IsPassive}) to outgoing
 * SAML 2.0 {@link AuthnRequest} messages.
 *
 * @author Ulises Bocchio
 */
public class PropertiesSaml2AuthnRequestCustomizer implements Saml2AuthnRequestCustomizer {

    private final SamlSsoProperties.AuthnRequestProperties config;

    public PropertiesSaml2AuthnRequestCustomizer(SamlSsoProperties.AuthnRequestProperties config) {
        this.config = Objects.requireNonNull(config, "authnRequest config must not be null");
    }

    @Override
    public void customize(OpenSaml5AuthenticationRequestResolver.AuthnRequestContext context) {
        AuthnRequest authnRequest = context.getAuthnRequest();
        if (authnRequest == null) {
            return;
        }
        String registrationId = context.getRelyingPartyRegistration().getRegistrationId();
        String issuerOverride = resolveIssuerOverride(registrationId);
        if (StringUtils.hasText(issuerOverride)) {
            Issuer issuer = authnRequest.getIssuer();
            if (issuer == null) {
                @SuppressWarnings("unchecked")
                XMLObjectBuilder<Issuer> builder = (XMLObjectBuilder<Issuer>) XMLObjectProviderRegistrySupport
                        .getBuilderFactory().getBuilder(Issuer.DEFAULT_ELEMENT_NAME);
                issuer = builder.buildObject(Issuer.DEFAULT_ELEMENT_NAME);
                authnRequest.setIssuer(issuer);
            }
            issuer.setValue(issuerOverride.trim());
        }
        if (config.getForceAuthn() != null) {
            authnRequest.setForceAuthn(config.getForceAuthn());
        }
        if (config.getIsPassive() != null) {
            authnRequest.setIsPassive(config.getIsPassive());
        }
    }

    /**
     * Return {@code true} when at least one {@code saml.sso.authn-request.*} property is configured.
     */
    public static boolean isConfigured(SamlSsoProperties.AuthnRequestProperties config) {
        if (config == null) {
            return false;
        }
        boolean hasPerIdIssuer = config.getIssuers() != null
                && config.getIssuers().values().stream().anyMatch(StringUtils::hasText);
        return StringUtils.hasText(config.getIssuer())
                || hasPerIdIssuer
                || config.getForceAuthn() != null
                || config.getIsPassive() != null;
    }

    private String resolveIssuerOverride(String registrationId) {
        Map<String, String> issuers = config.getIssuers();
        if (issuers != null && registrationId != null) {
            String perReg = issuers.get(registrationId);
            if (StringUtils.hasText(perReg)) {
                return perReg;
            }
        }
        return config.getIssuer();
    }
}
