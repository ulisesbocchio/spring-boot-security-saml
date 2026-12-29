package com.github.ulisesbocchio.spring.boot.security.saml.discovery;

import org.junit.jupiter.api.Test;
import org.springframework.security.saml2.provider.service.registration.InMemoryRelyingPartyRegistrationRepository;
import org.springframework.security.saml2.provider.service.registration.RelyingPartyRegistration;

import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;

class IdpDiscoveryServiceTest {

    @Test
    void listsMultipleIdentityProvidersWithCustomDisplayNamesAndEncodedUrls() {
        RelyingPartyRegistration okta = registration("okta", "https://okta.example.com/idp");
        RelyingPartyRegistration corp = registration("corp sso", "https://corp.example.com/idp");

        IdpDiscoveryService service = new IdpDiscoveryService(
                new InMemoryRelyingPartyRegistrationRepository(okta, corp),
                Map.of("okta", "Okta Workforce")
        );

        List<IdentityProviderSummary> providers = service.listIdentityProviders();
        assertThat(providers).hasSize(2);
        assertThat(providers.get(0)).isEqualTo(new IdentityProviderSummary(
                "okta",
                "https://okta.example.com/idp",
                "Okta Workforce",
                "/saml2/authenticate?registrationId=okta",
                "/saml2/service-provider-metadata/okta"
        ));
        assertThat(providers.get(1).displayName()).isEqualTo("corp sso");
        assertThat(providers.get(1).loginUrl()).isEqualTo("/saml2/authenticate?registrationId=corp%20sso");
        assertThat(providers.get(1).metadataUrl()).isEqualTo("/saml2/service-provider-metadata/corp%20sso");

        assertThat(service.findIdentityProvider("okta")).isPresent();
        assertThat(service.findIdentityProvider("missing")).isEmpty();
    }

    @Test
    void encodesPlusInQueryParamAndPrependsServletContextPath() {
        RelyingPartyRegistration plusId = registration("corp+eu", "https://eu.example.com/idp");
        IdpDiscoveryService service = new IdpDiscoveryService(
                new InMemoryRelyingPartyRegistrationRepository(plusId),
                Map.of(),
                "/portal/"
        );

        IdentityProviderSummary summary = service.findIdentityProvider("corp+eu").orElseThrow();
        assertThat(summary.loginUrl()).isEqualTo("/portal/saml2/authenticate?registrationId=corp%2Beu");
        assertThat(summary.metadataUrl()).isEqualTo("/portal/saml2/service-provider-metadata/corp+eu");
    }

    private static RelyingPartyRegistration registration(String id, String idpEntityId) {
        return RelyingPartyRegistration.withRegistrationId(id)
                .entityId("https://sp.example.org/" + id)
                .assertionConsumerServiceLocation("https://sp.example.org/login/saml2/sso/" + id)
                .assertingPartyMetadata(p -> p
                        .entityId(idpEntityId)
                        .singleSignOnServiceLocation(idpEntityId + "/sso")
                        .wantAuthnRequestsSigned(false))
                .build();
    }
}
