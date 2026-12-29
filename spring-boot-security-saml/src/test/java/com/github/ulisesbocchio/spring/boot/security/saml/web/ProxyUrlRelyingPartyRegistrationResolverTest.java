package com.github.ulisesbocchio.spring.boot.security.saml.web;

import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.security.saml2.provider.service.registration.InMemoryRelyingPartyRegistrationRepository;
import org.springframework.security.saml2.provider.service.registration.RelyingPartyRegistration;
import org.springframework.security.saml2.provider.service.registration.RelyingPartyRegistrationRepository;

import static org.assertj.core.api.Assertions.assertThat;

class ProxyUrlRelyingPartyRegistrationResolverTest {

    @Test
    void expandsPlaceholdersAgainstTrustedExternalBaseUrlAndPreservesStaticEntityIds() {
        RelyingPartyRegistration dynamicEntity = RelyingPartyRegistration.withRegistrationId("demo")
                .entityId("{baseUrl}/saml2/service-provider-metadata/{registrationId}")
                .assertionConsumerServiceLocation("{baseUrl}/login/saml2/sso/{registrationId}")
                .singleLogoutServiceLocation("{baseUrl}/logout/saml2/slo")
                .assertingPartyMetadata(p -> p
                        .entityId("https://idp.example.org/metadata")
                        .singleSignOnServiceLocation("https://idp.example.org/sso")
                        .wantAuthnRequestsSigned(false))
                .build();

        RelyingPartyRegistration staticEntity = RelyingPartyRegistration.withRegistrationId("corp")
                .entityId("urn:corp:sp:fixed-id")
                .assertionConsumerServiceLocation("{baseUrl}/login/saml2/sso/{registrationId}")
                .assertingPartyMetadata(p -> p
                        .entityId("https://corp-idp.example.org/metadata")
                        .singleSignOnServiceLocation("https://corp-idp.example.org/sso")
                        .wantAuthnRequestsSigned(false))
                .build();

        var repo = new InMemoryRelyingPartyRegistrationRepository(dynamicEntity, staticEntity);
        var resolver = new ProxyUrlRelyingPartyRegistrationResolver(repo, "https://app.example.com/portal/");

        MockHttpServletRequest request = new MockHttpServletRequest("GET", "/saml2/authenticate");
        request.setScheme("http");
        request.setServerName("internal-pod-10-0-0-5");
        request.setServerPort(8080);

        RelyingPartyRegistration resolvedDemo = resolver.resolve(request, "demo");
        assertThat(resolvedDemo.getEntityId())
                .isEqualTo("https://app.example.com/portal/saml2/service-provider-metadata/demo");
        assertThat(resolvedDemo.getAssertionConsumerServiceLocation())
                .isEqualTo("https://app.example.com/portal/login/saml2/sso/demo");
        assertThat(resolvedDemo.getSingleLogoutServiceLocation())
                .isEqualTo("https://app.example.com/portal/logout/saml2/slo");

        RelyingPartyRegistration resolvedCorp = resolver.resolve(request, "corp");
        assertThat(resolvedCorp.getEntityId()).isEqualTo("urn:corp:sp:fixed-id");
        assertThat(resolvedCorp.getAssertionConsumerServiceLocation())
                .isEqualTo("https://app.example.com/portal/login/saml2/sso/corp");

        RelyingPartyRegistrationRepository wrappedRepo = resolver.asRepository();
        assertThat(wrappedRepo.findByRegistrationId("demo").getAssertionConsumerServiceLocation())
                .isEqualTo("https://app.example.com/portal/login/saml2/sso/demo");
    }
}
