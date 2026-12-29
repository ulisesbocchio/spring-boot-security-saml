package com.github.ulisesbocchio.spring.boot.security.saml.authn;

import com.github.ulisesbocchio.spring.boot.security.saml.properties.SamlSsoProperties;
import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.security.saml2.provider.service.authentication.Saml2PostAuthenticationRequest;
import org.springframework.security.saml2.provider.service.registration.InMemoryRelyingPartyRegistrationRepository;
import org.springframework.security.saml2.provider.service.registration.RelyingPartyRegistration;
import org.springframework.security.saml2.provider.service.registration.Saml2MessageBinding;
import org.springframework.security.saml2.provider.service.web.authentication.OpenSaml5AuthenticationRequestResolver;

import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;

class PropertiesSaml2AuthnRequestCustomizerTest {

    @Test
    void overridesIssuerForceAuthnAndIsPassiveWithPerRegistrationPrecedence() {
        SamlSsoProperties.AuthnRequestProperties props = new SamlSsoProperties.AuthnRequestProperties();
        props.setIssuer("urn:sp:default-issuer");
        props.setIssuers(Map.of("azure", "urn:sp:azure-specific-issuer"));
        props.setForceAuthn(true);
        props.setIsPassive(false);

        RelyingPartyRegistration azure = registration("azure");
        RelyingPartyRegistration okta = registration("okta");

        OpenSaml5AuthenticationRequestResolver resolver = new OpenSaml5AuthenticationRequestResolver(
                new InMemoryRelyingPartyRegistrationRepository(azure, okta));
        resolver.setAuthnRequestCustomizer(new PropertiesSaml2AuthnRequestCustomizer(props)::customize);

        MockHttpServletRequest azureReq = new MockHttpServletRequest("GET", "/saml2/authenticate");
        azureReq.setParameter("registrationId", "azure");
        Saml2PostAuthenticationRequest azureAuthn = resolver.resolve(azureReq);
        assertThat(azureAuthn).isNotNull();
        String azureXml = new String(Base64.getDecoder().decode(azureAuthn.getSamlRequest()), StandardCharsets.UTF_8);
        assertThat(azureXml)
                .contains("urn:sp:azure-specific-issuer")
                .contains("ForceAuthn=\"true\"")
                .contains("IsPassive=\"false\"");

        MockHttpServletRequest oktaReq = new MockHttpServletRequest("GET", "/saml2/authenticate");
        oktaReq.setParameter("registrationId", "okta");
        Saml2PostAuthenticationRequest oktaAuthn = resolver.resolve(oktaReq);
        assertThat(oktaAuthn).isNotNull();
        String oktaXml = new String(Base64.getDecoder().decode(oktaAuthn.getSamlRequest()), StandardCharsets.UTF_8);
        assertThat(oktaXml).contains("urn:sp:default-issuer");
    }

    private static RelyingPartyRegistration registration(String id) {
        return RelyingPartyRegistration.withRegistrationId(id)
                .entityId("https://sp.example.org/metadata/" + id)
                .assertionConsumerServiceLocation("https://sp.example.org/login/saml2/sso/" + id)
                .assertingPartyMetadata(p -> p
                        .entityId("https://idp.example.org/" + id)
                        .singleSignOnServiceLocation("https://idp.example.org/" + id + "/sso")
                        .singleSignOnServiceBinding(Saml2MessageBinding.POST)
                        .wantAuthnRequestsSigned(false))
                .build();
    }
}
