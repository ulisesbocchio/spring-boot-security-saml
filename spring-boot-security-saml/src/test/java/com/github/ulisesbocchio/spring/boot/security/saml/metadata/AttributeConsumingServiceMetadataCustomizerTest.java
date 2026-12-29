package com.github.ulisesbocchio.spring.boot.security.saml.metadata;

import com.github.ulisesbocchio.spring.boot.security.saml.properties.SamlSsoProperties;
import org.junit.jupiter.api.Test;
import org.springframework.security.saml2.provider.service.metadata.OpenSaml5MetadataResolver;
import org.springframework.security.saml2.provider.service.registration.RelyingPartyRegistration;

import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;

class AttributeConsumingServiceMetadataCustomizerTest {

    @Test
    void appendsAttributeConsumingServiceAndRequestedAttributesToSpMetadataXml() {
        SamlSsoProperties.RequestedAttributeProperties email = new SamlSsoProperties.RequestedAttributeProperties();
        email.setName("urn:oid:0.9.2342.19200300.100.1.3");
        email.setFriendlyName("mail");
        email.setRequired(true);

        SamlSsoProperties.RequestedAttributeProperties groups = new SamlSsoProperties.RequestedAttributeProperties();
        groups.setName("groups");
        groups.setNameFormat("urn:oasis:names:tc:SAML:2.0:attrname-format:basic");
        groups.setRequired(false);

        SamlSsoProperties.AttributeConsumingServiceProperties acs = new SamlSsoProperties.AttributeConsumingServiceProperties();
        acs.setIndex(1);
        acs.setDefaultService(true);
        acs.setLanguage("en");
        acs.setServiceName("My SAML Service");
        acs.setServiceDescription("Enterprise Portal");
        acs.setRequestedAttributes(List.of(email, groups));

        OpenSaml5MetadataResolver resolver = new OpenSaml5MetadataResolver();
        resolver.setEntityDescriptorCustomizer(new AttributeConsumingServiceMetadataCustomizer(acs)::customize);

        RelyingPartyRegistration registration = RelyingPartyRegistration.withRegistrationId("corp")
                .entityId("https://sp.example.org/metadata/corp")
                .assertionConsumerServiceLocation("https://sp.example.org/login/saml2/sso/corp")
                .assertingPartyMetadata(p -> p
                        .entityId("https://idp.example.org")
                        .singleSignOnServiceLocation("https://idp.example.org/sso")
                        .wantAuthnRequestsSigned(false))
                .build();

        String xml = resolver.resolve(registration);
        assertThat(xml)
                .contains("AttributeConsumingService")
                .contains("index=\"1\"")
                .contains("isDefault=\"true\"")
                .contains("My SAML Service")
                .contains("Enterprise Portal")
                .contains("urn:oid:0.9.2342.19200300.100.1.3")
                .contains("FriendlyName=\"mail\"")
                .contains("isRequired=\"true\"")
                .contains("Name=\"groups\"")
                .contains("urn:oasis:names:tc:SAML:2.0:attrname-format:basic");
    }

    @Test
    void doesNothingWhenNoRequestedAttributesConfigured() {
        SamlSsoProperties.AttributeConsumingServiceProperties empty = new SamlSsoProperties.AttributeConsumingServiceProperties();
        assertThat(AttributeConsumingServiceMetadataCustomizer.isConfigured(empty)).isFalse();
    }
}
