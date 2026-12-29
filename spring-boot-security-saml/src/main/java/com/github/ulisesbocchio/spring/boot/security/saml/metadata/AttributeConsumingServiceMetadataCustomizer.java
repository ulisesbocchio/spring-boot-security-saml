package com.github.ulisesbocchio.spring.boot.security.saml.metadata;

import com.github.ulisesbocchio.spring.boot.security.saml.properties.SamlSsoProperties;
import org.opensaml.core.xml.XMLObject;
import org.opensaml.core.xml.XMLObjectBuilder;
import org.opensaml.core.xml.config.XMLObjectProviderRegistrySupport;
import org.opensaml.saml.common.xml.SAMLConstants;
import org.opensaml.saml.saml2.core.Attribute;
import org.opensaml.saml.saml2.metadata.AttributeConsumingService;
import org.opensaml.saml.saml2.metadata.EntityDescriptor;
import org.opensaml.saml.saml2.metadata.RequestedAttribute;
import org.opensaml.saml.saml2.metadata.SPSSODescriptor;
import org.opensaml.saml.saml2.metadata.ServiceDescription;
import org.opensaml.saml.saml2.metadata.ServiceName;
import org.springframework.security.saml2.provider.service.metadata.OpenSaml5MetadataResolver;
import org.springframework.util.StringUtils;

import javax.xml.namespace.QName;
import java.util.List;
import java.util.Objects;

/**
 * {@link Saml2MetadataCustomizer} that appends a SAML 2.0 {@code <md:AttributeConsumingService>}
 * with configured {@code <md:RequestedAttribute>} entries to the Service Provider's
 * {@code <md:SPSSODescriptor>} metadata.
 *
 * @author Ulises Bocchio
 */
public class AttributeConsumingServiceMetadataCustomizer implements Saml2MetadataCustomizer {

    private final SamlSsoProperties.AttributeConsumingServiceProperties config;

    public AttributeConsumingServiceMetadataCustomizer(
            SamlSsoProperties.AttributeConsumingServiceProperties config) {
        this.config = Objects.requireNonNull(config, "attributeConsumingService config must not be null");
    }

    @Override
    public void customize(OpenSaml5MetadataResolver.EntityDescriptorParameters parameters) {
        if (!isConfigured(config)) {
            return;
        }
        EntityDescriptor descriptor = parameters.getEntityDescriptor();
        if (descriptor == null) {
            return;
        }
        SPSSODescriptor spDescriptor = descriptor.getSPSSODescriptor(SAMLConstants.SAML20P_NS);
        if (spDescriptor == null) {
            return;
        }

        AttributeConsumingService acs = buildObject(AttributeConsumingService.DEFAULT_ELEMENT_NAME);
        acs.setIndex(config.getIndex());
        acs.setIsDefault(config.isDefaultService());

        String lang = StringUtils.hasText(config.getLanguage()) ? config.getLanguage().trim() : "en";
        String serviceNameValue = StringUtils.hasText(config.getServiceName())
                ? config.getServiceName().trim()
                : parameters.getRelyingPartyRegistration().getRegistrationId();
        ServiceName serviceName = buildObject(ServiceName.DEFAULT_ELEMENT_NAME);
        serviceName.setXMLLang(lang);
        serviceName.setValue(serviceNameValue);
        acs.getNames().add(serviceName);

        if (StringUtils.hasText(config.getServiceDescription())) {
            ServiceDescription desc = buildObject(ServiceDescription.DEFAULT_ELEMENT_NAME);
            desc.setXMLLang(lang);
            desc.setValue(config.getServiceDescription().trim());
            acs.getDescriptions().add(desc);
        }

        List<SamlSsoProperties.RequestedAttributeProperties> requested = config.getRequestedAttributes();
        if (requested != null) {
            for (SamlSsoProperties.RequestedAttributeProperties attrProp : requested) {
                if (attrProp == null || !StringUtils.hasText(attrProp.getName())) {
                    continue;
                }
                RequestedAttribute attr = buildObject(RequestedAttribute.DEFAULT_ELEMENT_NAME);
                attr.setName(attrProp.getName().trim());
                if (StringUtils.hasText(attrProp.getFriendlyName())) {
                    attr.setFriendlyName(attrProp.getFriendlyName().trim());
                }
                attr.setNameFormat(StringUtils.hasText(attrProp.getNameFormat())
                        ? attrProp.getNameFormat().trim()
                        : Attribute.URI_REFERENCE);
                attr.setIsRequired(attrProp.isRequired());
                acs.getRequestedAttributes().add(attr);
            }
        }

        if (!acs.getRequestedAttributes().isEmpty()) {
            spDescriptor.getAttributeConsumingServices().add(acs);
        }
    }

    /**
     * Return {@code true} when at least one non-blank requested attribute is configured.
     */
    public static boolean isConfigured(SamlSsoProperties.AttributeConsumingServiceProperties config) {
        if (config == null || config.getRequestedAttributes() == null) {
            return false;
        }
        return config.getRequestedAttributes().stream()
                .anyMatch(a -> a != null && StringUtils.hasText(a.getName()));
    }

    @SuppressWarnings("unchecked")
    private static <T extends XMLObject> T buildObject(QName qName) {
        XMLObjectBuilder<T> builder =
                (XMLObjectBuilder<T>) XMLObjectProviderRegistrySupport.getBuilderFactory().getBuilder(qName);
        if (builder == null) {
            throw new IllegalStateException("No OpenSAML builder registered for " + qName);
        }
        return builder.buildObject(qName);
    }
}
