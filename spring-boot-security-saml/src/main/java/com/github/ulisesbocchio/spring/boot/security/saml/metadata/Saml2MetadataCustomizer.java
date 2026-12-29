package com.github.ulisesbocchio.spring.boot.security.saml.metadata;

import org.springframework.security.saml2.provider.service.metadata.OpenSaml5MetadataResolver;

/**
 * Callback interface for customizing the OpenSAML 5 {@code EntityDescriptor} emitted by Spring
 * Security's SAML 2.0 Service Provider metadata endpoint
 * ({@code /saml2/service-provider-metadata/{registrationId}}).
 * <p>
 * Register one or more {@code Saml2MetadataCustomizer} beans (optionally ordered with
 * {@link org.springframework.core.annotation.Order}) to add custom elements such as
 * {@code AttributeConsumingService}, {@code Organization}, {@code ContactPerson}, or UI metadata.
 *
 * @author Ulises Bocchio
 */
@FunctionalInterface
public interface Saml2MetadataCustomizer {

    /**
     * Customize the generated Service Provider metadata {@code EntityDescriptor}.
     *
     * @param parameters the OpenSAML 5 entity descriptor and associated relying party registration
     */
    void customize(OpenSaml5MetadataResolver.EntityDescriptorParameters parameters);
}
