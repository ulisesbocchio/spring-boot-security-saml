package com.github.ulisesbocchio.spring.boot.security.saml.aot;

import com.github.ulisesbocchio.spring.boot.security.saml.discovery.IdentityProviderSummary;
import com.github.ulisesbocchio.spring.boot.security.saml.properties.SamlSsoProperties;
import com.github.ulisesbocchio.spring.boot.security.saml.user.Saml2UserDetails;
import org.springframework.aot.hint.MemberCategory;
import org.springframework.aot.hint.RuntimeHints;
import org.springframework.aot.hint.RuntimeHintsRegistrar;
import org.springframework.security.config.annotation.web.configurers.saml2.Saml2LoginConfigurer;
import org.springframework.security.config.annotation.web.configurers.saml2.Saml2LogoutConfigurer;
import org.springframework.security.config.annotation.web.configurers.saml2.Saml2MetadataConfigurer;

/**
 * GraalVM Native Image / Spring AOT runtime hints for {@code spring-boot-security-saml}
 * session principals, DTO records, and configuration properties.
 *
 * @author Ulises Bocchio
 */
public class SamlServiceProviderRuntimeHints implements RuntimeHintsRegistrar {

    @Override
    public void registerHints(RuntimeHints hints, ClassLoader classLoader) {
        hints.reflection().registerType(Saml2UserDetails.class, MemberCategory.INVOKE_DECLARED_METHODS);
        hints.reflection().registerType(IdentityProviderSummary.class, MemberCategory.INVOKE_DECLARED_METHODS);
        hints.reflection().registerType(SamlSsoProperties.class,
                MemberCategory.INVOKE_DECLARED_CONSTRUCTORS, MemberCategory.INVOKE_DECLARED_METHODS);
        hints.reflection().registerType(Saml2LoginConfigurer.class, MemberCategory.ACCESS_DECLARED_FIELDS);
        hints.reflection().registerType(Saml2MetadataConfigurer.class, MemberCategory.ACCESS_DECLARED_FIELDS);
        hints.reflection().registerType(Saml2LogoutConfigurer.class, MemberCategory.ACCESS_DECLARED_FIELDS);
        hints.reflection().registerType(Saml2LogoutConfigurer.LogoutRequestConfigurer.class,
                MemberCategory.ACCESS_DECLARED_FIELDS);
    }
}
