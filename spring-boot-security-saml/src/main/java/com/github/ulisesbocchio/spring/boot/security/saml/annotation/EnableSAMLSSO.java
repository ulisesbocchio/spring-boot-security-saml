package com.github.ulisesbocchio.spring.boot.security.saml.annotation;

import com.github.ulisesbocchio.spring.boot.security.saml.configuration.SamlServiceProviderAutoConfiguration;
import org.springframework.boot.autoconfigure.ImportAutoConfiguration;

import java.lang.annotation.Documented;
import java.lang.annotation.ElementType;
import java.lang.annotation.Retention;
import java.lang.annotation.RetentionPolicy;
import java.lang.annotation.Target;

/**
 * Enables Spring Boot Security SAML 2.0 Service Provider configuration explicitly when using
 * {@code spring-boot-security-saml} without {@code spring-boot-security-saml-starter}.
 * <p>
 * Uses {@link ImportAutoConfiguration} so {@link SamlServiceProviderAutoConfiguration} participates
 * in Spring Boot's deferred auto-configuration ordering (after user {@code @Bean} declarations and
 * before Spring Boot's default {@code Saml2RelyingPartyAutoConfiguration}).
 * <p>
 * When {@code spring-boot-security-saml-starter} is on the classpath, this annotation is optional
 * because {@link SamlServiceProviderAutoConfiguration} is registered via Spring Boot
 * {@code AutoConfiguration.imports}.
 *
 * @author Ulises Bocchio
 * @see SamlServiceProviderAutoConfiguration
 */
@Target(ElementType.TYPE)
@Retention(RetentionPolicy.RUNTIME)
@Documented
@ImportAutoConfiguration(SamlServiceProviderAutoConfiguration.class)
public @interface EnableSAMLSSO {
}
