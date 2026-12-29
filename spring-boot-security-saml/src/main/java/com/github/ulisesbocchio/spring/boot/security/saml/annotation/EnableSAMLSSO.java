package com.github.ulisesbocchio.spring.boot.security.saml.annotation;

import com.github.ulisesbocchio.spring.boot.security.saml.configuration.SamlServiceProviderAutoConfiguration;
import org.springframework.context.annotation.Import;

import java.lang.annotation.Documented;
import java.lang.annotation.ElementType;
import java.lang.annotation.Retention;
import java.lang.annotation.RetentionPolicy;
import java.lang.annotation.Target;

/**
 * Enables Spring Boot Security SAML 2.0 Service Provider configuration explicitly when using
 * {@code spring-boot-security-saml} without {@code spring-boot-security-saml-starter}.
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
@Import(SamlServiceProviderAutoConfiguration.class)
public @interface EnableSAMLSSO {
}
