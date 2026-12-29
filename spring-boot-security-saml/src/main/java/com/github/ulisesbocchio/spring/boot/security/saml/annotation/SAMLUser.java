package com.github.ulisesbocchio.spring.boot.security.saml.annotation;

import java.lang.annotation.Documented;
import java.lang.annotation.ElementType;
import java.lang.annotation.Retention;
import java.lang.annotation.RetentionPolicy;
import java.lang.annotation.Target;

/**
 * Resolves the currently authenticated SAML 2.0 user directly into a Spring MVC controller method
 * parameter.
 * <p>
 * Supported parameter types include:
 * <ul>
 *     <li>{@link com.github.ulisesbocchio.spring.boot.security.saml.user.Saml2UserDetails}</li>
 *     <li>{@link org.springframework.security.saml2.provider.service.authentication.Saml2ResponseAssertionAccessor}</li>
 *     <li>{@link org.springframework.security.saml2.provider.service.authentication.Saml2AssertionAuthentication}</li>
 *     <li>{@link org.springframework.security.saml2.provider.service.authentication.Saml2Authentication}</li>
 *     <li>{@link org.springframework.security.core.userdetails.UserDetails}</li>
 *     <li>{@link org.springframework.security.core.Authentication}</li>
 *     <li>{@link String} (resolves to the authenticated username / NameID)</li>
 *     <li>{@link java.util.Optional} wrapping any of the supported types above</li>
 * </ul>
 *
 * @author Ulises Bocchio
 */
@Target(ElementType.PARAMETER)
@Retention(RetentionPolicy.RUNTIME)
@Documented
public @interface SAMLUser {

    /**
     * When {@code true}, throws {@link org.springframework.security.access.AccessDeniedException}
     * if no compatible authenticated SAML 2.0 principal is present in the {@code SecurityContext}.
     * When {@code false} (default), resolves to {@code null} when unauthenticated.
     */
    boolean required() default false;
}
