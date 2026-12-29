package com.github.ulisesbocchio.spring.boot.security.saml.web;

import com.github.ulisesbocchio.spring.boot.security.saml.annotation.SAMLUser;
import com.github.ulisesbocchio.spring.boot.security.saml.user.Saml2UserDetails;
import org.springframework.core.MethodParameter;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.security.authentication.AnonymousAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.saml2.provider.service.authentication.Saml2AssertionAuthentication;
import org.springframework.security.saml2.provider.service.authentication.Saml2Authentication;
import org.springframework.security.saml2.provider.service.authentication.Saml2ResponseAssertionAccessor;
import org.springframework.web.bind.support.WebDataBinderFactory;
import org.springframework.web.context.request.NativeWebRequest;
import org.springframework.web.method.support.HandlerMethodArgumentResolver;
import org.springframework.web.method.support.ModelAndViewContainer;

import java.util.List;
import java.util.Map;

/**
 * Spring MVC {@link HandlerMethodArgumentResolver} backing {@link SAMLUser}.
 * <p>
 * Resolves the authenticated SAML 2.0 user from the current {@link SecurityContextHolder} into
 * {@link Saml2UserDetails}, {@link Saml2ResponseAssertionAccessor}, {@link Saml2AssertionAuthentication},
 * {@link Saml2Authentication}, {@link UserDetails}, {@link Authentication}, or {@link String} (username).
 *
 * @author Ulises Bocchio
 */
public class SamlUserArgumentResolver implements HandlerMethodArgumentResolver {

    @Override
    public boolean supportsParameter(MethodParameter parameter) {
        return parameter.hasParameterAnnotation(SAMLUser.class);
    }

    @Override
    public Object resolveArgument(
            MethodParameter parameter,
            ModelAndViewContainer mavContainer,
            NativeWebRequest webRequest,
            WebDataBinderFactory binderFactory) {

        SAMLUser annotation = parameter.getParameterAnnotation(SAMLUser.class);
        boolean required = annotation != null && annotation.required();

        Authentication authentication = SecurityContextHolder.getContext().getAuthentication();
        if (authentication == null
                || !authentication.isAuthenticated()
                || authentication instanceof AnonymousAuthenticationToken) {
            return handleMissing(required, "No authenticated SAML 2.0 user present");
        }

        Class<?> targetType = parameter.getParameterType();
        Object resolved = resolveTarget(authentication, targetType);
        if (resolved == null) {
            return handleMissing(required,
                    "Authenticated principal cannot be resolved to requested @SAMLUser type " + targetType.getSimpleName());
        }
        return resolved;
    }

    private Object resolveTarget(Authentication authentication, Class<?> targetType) {
        if (targetType.isInstance(authentication)) {
            return authentication;
        }
        Object principal = authentication.getPrincipal();
        if (targetType.isInstance(principal)) {
            return principal;
        }
        if (targetType == String.class) {
            return authentication.getName();
        }
        if (Saml2ResponseAssertionAccessor.class.isAssignableFrom(targetType)) {
            if (authentication instanceof Saml2AssertionAuthentication assertionAuth) {
                return assertionAuth.getCredentials();
            }
            if (authentication.getCredentials() instanceof Saml2ResponseAssertionAccessor accessor) {
                return accessor;
            }
            return null;
        }
        if (Saml2UserDetails.class.isAssignableFrom(targetType) || UserDetails.class.isAssignableFrom(targetType)) {
            if (authentication instanceof Saml2AssertionAuthentication assertionAuth) {
                Saml2ResponseAssertionAccessor accessor = assertionAuth.getCredentials();
                String name = accessor != null && accessor.getNameId() != null
                        ? accessor.getNameId()
                        : authentication.getName();
                Map<String, List<Object>> attrs = accessor != null ? accessor.getAttributes() : Map.of();
                List<String> sessionIndexes = accessor != null ? accessor.getSessionIndexes() : List.of();
                return new Saml2UserDetails(
                        name,
                        assertionAuth.getRelyingPartyRegistrationId(),
                        attrs,
                        sessionIndexes,
                        authentication.getAuthorities()
                );
            }
            if (authentication instanceof Saml2Authentication) {
                return new Saml2UserDetails(
                        authentication.getName(),
                        null,
                        Map.of(),
                        List.of(),
                        authentication.getAuthorities()
                );
            }
        }
        return null;
    }

    private Object handleMissing(boolean required, String message) {
        if (required) {
            throw new AccessDeniedException(message);
        }
        return null;
    }
}
