package com.github.ulisesbocchio.spring.boot.security.saml.web;

import com.github.ulisesbocchio.spring.boot.security.saml.annotation.SAMLUser;
import com.github.ulisesbocchio.spring.boot.security.saml.user.Saml2UserDetails;
import org.springframework.core.MethodParameter;
import org.springframework.core.ResolvableType;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.security.authentication.AnonymousAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.saml2.provider.service.authentication.Saml2AssertionAuthentication;
import org.springframework.security.saml2.provider.service.authentication.Saml2Authentication;
import org.springframework.security.saml2.provider.service.authentication.Saml2ResponseAssertionAccessor;
import org.springframework.web.bind.support.WebDataBinderFactory;
import org.springframework.web.context.request.NativeWebRequest;
import org.springframework.web.method.support.HandlerMethodArgumentResolver;
import org.springframework.web.method.support.ModelAndViewContainer;

import java.util.List;
import java.util.Map;
import java.util.Optional;

/**
 * Spring MVC {@link HandlerMethodArgumentResolver} backing {@link SAMLUser}.
 * <p>
 * Resolves the authenticated SAML 2.0 user from the current {@link SecurityContextHolder} into
 * {@link Saml2UserDetails}, {@link Saml2ResponseAssertionAccessor}, {@link Saml2AssertionAuthentication},
 * {@link Saml2Authentication}, {@link org.springframework.security.core.userdetails.UserDetails},
 * {@link Authentication}, {@link String} (username), or {@link Optional} wrapping any of those types.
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
        boolean isOptional = parameter.getParameterType() == Optional.class;
        Class<?> targetType = isOptional ? resolveOptionalElementType(parameter) : parameter.getParameterType();

        Authentication authentication = SecurityContextHolder.getContext().getAuthentication();
        if (authentication == null
                || !authentication.isAuthenticated()
                || authentication instanceof AnonymousAuthenticationToken
                || !isSamlAuthentication(authentication)) {
            if (isOptional && !required) {
                return Optional.empty();
            }
            return handleMissing(required, "No authenticated SAML 2.0 user present");
        }

        Object resolved = targetType != null ? resolveTarget(authentication, targetType) : null;
        if (resolved == null) {
            if (isOptional && !required) {
                return Optional.empty();
            }
            return handleMissing(required,
                    "Authenticated principal cannot be resolved to requested @SAMLUser type "
                            + (targetType != null ? targetType.getSimpleName() : "Optional"));
        }
        return isOptional ? Optional.of(resolved) : resolved;
    }

    private static Class<?> resolveOptionalElementType(MethodParameter parameter) {
        Class<?> nested = ResolvableType.forMethodParameter(parameter).getGeneric(0).resolve();
        return nested != null ? nested : Saml2UserDetails.class;
    }

    private static boolean isSamlAuthentication(Authentication authentication) {
        return authentication instanceof Saml2AssertionAuthentication
                || authentication instanceof Saml2Authentication
                || authentication.getPrincipal() instanceof Saml2UserDetails
                || authentication.getCredentials() instanceof Saml2ResponseAssertionAccessor;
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
        if (targetType.isAssignableFrom(Saml2UserDetails.class)) {
            if (authentication instanceof Saml2AssertionAuthentication assertionAuth) {
                Saml2ResponseAssertionAccessor accessor = assertionAuth.getCredentials();
                String nameId = accessor != null && accessor.getNameId() != null
                        ? accessor.getNameId()
                        : authentication.getName();
                Map<String, List<Object>> attrs = accessor != null ? accessor.getAttributes() : Map.of();
                List<String> sessionIndexes = accessor != null ? accessor.getSessionIndexes() : List.of();
                return new Saml2UserDetails(
                        authentication.getName() != null ? authentication.getName() : nameId,
                        nameId,
                        assertionAuth.getRelyingPartyRegistrationId(),
                        attrs,
                        sessionIndexes,
                        authentication.getAuthorities(),
                        true, true, true, true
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
