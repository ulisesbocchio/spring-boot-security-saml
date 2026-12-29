package com.github.ulisesbocchio.spring.boot.security.saml.user;

import org.opensaml.core.xml.XMLObject;
import org.opensaml.core.xml.schema.XSAny;
import org.opensaml.core.xml.schema.XSBoolean;
import org.opensaml.core.xml.schema.XSDateTime;
import org.opensaml.core.xml.schema.XSInteger;
import org.opensaml.core.xml.schema.XSString;
import org.opensaml.core.xml.schema.XSURI;
import org.opensaml.saml.saml2.core.Assertion;
import org.opensaml.saml.saml2.core.Attribute;
import org.opensaml.saml.saml2.core.AttributeStatement;
import org.opensaml.saml.saml2.core.AuthnStatement;
import org.opensaml.saml.saml2.core.Response;
import org.springframework.core.convert.converter.Converter;
import org.springframework.security.authentication.AbstractAuthenticationToken;
import org.springframework.security.authentication.AccountStatusUserDetailsChecker;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.userdetails.UserDetailsChecker;
import org.springframework.security.saml2.core.Saml2Error;
import org.springframework.security.saml2.core.Saml2ErrorCodes;
import org.springframework.security.saml2.provider.service.authentication.OpenSaml5AuthenticationProvider;
import org.springframework.security.saml2.provider.service.authentication.Saml2AssertionAuthentication;
import org.springframework.security.saml2.provider.service.authentication.Saml2Authentication;
import org.springframework.security.saml2.provider.service.authentication.Saml2AuthenticationException;
import org.springframework.security.saml2.provider.service.authentication.Saml2AuthenticationToken;
import org.springframework.security.saml2.provider.service.authentication.Saml2ResponseAssertion;
import org.springframework.security.saml2.provider.service.authentication.Saml2ResponseAssertionAccessor;
import org.springframework.util.CollectionUtils;
import org.springframework.util.StringUtils;

import java.util.ArrayList;
import java.util.Collection;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;

/**
 * {@link OpenSaml5AuthenticationProvider} response converter that extracts the SAML 2.0 assertion
 * NameID, attributes, and session indexes directly from OpenSAML 5 {@link Response} objects into
 * {@link Saml2ResponseAssertion}, derives authorities via {@link Saml2AuthoritiesExtractor},
 * builds a {@link Saml2UserDetails} via {@link Saml2UserDetailsMapper}, enforces
 * {@link AccountStatusUserDetailsChecker}, and returns a {@link Saml2AssertionAuthentication}
 * preserving full Single Logout compatibility.
 *
 * @author Ulises Bocchio
 */
public class Saml2ResponseAuthenticationConverter
        implements Converter<OpenSaml5AuthenticationProvider.ResponseToken, AbstractAuthenticationToken> {

    private final Saml2AuthoritiesExtractor authoritiesExtractor;
    private final Saml2UserDetailsMapper userDetailsMapper;
    private final UserDetailsChecker userDetailsChecker;

    public Saml2ResponseAuthenticationConverter(
            Saml2AuthoritiesExtractor authoritiesExtractor,
            Saml2UserDetailsMapper userDetailsMapper) {
        this(authoritiesExtractor, userDetailsMapper, new AccountStatusUserDetailsChecker());
    }

    public Saml2ResponseAuthenticationConverter(
            Saml2AuthoritiesExtractor authoritiesExtractor,
            Saml2UserDetailsMapper userDetailsMapper,
            UserDetailsChecker userDetailsChecker) {
        this.authoritiesExtractor = Objects.requireNonNull(authoritiesExtractor, "authoritiesExtractor must not be null");
        this.userDetailsMapper = Objects.requireNonNull(userDetailsMapper, "userDetailsMapper must not be null");
        this.userDetailsChecker = Objects.requireNonNull(userDetailsChecker, "userDetailsChecker must not be null");
    }

    @Override
    public AbstractAuthenticationToken convert(OpenSaml5AuthenticationProvider.ResponseToken responseToken) {
        return convertResponse(responseToken.getResponse(), responseToken.getToken());
    }

    AbstractAuthenticationToken convertResponse(Response response, Saml2AuthenticationToken token) {
        if (response == null || CollectionUtils.isEmpty(response.getAssertions())) {
            return null;
        }
        Assertion assertion = response.getAssertions().stream()
                .filter(a -> a.getSubject() != null
                        && a.getSubject().getNameID() != null
                        && StringUtils.hasText(a.getSubject().getNameID().getValue()))
                .findFirst()
                .orElse(response.getAssertions().get(0));
        String nameId = assertion.getSubject() != null && assertion.getSubject().getNameID() != null
                ? assertion.getSubject().getNameID().getValue()
                : null;
        if (!StringUtils.hasText(nameId)) {
            throw new Saml2AuthenticationException(
                    new Saml2Error(Saml2ErrorCodes.USERNAME_NOT_FOUND, "SAML 2.0 assertion does not contain a NameID"));
        }
        Map<String, List<Object>> attributes = extractAttributes(assertion);
        List<String> sessionIndexes = extractSessionIndexes(assertion);
        String registrationId = token.getRelyingPartyRegistration().getRegistrationId();

        Saml2ResponseAssertion responseAssertion = Saml2ResponseAssertion
                .withResponseValue(token.getSaml2Response())
                .nameId(nameId)
                .attributes(attributes)
                .sessionIndexes(sessionIndexes)
                .build();

        return buildAuthentication(registrationId, nameId, responseAssertion);
    }

    /**
     * Convert a Spring Security {@link Saml2Authentication} (such as {@link Saml2AssertionAuthentication})
     * into a mapped {@link Saml2AssertionAuthentication} whose principal is {@link Saml2UserDetails}.
     */
    public Saml2AssertionAuthentication convertAuthentication(Saml2Authentication base) {
        String registrationId = null;
        Saml2ResponseAssertionAccessor assertionAccessor = null;

        if (base instanceof Saml2AssertionAuthentication assertionAuth) {
            registrationId = assertionAuth.getRelyingPartyRegistrationId();
            assertionAccessor = assertionAuth.getCredentials();
        } else if (base.getCredentials() instanceof Saml2ResponseAssertionAccessor accessor) {
            assertionAccessor = accessor;
        }

        if (assertionAccessor == null) {
            assertionAccessor = Saml2ResponseAssertion.withResponseValue(
                            base.getSaml2Response() != null ? base.getSaml2Response() : "")
                    .nameId(base.getName())
                    .build();
        }

        String nameId = assertionAccessor.getNameId() != null ? assertionAccessor.getNameId() : base.getName();
        if (!StringUtils.hasText(nameId)) {
            throw new Saml2AuthenticationException(
                    new Saml2Error(Saml2ErrorCodes.USERNAME_NOT_FOUND, "SAML 2.0 authentication does not contain a NameID"));
        }
        return buildAuthentication(registrationId, nameId, assertionAccessor);
    }

    private Saml2AssertionAuthentication buildAuthentication(
            String registrationId,
            String nameId,
            Saml2ResponseAssertionAccessor assertionAccessor) {
        Map<String, List<Object>> attributes = assertionAccessor.getAttributes();
        List<String> sessionIndexes = assertionAccessor.getSessionIndexes();

        Collection<? extends GrantedAuthority> authorities =
                authoritiesExtractor.extractAuthorities(registrationId, nameId, attributes);
        Saml2UserDetails userDetails = userDetailsMapper.mapUser(
                registrationId, nameId, attributes, sessionIndexes, authorities);
        userDetailsChecker.check(userDetails);

        return new Saml2AssertionAuthentication(
                userDetails,
                assertionAccessor,
                userDetails.getAuthorities(),
                registrationId
        );
    }

    private static Map<String, List<Object>> extractAttributes(Assertion assertion) {
        Map<String, List<Object>> attributes = new LinkedHashMap<>();
        for (AttributeStatement statement : assertion.getAttributeStatements()) {
            for (Attribute attribute : statement.getAttributes()) {
                if (attribute.getName() == null) {
                    continue;
                }
                List<Object> values = attributes.computeIfAbsent(attribute.getName(), k -> new ArrayList<>());
                for (XMLObject xmlObject : attribute.getAttributeValues()) {
                    Object value = extractAttributeValue(xmlObject);
                    if (value != null) {
                        values.add(value);
                    }
                }
            }
        }
        return attributes;
    }

    private static Object extractAttributeValue(XMLObject xmlObject) {
        if (xmlObject instanceof XSString xsString) {
            return xsString.getValue();
        }
        if (xmlObject instanceof XSInteger xsInteger) {
            return xsInteger.getValue();
        }
        if (xmlObject instanceof XSURI xsUri) {
            return xsUri.getURI();
        }
        if (xmlObject instanceof XSBoolean xsBoolean) {
            return xsBoolean.getValue() != null ? xsBoolean.getValue().getValue() : null;
        }
        if (xmlObject instanceof XSDateTime xsDateTime) {
            return xsDateTime.getValue();
        }
        if (xmlObject instanceof XSAny xsAny) {
            return xsAny.getTextContent();
        }
        return null;
    }

    private static List<String> extractSessionIndexes(Assertion assertion) {
        List<String> sessionIndexes = new ArrayList<>();
        for (AuthnStatement statement : assertion.getAuthnStatements()) {
            if (statement.getSessionIndex() != null) {
                sessionIndexes.add(statement.getSessionIndex());
            }
        }
        return sessionIndexes;
    }
}
