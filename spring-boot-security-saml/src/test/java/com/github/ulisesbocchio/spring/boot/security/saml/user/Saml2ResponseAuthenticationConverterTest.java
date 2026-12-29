package com.github.ulisesbocchio.spring.boot.security.saml.user;

import com.github.ulisesbocchio.spring.boot.security.saml.properties.SamlSsoProperties;
import org.junit.jupiter.api.Test;
import org.opensaml.core.xml.config.XMLObjectProviderRegistrySupport;
import org.opensaml.saml.saml2.core.Assertion;
import org.opensaml.saml.saml2.core.NameID;
import org.opensaml.saml.saml2.core.Response;
import org.opensaml.saml.saml2.core.Subject;
import org.springframework.security.authentication.AbstractAuthenticationToken;
import org.springframework.security.authentication.DisabledException;
import org.springframework.security.authentication.LockedException;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.userdetails.User;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.security.saml2.core.OpenSamlInitializationService;
import org.springframework.security.saml2.core.Saml2ErrorCodes;
import org.springframework.security.saml2.provider.service.authentication.Saml2AssertionAuthentication;
import org.springframework.security.saml2.provider.service.authentication.Saml2AuthenticationException;
import org.springframework.security.saml2.provider.service.authentication.Saml2AuthenticationToken;
import org.springframework.security.saml2.provider.service.authentication.Saml2ResponseAssertion;
import org.springframework.security.saml2.provider.service.registration.RelyingPartyRegistration;

import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class Saml2ResponseAuthenticationConverterTest {

    @Test
    void mapsAssertionIntoSaml2UserDetailsAndPreservesCredentials() {
        SamlSsoProperties.UserProperties props = new SamlSsoProperties.UserProperties();
        props.setUsernameAttribute("email");
        props.setAuthorityAttributes(List.of("groups"));

        var converter = new Saml2ResponseAuthenticationConverter(
                new DefaultSaml2AuthoritiesExtractor(props),
                new DefaultSaml2UserDetailsMapper(props.getUsernameAttribute(), null)
        );

        Saml2ResponseAssertion assertion = Saml2ResponseAssertion.withResponseValue("<saml2p:Response/>")
                .nameId("sub-123")
                .sessionIndexes(List.of("sess-99"))
                .attributes(Map.of(
                        "email", List.of("alice@example.org"),
                        "groups", List.of("finance", "admins")
                ))
                .build();
        Saml2AssertionAuthentication base = new Saml2AssertionAuthentication(
                "sub-123", assertion, List.of(new SimpleGrantedAuthority("ROLE_USER")), "okta");

        Saml2AssertionAuthentication mapped = converter.convertAuthentication(base);

        assertThat(mapped.getPrincipal()).isInstanceOf(Saml2UserDetails.class);
        Saml2UserDetails user = (Saml2UserDetails) mapped.getPrincipal();
        assertThat(user.getUsername()).isEqualTo("alice@example.org");
        assertThat(user.getRegistrationId()).isEqualTo("okta");
        assertThat(user.getSessionIndexes()).containsExactly("sess-99");
        assertThat(mapped.getCredentials()).isSameAs(assertion);
        assertThat(mapped.getAuthorities())
                .extracting(GrantedAuthority::getAuthority)
                .containsExactly("ROLE_FINANCE", "ROLE_ADMINS", "ROLE_USER");
    }

    @Test
    void bridgesUserDetailsServiceAndRejectsDisabledOrLockedAccounts() {
        SamlSsoProperties.UserProperties props = new SamlSsoProperties.UserProperties();
        props.setAuthorityAttributes(List.of("groups"));

        UserDetailsService uds = username -> switch (username) {
            case "active" -> User.withUsername("active").password("").roles("LOCAL_ADMIN").build();
            case "disabled" -> User.withUsername("disabled").password("").roles("USER").disabled(true).build();
            case "locked" -> User.withUsername("locked").password("").roles("USER").accountLocked(true).build();
            default -> throw new IllegalArgumentException("unknown");
        };

        var converter = new Saml2ResponseAuthenticationConverter(
                new DefaultSaml2AuthoritiesExtractor(props),
                new DefaultSaml2UserDetailsMapper(null, uds)
        );

        Saml2AssertionAuthentication activeAuth = converter.convertAuthentication(baseAuth("active", Map.of("groups", List.of("idp_ops"))));
        assertThat(activeAuth.getAuthorities())
                .extracting(GrantedAuthority::getAuthority)
                .contains("ROLE_IDP_OPS", "ROLE_LOCAL_ADMIN", "ROLE_USER");

        assertThatThrownBy(() -> converter.convertAuthentication(baseAuth("disabled", Map.of())))
                .isInstanceOf(DisabledException.class);
        assertThatThrownBy(() -> converter.convertAuthentication(baseAuth("locked", Map.of())))
                .isInstanceOf(LockedException.class);
    }

    @Test
    void rejectsMissingNameIdWithSaml2AuthenticationExceptionInsteadOfNpe() {
        OpenSamlInitializationService.initialize();
        SamlSsoProperties.UserProperties props = new SamlSsoProperties.UserProperties();
        var converter = new Saml2ResponseAuthenticationConverter(
                new DefaultSaml2AuthoritiesExtractor(props),
                new DefaultSaml2UserDetailsMapper(null, null)
        );

        Saml2ResponseAssertion blankAssertion = Saml2ResponseAssertion.withResponseValue("<saml2p:Response/>")
                .nameId("   ")
                .attributes(Map.of())
                .build();
        Saml2AssertionAuthentication base = new Saml2AssertionAuthentication(
                "   ", blankAssertion, List.of(new SimpleGrantedAuthority("ROLE_USER")), "demo");

        assertThatThrownBy(() -> converter.convertAuthentication(base))
                .isInstanceOf(Saml2AuthenticationException.class)
                .satisfies(ex -> assertThat(((Saml2AuthenticationException) ex).getSaml2Error().getErrorCode())
                        .isEqualTo(Saml2ErrorCodes.USERNAME_NOT_FOUND));

        Response noNameIdResponse = buildOpenSamlResponse(new Assertion[]{buildAssertion(null)});
        assertThatThrownBy(() -> converter.convertResponse(noNameIdResponse, saml2Token()))
                .isInstanceOf(Saml2AuthenticationException.class)
                .satisfies(ex -> assertThat(((Saml2AuthenticationException) ex).getSaml2Error().getErrorCode())
                        .isEqualTo(Saml2ErrorCodes.USERNAME_NOT_FOUND));

        Response multiAssertionResponse = buildOpenSamlResponse(
                new Assertion[]{buildAssertion(null), buildAssertion("second-assertion-user")});
        AbstractAuthenticationToken mapped = converter.convertResponse(multiAssertionResponse, saml2Token());
        assertThat(mapped).isNotNull();
        assertThat(mapped.getName()).isEqualTo("second-assertion-user");
    }

    private static Response buildOpenSamlResponse(Assertion[] assertions) {
        var factory = XMLObjectProviderRegistrySupport.getBuilderFactory();
        Response response = (Response) factory.getBuilder(Response.DEFAULT_ELEMENT_NAME)
                .buildObject(Response.DEFAULT_ELEMENT_NAME);
        for (Assertion a : assertions) {
            response.getAssertions().add(a);
        }
        return response;
    }

    private static Assertion buildAssertion(String nameIdValue) {
        var factory = XMLObjectProviderRegistrySupport.getBuilderFactory();
        Assertion assertion = (Assertion) factory.getBuilder(Assertion.DEFAULT_ELEMENT_NAME)
                .buildObject(Assertion.DEFAULT_ELEMENT_NAME);
        if (nameIdValue != null) {
            Subject subject = (Subject) factory.getBuilder(Subject.DEFAULT_ELEMENT_NAME)
                    .buildObject(Subject.DEFAULT_ELEMENT_NAME);
            NameID nameId = (NameID) factory.getBuilder(NameID.DEFAULT_ELEMENT_NAME)
                    .buildObject(NameID.DEFAULT_ELEMENT_NAME);
            nameId.setValue(nameIdValue);
            subject.setNameID(nameId);
            assertion.setSubject(subject);
        }
        return assertion;
    }

    private static Saml2AuthenticationToken saml2Token() {
        RelyingPartyRegistration reg = RelyingPartyRegistration.withRegistrationId("demo")
                .entityId("https://sp.example.org/demo")
                .assertionConsumerServiceLocation("https://sp.example.org/login/saml2/sso/demo")
                .assertingPartyMetadata(p -> p
                        .entityId("https://idp.example.org")
                        .singleSignOnServiceLocation("https://idp.example.org/sso")
                        .wantAuthnRequestsSigned(false))
                .build();
        return new Saml2AuthenticationToken(reg, "<saml2p:Response/>");
    }

    private static Saml2AssertionAuthentication baseAuth(String nameId, Map<String, List<Object>> attrs) {
        Saml2ResponseAssertion assertion = Saml2ResponseAssertion.withResponseValue("<saml2p:Response/>")
                .nameId(nameId)
                .attributes(attrs)
                .build();
        return new Saml2AssertionAuthentication(nameId, assertion, List.of(new SimpleGrantedAuthority("ROLE_USER")), "demo");
    }
}
