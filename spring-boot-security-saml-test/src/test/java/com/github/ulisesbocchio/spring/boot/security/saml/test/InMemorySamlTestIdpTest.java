package com.github.ulisesbocchio.spring.boot.security.saml.test;

import com.github.ulisesbocchio.spring.boot.security.saml.annotation.EnableSAMLSSO;
import com.github.ulisesbocchio.spring.boot.security.saml.annotation.SAMLUser;
import com.github.ulisesbocchio.spring.boot.security.saml.user.Saml2UserDetails;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.SpringBootConfiguration;
import org.springframework.boot.autoconfigure.EnableAutoConfiguration;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.context.annotation.Bean;
import org.springframework.mock.web.MockHttpSession;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.saml2.provider.service.registration.InMemoryRelyingPartyRegistrationRepository;
import org.springframework.security.saml2.provider.service.registration.RelyingPartyRegistrationRepository;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;

import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.stream.Collectors;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@SpringBootTest(
        classes = InMemorySamlTestIdpTest.TestSpApp.class,
        properties = {
                "saml.sso.default-success-url=/profile",
                "saml.sso.user.authority-attributes[0]=groups",
                "saml.sso.user.username-attribute=email"
        }
)
@AutoConfigureMockMvc
class InMemorySamlTestIdpTest {

    @Autowired
    private MockMvc mockMvc;

    @Autowired
    private InMemorySamlTestIdp idp;

    @Autowired
    private SamlTestCredentials spCredentials;

    @Test
    void executesFullEndToEndSignedSpInitiatedSsoHandshake() throws Exception {
        // 1. SP initiates AuthnRequest
        Saml2MockMvcHelper.AuthnRequestCapture capture = Saml2MockMvcHelper.initiatePostSso(mockMvc, "demo");
        assertThat(capture.requestId()).isNotBlank();
        assertThat(capture.authnRequestXml()).contains("AuthnRequest");

        // 2. Test IdP signs SAML Response bound to the captured InResponseTo ID
        String samlResponse = idp.responseBuilder()
                .nameId("sub-42")
                .audience("http://localhost/saml2/service-provider-metadata/demo")
                .destination("http://localhost/login/saml2/sso/demo")
                .inResponseTo(capture.requestId())
                .attribute("email", "alice@example.org")
                .attribute("groups", "admins", "platform")
                .buildBase64();

        // 3. POST SAMLResponse to Spring Security's real ACS filter
        MvcResult acsResult = Saml2MockMvcHelper.postSamlResponse(
                mockMvc, "/login/saml2/sso/demo", samlResponse, capture.relayState(), capture.session());
        assertThat(acsResult.getResponse().getStatus()).isEqualTo(302);
        assertThat(acsResult.getResponse().getRedirectedUrl()).isEqualTo("/profile");

        // 4. Access protected controller with authenticated session and verify @SAMLUser + roles
        MockHttpSession authenticatedSession = (MockHttpSession) acsResult.getRequest().getSession(false);
        assertThat(authenticatedSession).isNotNull();

        mockMvc.perform(get("/profile").session(authenticatedSession))
                .andExpect(status().isOk())
                .andExpect(content().string("alice@example.org|[ROLE_ADMINS, ROLE_PLATFORM, ROLE_USER]"));
    }

    @Test
    void executesFullEndToEndEncryptedAndSignedAssertionFlow() throws Exception {
        Saml2MockMvcHelper.AuthnRequestCapture capture = Saml2MockMvcHelper.initiatePostSso(mockMvc, "demo");

        String encryptedResponse = idp.responseBuilder()
                .nameId("sub-99")
                .audience("http://localhost/saml2/service-provider-metadata/demo")
                .destination("http://localhost/login/saml2/sso/demo")
                .inResponseTo(capture.requestId())
                .attribute("email", "bob@example.org")
                .attribute("groups", "security")
                .encryptAssertionFor(spCredentials.certificate())
                .buildBase64();

        assertThat(new String(Base64.getDecoder().decode(encryptedResponse), StandardCharsets.UTF_8))
                .contains("EncryptedAssertion")
                .doesNotContain("bob@example.org");

        MvcResult acsResult = Saml2MockMvcHelper.postSamlResponse(
                mockMvc, "/login/saml2/sso/demo", encryptedResponse, capture.relayState(), capture.session());
        assertThat(acsResult.getResponse().getStatus()).isEqualTo(302);
        assertThat(acsResult.getResponse().getRedirectedUrl()).isEqualTo("/profile");

        MockHttpSession authenticatedSession = (MockHttpSession) acsResult.getRequest().getSession(false);
        mockMvc.perform(get("/profile").session(authenticatedSession))
                .andExpect(status().isOk())
                .andExpect(content().string("bob@example.org|[ROLE_SECURITY, ROLE_USER]"));
    }

    @Test
    void rejectsTamperedSignatureAndGeneratesValidIdpMetadataXml() throws Exception {
        assertThat(idp.metadataXml())
                .contains("EntityDescriptor")
                .contains(idp.entityId())
                .contains("X509Certificate");

        Saml2MockMvcHelper.AuthnRequestCapture capture = Saml2MockMvcHelper.initiatePostSso(mockMvc, "demo");
        String xml = idp.responseBuilder()
                .nameId("sub-1")
                .audience("http://localhost/saml2/service-provider-metadata/demo")
                .destination("http://localhost/login/saml2/sso/demo")
                .inResponseTo(capture.requestId())
                .attribute("email", "alice@example.org")
                .buildXml();

        // Tamper with email attribute after signing — OpenSAML 5 must reject the invalid signature
        String tampered = xml.replace("alice@example.org", "attacker@evil.org");
        String encodedTampered = Base64.getEncoder().encodeToString(tampered.getBytes(StandardCharsets.UTF_8));

        MvcResult acsResult = Saml2MockMvcHelper.postSamlResponse(
                mockMvc, "/login/saml2/sso/demo", encodedTampered, capture.relayState(), capture.session());
        assertThat(acsResult.getResponse().getRedirectedUrl()).isNotEqualTo("/profile");
    }

    @SpringBootConfiguration
    @EnableAutoConfiguration
    @EnableSAMLSSO
    static class TestSpApp {

        @Bean
        InMemorySamlTestIdp inMemorySamlTestIdp() {
            return InMemorySamlTestIdp.create("https://test-idp.example.org");
        }

        @Bean
        SamlTestCredentials spCredentials() {
            return SamlTestCredentials.generateRsa("CN=test-sp");
        }

        @Bean
        RelyingPartyRegistrationRepository relyingPartyRegistrationRepository(
                InMemorySamlTestIdp idp, SamlTestCredentials spCredentials) {
            return new InMemoryRelyingPartyRegistrationRepository(idp.relyingPartyRegistration("demo", spCredentials));
        }

        @RestController
        static class ProfileController {

            @GetMapping("/profile")
            String profile(@SAMLUser(required = true) Saml2UserDetails user) {
                String roles = user.getAuthorities().stream()
                        .map(GrantedAuthority::getAuthority)
                        .collect(Collectors.joining(", ", "[", "]"));
                return user.getUsername() + "|" + roles;
            }
        }
    }
}
