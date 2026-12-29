package com.github.ulisesbocchio.spring.boot.security.saml.starter;

import com.github.ulisesbocchio.spring.boot.security.saml.annotation.SAMLUser;
import com.github.ulisesbocchio.spring.boot.security.saml.configuration.SamlServiceProviderAutoConfiguration;
import com.github.ulisesbocchio.spring.boot.security.saml.user.Saml2UserDetails;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.SpringBootConfiguration;
import org.springframework.boot.autoconfigure.EnableAutoConfiguration;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.context.ApplicationContext;
import org.springframework.context.annotation.Bean;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.saml2.provider.service.authentication.Saml2AssertionAuthentication;
import org.springframework.security.saml2.provider.service.authentication.Saml2ResponseAssertion;
import org.springframework.security.saml2.provider.service.registration.InMemoryRelyingPartyRegistrationRepository;
import org.springframework.security.saml2.provider.service.registration.RelyingPartyRegistration;
import org.springframework.security.saml2.provider.service.registration.RelyingPartyRegistrationRepository;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.hamcrest.Matchers.containsString;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.authentication;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@SpringBootTest(
        classes = SamlStarterAutoConfigurationTest.TestApp.class,
        properties = {
                "saml.sso.default-success-url=/home",
                "saml.sso.permit-all-paths[0]=/",
                "saml.sso.permit-all-paths[1]=/error"
        }
)
@AutoConfigureMockMvc
class SamlStarterAutoConfigurationTest {

    @Autowired
    private ApplicationContext context;

    @Autowired
    private MockMvc mockMvc;

    @Test
    void starterAutoConfiguresFilterChainAndMetadataEndpoint() throws Exception {
        assertThat(context.getBean(SamlServiceProviderAutoConfiguration.class)).isNotNull();
        assertThat(context.containsBean("samlServiceProviderSecurityFilterChain")).isTrue();

        mockMvc.perform(get("/"))
                .andExpect(status().isOk())
                .andExpect(content().string("public"));

        mockMvc.perform(get("/home"))
                .andExpect(status().is3xxRedirection())
                .andExpect(header().string("Location", containsString("/saml2/authenticate?registrationId=demo")));

        mockMvc.perform(get("/saml2/service-provider-metadata/demo"))
                .andExpect(status().isOk())
                .andExpect(content().string(containsString("EntityDescriptor")))
                .andExpect(content().string(containsString("AssertionConsumerService")));

        Saml2ResponseAssertion assertion = Saml2ResponseAssertion.withResponseValue("<saml2p:Response/>")
                .nameId("alice@example.org")
                .attributes(Map.of("team", List.of("platform")))
                .build();
        Saml2AssertionAuthentication auth = new Saml2AssertionAuthentication(
                "alice@example.org", assertion, List.of(new SimpleGrantedAuthority("ROLE_USER")), "demo");

        mockMvc.perform(get("/me").with(authentication(auth)))
                .andExpect(status().isOk())
                .andExpect(content().string("alice@example.org/platform"));
    }

    @SpringBootConfiguration
    @EnableAutoConfiguration
    static class TestApp {

        @Bean
        RelyingPartyRegistrationRepository relyingPartyRegistrationRepository() {
            RelyingPartyRegistration registration = RelyingPartyRegistration.withRegistrationId("demo")
                    .entityId("{baseUrl}/saml2/service-provider-metadata/{registrationId}")
                    .assertionConsumerServiceLocation("{baseUrl}/login/saml2/sso/{registrationId}")
                    .assertingPartyMetadata(party -> party
                            .entityId("https://idp.example.org/metadata")
                            .singleSignOnServiceLocation("https://idp.example.org/sso")
                            .wantAuthnRequestsSigned(false)
                    )
                    .build();
            return new InMemoryRelyingPartyRegistrationRepository(registration);
        }

        @RestController
        static class TestController {
            @GetMapping("/")
            String root() {
                return "public";
            }

            @GetMapping("/home")
            String home() {
                return "secured";
            }

            @GetMapping("/me")
            String me(@SAMLUser Saml2UserDetails user) {
                return user.getUsername() + "/" + user.getFirstAttributeAsString("team").orElse("");
            }
        }
    }
}
