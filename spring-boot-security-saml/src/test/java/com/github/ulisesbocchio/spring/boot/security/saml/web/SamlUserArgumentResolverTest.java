package com.github.ulisesbocchio.spring.boot.security.saml.web;

import com.github.ulisesbocchio.spring.boot.security.saml.annotation.SAMLUser;
import com.github.ulisesbocchio.spring.boot.security.saml.user.Saml2UserDetails;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.saml2.provider.service.authentication.Saml2AssertionAuthentication;
import org.springframework.security.saml2.provider.service.authentication.Saml2ResponseAssertion;
import org.springframework.security.saml2.provider.service.authentication.Saml2ResponseAssertionAccessor;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

class SamlUserArgumentResolverTest {

    private MockMvc mockMvc;

    @BeforeEach
    void setUp() {
        mockMvc = MockMvcBuilders.standaloneSetup(new TestController())
                .setCustomArgumentResolvers(new SamlUserArgumentResolver())
                .build();
    }

    @AfterEach
    void tearDown() {
        SecurityContextHolder.clearContext();
    }

    @Test
    void resolvesSamlUserTypesWhenAuthenticated() throws Exception {
        Saml2ResponseAssertion assertion = Saml2ResponseAssertion.withResponseValue("<saml2p:Response/>")
                .nameId("alice@example.org")
                .attributes(Map.of("dept", List.of("engineering")))
                .build();
        Saml2UserDetails user = new Saml2UserDetails(
                "alice@example.org", "okta", assertion.getAttributes(), List.of(),
                List.of(new SimpleGrantedAuthority("ROLE_USER")));
        SecurityContextHolder.getContext().setAuthentication(
                new Saml2AssertionAuthentication(user, assertion, user.getAuthorities(), "okta"));

        mockMvc.perform(get("/user-details"))
                .andExpect(status().isOk())
                .andExpect(content().string("alice@example.org:engineering"));

        mockMvc.perform(get("/username"))
                .andExpect(status().isOk())
                .andExpect(content().string("alice@example.org"));

        mockMvc.perform(get("/assertion"))
                .andExpect(status().isOk())
                .andExpect(content().string("alice@example.org"));
    }

    @Test
    void returnsNullForOptionalAndThrowsForRequiredWhenUnauthenticated() throws Exception {
        SecurityContextHolder.clearContext();

        mockMvc.perform(get("/optional"))
                .andExpect(status().isOk())
                .andExpect(content().string("none"));

        assertThatThrownBy(() -> mockMvc.perform(get("/required")))
                .hasCauseInstanceOf(AccessDeniedException.class);
    }

    @RestController
    static class TestController {

        @GetMapping("/user-details")
        String userDetails(@SAMLUser Saml2UserDetails user) {
            return user.getUsername() + ":" + user.getFirstAttributeAsString("dept").orElse("");
        }

        @GetMapping("/username")
        String username(@SAMLUser String name) {
            return name;
        }

        @GetMapping("/assertion")
        String assertion(@SAMLUser Saml2ResponseAssertionAccessor accessor) {
            return accessor.getNameId();
        }

        @GetMapping("/optional")
        String optional(@SAMLUser Saml2UserDetails user) {
            return user == null ? "none" : user.getUsername();
        }

        @GetMapping("/required")
        String required(@SAMLUser(required = true) Saml2UserDetails user) {
            return user.getUsername();
        }
    }
}
