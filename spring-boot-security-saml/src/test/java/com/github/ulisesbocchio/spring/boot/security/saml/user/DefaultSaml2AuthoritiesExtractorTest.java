package com.github.ulisesbocchio.spring.boot.security.saml.user;

import com.github.ulisesbocchio.spring.boot.security.saml.properties.SamlSsoProperties;
import org.junit.jupiter.api.Test;
import org.springframework.security.core.GrantedAuthority;

import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;

class DefaultSaml2AuthoritiesExtractorTest {

    @Test
    void extractsNormalizesAndDeduplicatesAuthoritiesWithoutDoublePrefix() {
        SamlSsoProperties.UserProperties props = new SamlSsoProperties.UserProperties();
        props.setAuthorityAttributes(List.of("groups", "roles"));
        props.setAuthorityPrefix("ROLE_");
        props.setUppercaseAuthorities(true);
        props.setDefaultAuthorities(List.of("ROLE_USER"));
        props.setIncludeDefaultAuthorities(true);

        DefaultSaml2AuthoritiesExtractor extractor = new DefaultSaml2AuthoritiesExtractor(props);
        var authorities = extractor.extractAuthorities("okta", "alice", Map.of(
                "groups", List.of("admin", "ROLE_AUDITOR", "  ", "admin"),
                "roles", List.of("ops")
        ));

        assertThat(authorities)
                .extracting(GrantedAuthority::getAuthority)
                .containsExactly("ROLE_ADMIN", "ROLE_AUDITOR", "ROLE_OPS", "ROLE_USER");
    }

    @Test
    void enforcesAllowlistAndOptionalDefaultFallback() {
        SamlSsoProperties.UserProperties props = new SamlSsoProperties.UserProperties();
        props.setAuthorityAttributes(List.of("groups"));
        props.setAllowedAuthorities(List.of("admin", "ROLE_EDITOR"));
        props.setIncludeDefaultAuthorities(false);
        props.setDefaultAuthorities(List.of("ROLE_GUEST"));

        DefaultSaml2AuthoritiesExtractor extractor = new DefaultSaml2AuthoritiesExtractor(props);

        var allowed = extractor.extractAuthorities("okta", "alice", Map.of(
                "groups", List.of("admin", "superuser", "editor")
        ));
        assertThat(allowed)
                .extracting(GrantedAuthority::getAuthority)
                .containsExactly("ROLE_ADMIN", "ROLE_EDITOR");

        var fallback = extractor.extractAuthorities("okta", "bob", Map.of(
                "groups", List.of("untrusted")
        ));
        assertThat(fallback)
                .extracting(GrantedAuthority::getAuthority)
                .containsExactly("ROLE_GUEST");
    }

    @Test
    void nonEmptyAllowlistWithOnlyBlankEntriesFailsClosed() {
        SamlSsoProperties.UserProperties props = new SamlSsoProperties.UserProperties();
        props.setAuthorityAttributes(List.of("groups"));
        props.setAllowedAuthorities(List.of("   ", ""));
        props.setIncludeDefaultAuthorities(false);
        props.setDefaultAuthorities(List.of());

        DefaultSaml2AuthoritiesExtractor extractor = new DefaultSaml2AuthoritiesExtractor(props);
        var granted = extractor.extractAuthorities("okta", "alice", Map.of(
                "groups", List.of("admin", "superuser")
        ));
        assertThat(granted).isEmpty();
    }
}
