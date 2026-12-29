package com.github.ulisesbocchio.spring.boot.security.saml.aot;

import com.github.ulisesbocchio.spring.boot.security.saml.discovery.IdentityProviderSummary;
import com.github.ulisesbocchio.spring.boot.security.saml.properties.SamlSsoProperties;
import com.github.ulisesbocchio.spring.boot.security.saml.user.Saml2UserDetails;
import org.junit.jupiter.api.Test;
import org.springframework.aot.hint.RuntimeHints;
import org.springframework.aot.hint.predicate.RuntimeHintsPredicates;

import static org.assertj.core.api.Assertions.assertThat;

class SamlServiceProviderRuntimeHintsTest {

    @Test
    void registersReflectionHintsForSamlTypes() {
        RuntimeHints hints = new RuntimeHints();
        new SamlServiceProviderRuntimeHints().registerHints(hints, getClass().getClassLoader());

        assertThat(RuntimeHintsPredicates.reflection().onType(Saml2UserDetails.class)).accepts(hints);
        assertThat(RuntimeHintsPredicates.reflection().onType(IdentityProviderSummary.class)).accepts(hints);
        assertThat(RuntimeHintsPredicates.reflection().onType(SamlSsoProperties.class)).accepts(hints);
    }
}
