package com.github.ulisesbocchio.spring.boot.security.saml.web;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class RedirectUrlValidatorTest {

    @ParameterizedTest
    @ValueSource(strings = {"/", "/home", "/idpselection", "/app/dashboard?tab=1"})
    void allowsSafeRelativePaths(String path) {
        assertThat(RedirectUrlValidator.validate(path, "saml.sso.default-success-url", List.of()))
                .isEqualTo(path);
    }

    @ParameterizedTest
    @ValueSource(strings = {
            "//evil.example/phish",
            "/\\evil.example/phish",
            "http://app.example.com/home",
            "https://evil.example/home",
            "javascript:alert(1)",
            "/home\r\nSet-Cookie: evil=1"
    })
    void rejectsOpenRedirectsAndControlCharacters(String unsafe) {
        assertThatThrownBy(() -> RedirectUrlValidator.validate(unsafe, "saml.sso.default-success-url", List.of("app.example.com")))
                .isInstanceOf(IllegalArgumentException.class);
    }

    @Test
    void allowsAllowlistedHttpsAbsoluteUrls() {
        assertThat(RedirectUrlValidator.validate(
                "https://app.example.com/after-login",
                "saml.sso.default-success-url",
                List.of("app.example.com")
        )).isEqualTo("https://app.example.com/after-login");
    }
}
