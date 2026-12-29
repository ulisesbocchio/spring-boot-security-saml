package com.github.ulisesbocchio.spring.boot.security.saml.credential;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class KeyResourceLocationsTest {

    @ParameterizedTest
    @ValueSource(strings = {
            "classpath:keys/sp.pem",
            "classpath:/keys/sp.der",
            "classpath*:keys/sp.pem",
            "file:/etc/saml/sp.pem",
            "file:///etc/saml/sp.pem",
            "file://localhost/etc/saml/sp.pem",
            "/var/run/secrets/sp.key",
            "keys/relative.p12",
            "C:\\keys\\sp.pem",
            "D:/keys/sp.p12"
    })
    void allowsSafeLocalLocations(String location) {
        assertThat(KeyResourceLocations.validate(location)).isEqualTo(location);
    }

    @ParameterizedTest
    @ValueSource(strings = {
            "http://example.com/sp.key",
            "https://example.com/sp.key",
            "ftp://example.com/sp.key",
            "jar:file:/tmp/evil.jar!/sp.key",
            "file://attacker.example/share/sp.key",
            "file:////attacker.example/share/sp.key",
            "file:///%5c%5cattacker.example/share/sp.key",
            "file:/%5C%5Cattacker.example/share/sp.key",
            "ldap://evil.example/key",
            "mailto:ops@example.com"
    })
    void rejectsRemoteOrDisallowedSchemes(String location) {
        assertThatThrownBy(() -> KeyResourceLocations.validate(location))
                .isInstanceOf(Saml2CredentialException.class);
    }

    @Test
    void rejectsBlankAndControlCharacterLocations() {
        assertThatThrownBy(() -> KeyResourceLocations.validate(null))
                .isInstanceOf(Saml2CredentialException.class);
        assertThatThrownBy(() -> KeyResourceLocations.validate("   "))
                .isInstanceOf(Saml2CredentialException.class);
        assertThatThrownBy(() -> KeyResourceLocations.validate("classpath:key\n.pem"))
                .isInstanceOf(Saml2CredentialException.class);
    }
}
