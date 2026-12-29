package com.github.ulisesbocchio.spring.boot.security.saml.metadata;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class MetadataUriValidatorTest {

    @ParameterizedTest
    @ValueSource(strings = {
            "https://idp.example.com/saml/metadata",
            "classpath:idp-metadata.xml",
            "file:/etc/saml/idp-metadata.xml",
            "file:///etc/saml/idp-metadata.xml"
    })
    void allowsHttpsAndSafeLocalMetadataUris(String uri) {
        assertThat(MetadataUriValidator.validate(uri)).isEqualTo(uri);
    }

    @ParameterizedTest
    @ValueSource(strings = {
            "http://idp.example.com/metadata",
            "https://169.254.169.254/latest/meta-data/",
            "https://2852039166/latest/meta-data/",
            "https://0xa9fea9fe/latest/meta-data/",
            "https://0251.0376.0251.0376/latest/meta-data/",
            "https://[::ffff:169.254.169.254]/latest/meta-data/",
            "https://[fd00:ec2::254]/latest/meta-data/",
            "https://metadata.google.internal/computeMetadata/v1/",
            "https://metadata.google.internal./computeMetadata/v1/",
            "https://user:pass@idp.example.com/metadata",
            "https://[fe80::1]/metadata",
            "ftp://idp.example.com/metadata.xml",
            "file://attacker.example/metadata.xml"
    })
    void rejectsInsecureOrBlockedMetadataUrisByDefault(String uri) {
        assertThatThrownBy(() -> MetadataUriValidator.validate(uri))
                .isInstanceOf(IllegalArgumentException.class);
    }

    @Test
    void allowsHttpOnlyWhenExplicitlyOptedInWhileStillBlockingLinkLocal() {
        assertThat(MetadataUriValidator.validate("http://localhost:8080/idp/metadata", true))
                .isEqualTo("http://localhost:8080/idp/metadata");

        assertThatThrownBy(() -> MetadataUriValidator.validate("http://169.254.169.254/latest/meta-data/", true))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessageContaining("blocked");
    }
}
