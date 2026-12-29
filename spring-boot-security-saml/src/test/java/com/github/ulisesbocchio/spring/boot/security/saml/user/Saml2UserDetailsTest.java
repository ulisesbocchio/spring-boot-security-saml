package com.github.ulisesbocchio.spring.boot.security.saml.user;

import org.junit.jupiter.api.Test;
import org.springframework.security.core.authority.SimpleGrantedAuthority;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.ObjectInputStream;
import java.io.ObjectOutputStream;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class Saml2UserDetailsTest {

    @Test
    void preservesMultiValuedAttributesImmutablyAndRedactsToString() {
        List<Object> mutableGroups = new ArrayList<>(List.of("admins", "devs"));
        Map<String, List<Object>> mutableAttrs = new HashMap<>();
        mutableAttrs.put("groups", mutableGroups);
        mutableAttrs.put("ssn", List.of("123-45-6789"));

        Saml2UserDetails user = new Saml2UserDetails(
                "alice@example.org",
                "okta",
                mutableAttrs,
                List.of("sess-1"),
                List.of(new SimpleGrantedAuthority("ROLE_ADMIN"))
        );

        // Mutating original collections must not mutate Saml2UserDetails
        mutableGroups.add("mutated");
        mutableAttrs.put("injected", List.of("bad"));

        assertThat(user.getUsername()).isEqualTo("alice@example.org");
        assertThat(user.getName()).isEqualTo("alice@example.org");
        assertThat(user.getPassword()).isEmpty();
        assertThat(user.getRegistrationId()).isEqualTo("okta");
        assertThat(user.getAttributeAsStrings("groups")).containsExactly("admins", "devs");
        assertThat(user.getFirstAttributeAsString("groups")).contains("admins");
        assertThat(user.getAttribute("injected")).isEmpty();
        assertThat(user.getSessionIndexes()).containsExactly("sess-1");

        assertThatThrownBy(() -> user.getAttributes().put("x", List.of()))
                .isInstanceOf(UnsupportedOperationException.class);
        assertThatThrownBy(() -> user.getAttribute("groups").add("x"))
                .isInstanceOf(UnsupportedOperationException.class);

        // toString must never expose sensitive attribute values
        assertThat(user.toString()).doesNotContain("123-45-6789");
        assertThat(user.toString()).contains("alice@example.org").contains("attributeCount=2");
    }

    @Test
    void supportsJavaSerializationForHttpSession() throws Exception {
        Saml2UserDetails original = new Saml2UserDetails(
                "bob@example.org",
                "demo",
                Map.of("email", List.of("bob@example.org")),
                List.of("idx-42"),
                List.of(new SimpleGrantedAuthority("ROLE_USER"))
        );

        ByteArrayOutputStream baos = new ByteArrayOutputStream();
        try (ObjectOutputStream oos = new ObjectOutputStream(baos)) {
            oos.writeObject(original);
        }
        try (ObjectInputStream ois = new ObjectInputStream(new ByteArrayInputStream(baos.toByteArray()))) {
            Saml2UserDetails deserialized = (Saml2UserDetails) ois.readObject();
            assertThat(deserialized).isEqualTo(original);
        }
    }

    @Test
    void equalsAndHashCodeUseStableIdentityFieldsAcrossSessions() {
        Saml2UserDetails session1 = new Saml2UserDetails(
                "alice@example.org", "sub-123", "okta",
                Map.of("login", List.of("1")), List.of("sess-1"),
                List.of(new SimpleGrantedAuthority("ROLE_USER")), true, true, true, true);
        Saml2UserDetails session2 = new Saml2UserDetails(
                "alice@example.org", "sub-123", "okta",
                Map.of("login", List.of("2")), List.of("sess-2"),
                List.of(new SimpleGrantedAuthority("ROLE_ADMIN")), true, true, true, true);
        Saml2UserDetails otherIdp = new Saml2UserDetails(
                "alice@example.org", "sub-123", "entra",
                Map.of(), List.of("sess-3"), List.of(), true, true, true, true);

        assertThat(session1).isEqualTo(session2);
        assertThat(session1.hashCode()).isEqualTo(session2.hashCode());
        assertThat(session1.getNameId()).isEqualTo("sub-123");
        assertThat(session1).isNotEqualTo(otherIdp);
    }
}
