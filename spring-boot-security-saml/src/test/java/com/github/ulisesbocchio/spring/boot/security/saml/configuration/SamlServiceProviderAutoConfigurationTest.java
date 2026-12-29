package com.github.ulisesbocchio.spring.boot.security.saml.configuration;

import com.github.ulisesbocchio.spring.boot.security.saml.configurer.SamlServiceProviderCustomizer;
import com.github.ulisesbocchio.spring.boot.security.saml.credential.Saml2CredentialLoader;
import com.github.ulisesbocchio.spring.boot.security.saml.discovery.IdpDiscoveryService;
import com.github.ulisesbocchio.spring.boot.security.saml.properties.SamlSsoProperties;
import com.github.ulisesbocchio.spring.boot.security.saml.user.Saml2UserDetails;
import org.junit.jupiter.api.Test;
import org.springframework.boot.autoconfigure.AutoConfigurations;
import org.springframework.boot.security.autoconfigure.SecurityAutoConfiguration;
import org.springframework.boot.security.autoconfigure.web.servlet.ServletWebSecurityAutoConfiguration;
import org.springframework.boot.security.saml2.autoconfigure.Saml2RelyingPartyAutoConfiguration;
import org.springframework.boot.test.context.runner.WebApplicationContextRunner;
import org.springframework.boot.webmvc.autoconfigure.DispatcherServletAutoConfiguration;
import org.springframework.boot.webmvc.autoconfigure.WebMvcAutoConfiguration;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.annotation.Order;
import org.springframework.mock.web.MockFilterChain;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.saml2.core.Saml2X509Credential;
import org.springframework.security.saml2.provider.service.authentication.Saml2AssertionAuthentication;
import org.springframework.security.saml2.provider.service.authentication.Saml2ResponseAssertion;
import org.springframework.security.saml2.provider.service.authentication.logout.Saml2LogoutRequest;
import org.springframework.security.saml2.provider.service.authentication.logout.Saml2LogoutRequestValidator;
import org.springframework.security.saml2.provider.service.authentication.logout.Saml2LogoutRequestValidatorParameters;
import org.springframework.security.saml2.provider.service.authentication.logout.Saml2LogoutValidatorResult;
import org.springframework.security.saml2.provider.service.registration.InMemoryRelyingPartyRegistrationRepository;
import org.springframework.security.saml2.provider.service.registration.RelyingPartyRegistration;
import org.springframework.security.saml2.provider.service.registration.RelyingPartyRegistrationRepository;
import org.springframework.security.saml2.provider.service.registration.Saml2MessageBinding;
import org.springframework.security.saml2.provider.service.web.Saml2MetadataFilter;
import org.springframework.security.saml2.provider.service.web.Saml2WebSsoAuthenticationRequestFilter;
import org.springframework.security.saml2.provider.service.web.authentication.Saml2AuthenticationRequestResolver;
import org.springframework.security.web.SecurityFilterChain;

import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter;
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;

import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.SecureRandom;
import java.security.cert.X509Certificate;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.Base64;
import java.util.Date;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicReference;

import static org.assertj.core.api.Assertions.assertThat;

class SamlServiceProviderAutoConfigurationTest {

    private final WebApplicationContextRunner contextRunner = new WebApplicationContextRunner()
            .withConfiguration(AutoConfigurations.of(
                    SamlServiceProviderAutoConfiguration.class,
                    Saml2RelyingPartyAutoConfiguration.class,
                    SecurityAutoConfiguration.class,
                    ServletWebSecurityAutoConfiguration.class,
                    DispatcherServletAutoConfiguration.class,
                    WebMvcAutoConfiguration.class
            ));

    @Test
    void registersDefaultFilterChainWhenRelyingPartyBeanPresent() {
        contextRunner
                .withUserConfiguration(RelyingPartyConfig.class)
                .run(context -> {
                    assertThat(context).hasSingleBean(SamlSsoProperties.class);
                    assertThat(context).hasSingleBean(Saml2CredentialLoader.class);
                    assertThat(context).hasBean("samlServiceProviderSecurityFilterChain");
                    assertThat(context).hasSingleBean(SecurityFilterChain.class);
                });
    }

    @Test
    void doesNotRegisterFilterChainWhenNoRelyingPartyConfigured() {
        contextRunner
                .run(context -> {
                    assertThat(context).hasSingleBean(SamlSsoProperties.class);
                    assertThat(context).doesNotHaveBean("samlServiceProviderSecurityFilterChain");
                });
    }

    @Test
    void backsOffWhenUserDefinesCustomSecurityFilterChain() {
        contextRunner
                .withUserConfiguration(RelyingPartyConfig.class, CustomSecurityConfig.class)
                .run(context -> {
                    assertThat(context).hasBean("customSecurityFilterChain");
                    assertThat(context).doesNotHaveBean("samlServiceProviderSecurityFilterChain");
                    assertThat(context).hasSingleBean(SecurityFilterChain.class);
                });
    }

    @Test
    void disablesAutoConfigurationWhenMasterSwitchFalse() {
        contextRunner
                .withUserConfiguration(RelyingPartyConfig.class)
                .withPropertyValues("saml.sso.enabled=false")
                .run(context -> {
                    assertThat(context).doesNotHaveBean(SamlServiceProviderAutoConfiguration.class);
                    assertThat(context).doesNotHaveBean("samlServiceProviderSecurityFilterChain");
                });
    }

    @Test
    void disablesFilterChainWhenFilterChainSwitchFalse() {
        contextRunner
                .withUserConfiguration(RelyingPartyConfig.class)
                .withPropertyValues("saml.sso.security-filter-chain-enabled=false")
                .run(context -> {
                    assertThat(context).hasSingleBean(SamlSsoProperties.class);
                    assertThat(context).doesNotHaveBean("samlServiceProviderSecurityFilterChain");
                });
    }

    @Test
    void invokesCustomizersInOrderAndBindsProperties() {
        OrderTracker tracker = new OrderTracker();
        contextRunner
                .withUserConfiguration(RelyingPartyConfig.class)
                .withBean(OrderTracker.class, () -> tracker)
                .withUserConfiguration(OrderedCustomizersConfig.class)
                .withPropertyValues(
                        "saml.sso.default-success-url=/dashboard",
                        "saml.sso.always-use-default-success-url=true",
                        "saml.sso.default-failure-url=/auth-error",
                        "saml.sso.logout-success-url=/goodbye",
                        "saml.sso.metadata-enabled=true",
                        "saml.sso.single-logout-enabled=false",
                        "saml.sso.permit-all-paths[0]=/",
                        "saml.sso.permit-all-paths[1]=/public/**"
                )
                .run(context -> {
                    assertThat(context).hasBean("samlServiceProviderSecurityFilterChain");
                    SamlSsoProperties props = context.getBean(SamlSsoProperties.class);
                    assertThat(props.getDefaultSuccessUrl()).isEqualTo("/dashboard");
                    assertThat(props.isAlwaysUseDefaultSuccessUrl()).isTrue();
                    assertThat(props.getDefaultFailureUrl()).isEqualTo("/auth-error");
                    assertThat(props.getLogoutSuccessUrl()).isEqualTo("/goodbye");
                    assertThat(props.isSingleLogoutEnabled()).isFalse();
                    assertThat(props.getPermitAllPaths()).containsExactly("/", "/public/**");
                    assertThat(tracker.entries).containsExactly("first", "second");
                });
    }

    @Test
    void wiresDiscoveryServiceAndProxyBaseUrlAndRejectsUnsafeRedirect() {
        contextRunner
                .withUserConfiguration(RelyingPartyConfig.class)
                .withPropertyValues(
                        "saml.sso.discovery.enabled=true",
                        "saml.sso.discovery.login-page=/idpselection",
                        "saml.sso.discovery.display-names.test=Test IdP",
                        "saml.sso.proxy.enabled=true",
                        "saml.sso.proxy.base-url=https://app.example.com"
                )
                .run(context -> {
                    assertThat(context).hasNotFailed();
                    assertThat(context).hasSingleBean(IdpDiscoveryService.class);
                    IdpDiscoveryService discovery = context.getBean(IdpDiscoveryService.class);
                    assertThat(discovery.listIdentityProviders())
                            .hasSize(1)
                            .first()
                            .extracting("displayName")
                            .isEqualTo("Test IdP");
                });

        contextRunner
                .withUserConfiguration(RelyingPartyConfig.class)
                .withPropertyValues("saml.sso.default-success-url=//evil.example/phish")
                .run(context -> assertThat(context).hasFailed());
    }

    @Test
    void preservesAssertionNameIdForSingleLogoutWhenUsernameAttributeOverridesUsername() throws Exception {
        KeyPairGenerator gen = KeyPairGenerator.getInstance("RSA");
        gen.initialize(2048, new SecureRandom());
        KeyPair kp = gen.generateKeyPair();
        Instant now = Instant.now();
        X509Certificate cert = new JcaX509CertificateConverter().getCertificate(
                new JcaX509v3CertificateBuilder(
                        new X500Name("CN=slo-sp"),
                        new BigInteger(128, new SecureRandom()).abs(),
                        Date.from(now.minus(1, ChronoUnit.HOURS)),
                        Date.from(now.plus(1, ChronoUnit.DAYS)),
                        new X500Name("CN=slo-sp"),
                        kp.getPublic()
                ).build(new JcaContentSignerBuilder("SHA256withRSA").build(kp.getPrivate()))
        );

        RelyingPartyRegistration registration = RelyingPartyRegistration.withRegistrationId("test")
                .entityId("https://sp.example.org/saml2/metadata")
                .assertionConsumerServiceLocation("https://sp.example.org/login/saml2/sso/test")
                .singleLogoutServiceLocation("https://sp.example.org/logout/saml2/slo")
                .signingX509Credentials(c -> c.add(Saml2X509Credential.signing(kp.getPrivate(), cert)))
                .assertingPartyMetadata(party -> party
                        .entityId("https://idp.example.org/metadata")
                        .singleSignOnServiceLocation("https://idp.example.org/sso")
                        .singleLogoutServiceLocation("https://idp.example.org/slo")
                        .singleLogoutServiceBinding(Saml2MessageBinding.POST)
                        .wantAuthnRequestsSigned(false))
                .build();

        Saml2ResponseAssertion assertion = Saml2ResponseAssertion.withResponseValue("<saml2p:Response/>")
                .nameId("opaque-idp-sub-99")
                .attributes(Map.of("email", List.of("alice@example.org")))
                .sessionIndexes(List.of("sess-1"))
                .build();
        Saml2UserDetails user = new Saml2UserDetails(
                "alice@example.org", "opaque-idp-sub-99", "test",
                assertion.getAttributes(), assertion.getSessionIndexes(),
                List.of(new SimpleGrantedAuthority("ROLE_USER")), true, true, true, true);
        Saml2AssertionAuthentication auth = new Saml2AssertionAuthentication(
                user, assertion, user.getAuthorities(), "test");

        // Outbound SLO LogoutRequest must emit opaque-idp-sub-99 (the assertion NameID), not alice@example.org
        var resolver = SamlServiceProviderAutoConfiguration.createNameIdPreservingLogoutRequestResolver(
                new InMemoryRelyingPartyRegistrationRepository(registration));
        Saml2LogoutRequest outbound = resolver.resolve(new MockHttpServletRequest("POST", "/logout"), auth);
        assertThat(outbound).isNotNull();
        String xml = new String(Base64.getDecoder().decode(outbound.getSamlRequest()), StandardCharsets.UTF_8);
        assertThat(xml).contains("opaque-idp-sub-99").doesNotContain("alice@example.org");

        // Inbound SLO validator must receive authentication with getName() == opaque-idp-sub-99
        AtomicReference<String> seenAuthName = new AtomicReference<>();
        Saml2LogoutRequestValidator validator = SamlServiceProviderAutoConfiguration
                .createNameIdPreservingLogoutRequestValidator(params -> {
                    seenAuthName.set(params.getAuthentication().getName());
                    return Saml2LogoutValidatorResult.success();
                });
        Saml2LogoutValidatorResult result = validator.validate(
                new Saml2LogoutRequestValidatorParameters(outbound, registration, auth));
        assertThat(result.hasErrors()).isFalse();
        assertThat(seenAuthName.get()).isEqualTo("opaque-idp-sub-99");
    }

    @Test
    void supportsSelectiveRouteProtectionWhenAuthorizeAnyRequestAuthenticatedIsFalse() {
        contextRunner
                .withUserConfiguration(RelyingPartyConfig.class, SelectiveAuthorizationConfig.class)
                .withPropertyValues(
                        "saml.sso.authorize-any-request-authenticated=false",
                        "saml.sso.authn-request.issuer=urn:custom:issuer",
                        "saml.sso.metadata.attribute-consuming-service.service-name=Demo SP",
                        "saml.sso.metadata.attribute-consuming-service.requested-attributes[0].name=email",
                        "saml.sso.metadata.attribute-consuming-service.requested-attributes[0].required=true"
                )
                .run(context -> {
                    assertThat(context).hasNotFailed();
                    assertThat(context).hasSingleBean(SecurityFilterChain.class);
                });
    }

    @Test
    void metadataResolverHonorsCustomizerOverriddenRepository() {
        contextRunner
                .withUserConfiguration(RelyingPartyConfig.class, OverridingRepositoryCustomizerConfig.class)
                .withPropertyValues(
                        "saml.sso.metadata.attribute-consuming-service.service-name=Overridden SP",
                        "saml.sso.metadata.attribute-consuming-service.requested-attributes[0].name=email"
                )
                .run(context -> {
                    assertThat(context).hasNotFailed();
                    SecurityFilterChain chain = context.getBean(SecurityFilterChain.class);
                    Saml2MetadataFilter metadataFilter = chain.getFilters().stream()
                            .filter(Saml2MetadataFilter.class::isInstance)
                            .map(Saml2MetadataFilter.class::cast)
                            .findFirst()
                            .orElseThrow();

                    MockHttpServletRequest request = new MockHttpServletRequest(
                            "GET", "/saml2/service-provider-metadata/overridden");
                    request.setServletPath("/saml2/service-provider-metadata/overridden");
                    MockHttpServletResponse response = new MockHttpServletResponse();
                    metadataFilter.doFilter(request, response, new MockFilterChain());

                    assertThat(response.getStatus()).isEqualTo(200);
                    assertThat(response.getContentAsString())
                            .contains("https://overridden.example.org/saml2/metadata")
                            .contains("Overridden SP")
                            .contains("email");
                });
    }

    @Test
    void preservesUserSaml2AuthenticationRequestResolverBeanWhenAuthnRequestPropertiesConfigured() {
        AtomicBoolean invoked = new AtomicBoolean(false);
        contextRunner
                .withUserConfiguration(RelyingPartyConfig.class)
                .withBean(Saml2AuthenticationRequestResolver.class, () -> new Saml2AuthenticationRequestResolver() {
                    @Override
                    public <T extends org.springframework.security.saml2.provider.service.authentication.AbstractSaml2AuthenticationRequest> T resolve(
                            jakarta.servlet.http.HttpServletRequest request) {
                        invoked.set(true);
                        return null;
                    }
                })
                .withPropertyValues("saml.sso.authn-request.issuer=urn:ignored:issuer")
                .run(context -> {
                    assertThat(context).hasNotFailed();
                    SecurityFilterChain chain = context.getBean(SecurityFilterChain.class);
                    Saml2WebSsoAuthenticationRequestFilter authnFilter = chain.getFilters().stream()
                            .filter(Saml2WebSsoAuthenticationRequestFilter.class::isInstance)
                            .map(Saml2WebSsoAuthenticationRequestFilter.class::cast)
                            .findFirst()
                            .orElseThrow();

                    MockHttpServletRequest request = new MockHttpServletRequest("GET", "/saml2/authenticate/test");
                    request.setServletPath("/saml2/authenticate/test");
                    authnFilter.doFilter(request, new MockHttpServletResponse(), new MockFilterChain());

                    assertThat(invoked.get()).isTrue();
                });
    }

    @Configuration(proxyBeanMethods = false)
    static class OverridingRepositoryCustomizerConfig {
        @Bean
        SamlServiceProviderCustomizer overridingRepositoryCustomizer() {
            RelyingPartyRegistration overridden = RelyingPartyRegistration.withRegistrationId("overridden")
                    .entityId("https://overridden.example.org/saml2/metadata")
                    .assertionConsumerServiceLocation("https://overridden.example.org/login/saml2/sso/overridden")
                    .assertingPartyMetadata(party -> party
                            .entityId("https://idp.example.org/metadata")
                            .singleSignOnServiceLocation("https://idp.example.org/sso")
                            .wantAuthnRequestsSigned(false))
                    .build();
            RelyingPartyRegistrationRepository overriddenRepo =
                    new InMemoryRelyingPartyRegistrationRepository(overridden);
            return http -> http.saml2Login(saml2 -> saml2.relyingPartyRegistrationRepository(overriddenRepo));
        }
    }

    @Configuration(proxyBeanMethods = false)
    static class SelectiveAuthorizationConfig {
        @Bean
        SamlServiceProviderCustomizer selectiveAuthCustomizer() {
            return http -> http.authorizeHttpRequests(auth -> auth
                    .requestMatchers("/api/secured/**").authenticated()
                    .anyRequest().permitAll());
        }
    }

    @Configuration(proxyBeanMethods = false)
    static class RelyingPartyConfig {
        @Bean
        RelyingPartyRegistrationRepository relyingPartyRegistrationRepository() {
            RelyingPartyRegistration registration = RelyingPartyRegistration.withRegistrationId("test")
                    .entityId("https://sp.example.org/saml2/metadata")
                    .assertionConsumerServiceLocation("https://sp.example.org/login/saml2/sso/test")
                    .assertingPartyMetadata(party -> party
                            .entityId("https://idp.example.org/metadata")
                            .singleSignOnServiceLocation("https://idp.example.org/sso")
                            .wantAuthnRequestsSigned(false)
                    )
                    .build();
            return new InMemoryRelyingPartyRegistrationRepository(registration);
        }
    }

    @Configuration(proxyBeanMethods = false)
    static class CustomSecurityConfig {
        @Bean
        SecurityFilterChain customSecurityFilterChain(HttpSecurity http) throws Exception {
            return http.authorizeHttpRequests(a -> a.anyRequest().permitAll()).build();
        }
    }

    static class OrderTracker {
        final List<String> entries = new ArrayList<>();
    }

    @Configuration(proxyBeanMethods = false)
    static class OrderedCustomizersConfig {
        @Bean
        @Order(20)
        SamlServiceProviderCustomizer secondCustomizer(OrderTracker tracker) {
            return http -> tracker.entries.add("second");
        }

        @Bean
        @Order(10)
        SamlServiceProviderCustomizer firstCustomizer(OrderTracker tracker) {
            return http -> tracker.entries.add("first");
        }
    }
}
