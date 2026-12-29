package com.github.ulisesbocchio.spring.boot.security.saml.configuration;

import com.github.ulisesbocchio.spring.boot.security.saml.configurer.SamlServiceProviderCustomizer;
import com.github.ulisesbocchio.spring.boot.security.saml.credential.Saml2CredentialLoader;
import com.github.ulisesbocchio.spring.boot.security.saml.discovery.IdpDiscoveryService;
import com.github.ulisesbocchio.spring.boot.security.saml.properties.SamlSsoProperties;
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
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.saml2.provider.service.registration.InMemoryRelyingPartyRegistrationRepository;
import org.springframework.security.saml2.provider.service.registration.RelyingPartyRegistration;
import org.springframework.security.saml2.provider.service.registration.RelyingPartyRegistrationRepository;
import org.springframework.security.web.SecurityFilterChain;

import java.util.ArrayList;
import java.util.List;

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
