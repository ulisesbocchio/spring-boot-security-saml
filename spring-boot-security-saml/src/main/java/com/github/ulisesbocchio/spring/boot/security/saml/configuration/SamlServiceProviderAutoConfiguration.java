package com.github.ulisesbocchio.spring.boot.security.saml.configuration;

import com.github.ulisesbocchio.spring.boot.security.saml.configurer.SamlServiceProviderCustomizer;
import com.github.ulisesbocchio.spring.boot.security.saml.credential.Saml2CredentialLoader;
import com.github.ulisesbocchio.spring.boot.security.saml.properties.SamlSsoProperties;
import com.github.ulisesbocchio.spring.boot.security.saml.user.DefaultSaml2AuthoritiesExtractor;
import com.github.ulisesbocchio.spring.boot.security.saml.user.DefaultSaml2UserDetailsMapper;
import com.github.ulisesbocchio.spring.boot.security.saml.user.Saml2AuthoritiesExtractor;
import com.github.ulisesbocchio.spring.boot.security.saml.user.Saml2ResponseAuthenticationConverter;
import com.github.ulisesbocchio.spring.boot.security.saml.user.Saml2UserDetailsMapper;
import com.github.ulisesbocchio.spring.boot.security.saml.web.SamlUserArgumentResolver;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.boot.autoconfigure.condition.AnyNestedCondition;
import org.springframework.boot.autoconfigure.condition.ConditionOutcome;
import org.springframework.boot.autoconfigure.condition.ConditionalOnBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnClass;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.boot.autoconfigure.condition.ConditionalOnWebApplication;
import org.springframework.boot.autoconfigure.condition.SpringBootCondition;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.boot.context.properties.bind.Bindable;
import org.springframework.boot.context.properties.bind.Binder;
import org.springframework.boot.security.autoconfigure.SecurityAutoConfiguration;
import org.springframework.boot.security.saml2.autoconfigure.Saml2RelyingPartyAutoConfiguration;
import org.springframework.boot.security.saml2.autoconfigure.Saml2RelyingPartyProperties;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.ConditionContext;
import org.springframework.context.annotation.Conditional;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.io.ResourceLoader;
import org.springframework.core.type.AnnotatedTypeMetadata;
import org.springframework.security.authentication.ProviderManager;
import org.springframework.security.config.Customizer;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.security.saml2.provider.service.authentication.OpenSaml5AuthenticationProvider;
import org.springframework.security.saml2.provider.service.registration.RelyingPartyRegistrationRepository;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.util.StringUtils;
import org.springframework.web.method.support.HandlerMethodArgumentResolver;
import org.springframework.web.servlet.config.annotation.WebMvcConfigurer;

import java.util.Collections;
import java.util.List;
import java.util.Map;

/**
 * Spring Boot auto-configuration for {@code spring-boot-security-saml} 2.x.
 * <p>
 * Layers cleanly over Spring Security's first-party {@code spring-security-saml2-service-provider}
 * and Spring Boot's {@link Saml2RelyingPartyAutoConfiguration}, providing a configurable default
 * {@link SecurityFilterChain} that preserves CSRF protection, backs off automatically when an
 * application defines its own {@link SecurityFilterChain}, and supports ordered
 * {@link SamlServiceProviderCustomizer} hooks.
 *
 * @author Ulises Bocchio
 */
@AutoConfiguration(before = {Saml2RelyingPartyAutoConfiguration.class, SecurityAutoConfiguration.class})
@ConditionalOnWebApplication(type = ConditionalOnWebApplication.Type.SERVLET)
@ConditionalOnClass({RelyingPartyRegistrationRepository.class, SecurityFilterChain.class, HttpSecurity.class})
@ConditionalOnProperty(prefix = "saml.sso", name = "enabled", havingValue = "true", matchIfMissing = true)
@EnableConfigurationProperties(SamlSsoProperties.class)
public class SamlServiceProviderAutoConfiguration {

    @Bean
    @ConditionalOnMissingBean
    public Saml2CredentialLoader saml2CredentialLoader(ResourceLoader resourceLoader, SamlSsoProperties properties) {
        SamlSsoProperties.CredentialsProperties creds = properties.getCredentials();
        return new Saml2CredentialLoader(
                resourceLoader,
                creds.getMinRsaKeyBits(),
                creds.getMinEcKeyBits(),
                creds.isVerifyKeyPairMatch()
        );
    }

    @Bean
    @ConditionalOnMissingBean
    public Saml2AuthoritiesExtractor saml2AuthoritiesExtractor(SamlSsoProperties properties) {
        return new DefaultSaml2AuthoritiesExtractor(properties.getUser());
    }

    @Bean
    @ConditionalOnMissingBean
    public Saml2UserDetailsMapper saml2UserDetailsMapper(
            SamlSsoProperties properties,
            ObjectProvider<UserDetailsService> userDetailsServiceProvider) {
        SamlSsoProperties.UserProperties userProps = properties.getUser();
        UserDetailsService uds = userProps.isUseUserDetailsService()
                ? userDetailsServiceProvider.getIfAvailable()
                : null;
        return new DefaultSaml2UserDetailsMapper(userProps.getUsernameAttribute(), uds);
    }

    @Bean
    @ConditionalOnMissingBean
    public Saml2ResponseAuthenticationConverter saml2ResponseAuthenticationConverter(
            Saml2AuthoritiesExtractor authoritiesExtractor,
            Saml2UserDetailsMapper userDetailsMapper) {
        return new Saml2ResponseAuthenticationConverter(authoritiesExtractor, userDetailsMapper);
    }

    @Bean
    @ConditionalOnMissingBean
    public OpenSaml5AuthenticationProvider openSaml5AuthenticationProvider(
            SamlSsoProperties properties,
            Saml2ResponseAuthenticationConverter responseAuthenticationConverter) {
        OpenSaml5AuthenticationProvider provider = new OpenSaml5AuthenticationProvider();
        if (properties.getUser().isMapResponseAuthentication()) {
            provider.setResponseAuthenticationConverter(responseAuthenticationConverter);
        }
        return provider;
    }

    @Bean
    @Conditional(RelyingPartyConfiguredCondition.class)
    @ConditionalOnMissingBean(SecurityFilterChain.class)
    @ConditionalOnProperty(prefix = "saml.sso", name = "security-filter-chain-enabled", havingValue = "true", matchIfMissing = true)
    public SecurityFilterChain samlServiceProviderSecurityFilterChain(
            HttpSecurity http,
            SamlSsoProperties properties,
            OpenSaml5AuthenticationProvider authenticationProvider,
            ObjectProvider<SamlServiceProviderCustomizer> customizers) throws Exception {

        http.saml2Login(saml2 -> {
            saml2.authenticationManager(new ProviderManager(authenticationProvider));
            if (StringUtils.hasText(properties.getDefaultSuccessUrl())) {
                saml2.defaultSuccessUrl(properties.getDefaultSuccessUrl(), properties.isAlwaysUseDefaultSuccessUrl());
            }
            if (StringUtils.hasText(properties.getDefaultFailureUrl())) {
                saml2.failureUrl(properties.getDefaultFailureUrl());
            }
        });

        if (properties.isMetadataEnabled()) {
            http.saml2Metadata(Customizer.withDefaults());
        }

        if (properties.isSingleLogoutEnabled()) {
            http.saml2Logout(Customizer.withDefaults());
        }

        if (StringUtils.hasText(properties.getLogoutSuccessUrl())) {
            http.logout(logout -> logout.logoutSuccessUrl(properties.getLogoutSuccessUrl()));
        }

        for (SamlServiceProviderCustomizer customizer : customizers.orderedStream().toList()) {
            customizer.customize(http);
        }

        List<String> permitAll = properties.getPermitAllPaths();
        http.authorizeHttpRequests(auth -> {
            if (permitAll != null && !permitAll.isEmpty()) {
                String[] patterns = permitAll.stream()
                        .filter(StringUtils::hasText)
                        .toArray(String[]::new);
                if (patterns.length > 0) {
                    auth.requestMatchers(patterns).permitAll();
                }
            }
            auth.anyRequest().authenticated();
        });

        return http.build();
    }

    @Configuration(proxyBeanMethods = false)
    @ConditionalOnClass(WebMvcConfigurer.class)
    static class SamlUserWebMvcConfiguration {

        @Bean
        @ConditionalOnMissingBean
        SamlUserArgumentResolver samlUserArgumentResolver() {
            return new SamlUserArgumentResolver();
        }

        @Bean
        WebMvcConfigurer samlUserWebMvcConfigurer(SamlUserArgumentResolver resolver) {
            return new WebMvcConfigurer() {
                @Override
                public void addArgumentResolvers(List<HandlerMethodArgumentResolver> resolvers) {
                    resolvers.add(resolver);
                }
            };
        }
    }

    /**
     * Matches when a {@link RelyingPartyRegistrationRepository} bean is already registered or when
     * at least one {@code spring.security.saml2.relyingparty.registration.*} entry is configured.
     */
    static final class RelyingPartyConfiguredCondition extends AnyNestedCondition {

        RelyingPartyConfiguredCondition() {
            super(ConfigurationPhase.REGISTER_BEAN);
        }

        @ConditionalOnBean(RelyingPartyRegistrationRepository.class)
        static class OnRelyingPartyRegistrationRepositoryBean {
        }

        @Conditional(Saml2RegistrationsPropertyCondition.class)
        static class OnSaml2RegistrationsProperty {
        }
    }

    static final class Saml2RegistrationsPropertyCondition extends SpringBootCondition {

        private static final Bindable<Map<String, Saml2RelyingPartyProperties.Registration>> STRING_REGISTRATION_MAP =
                Bindable.mapOf(String.class, Saml2RelyingPartyProperties.Registration.class);

        @Override
        public ConditionOutcome getMatchOutcome(ConditionContext context, AnnotatedTypeMetadata metadata) {
            Map<String, Saml2RelyingPartyProperties.Registration> registrations = Binder.get(context.getEnvironment())
                    .bind("spring.security.saml2.relyingparty.registration", STRING_REGISTRATION_MAP)
                    .orElse(Collections.emptyMap());
            if (!registrations.isEmpty()) {
                return ConditionOutcome.match("Found SAML 2.0 relying party registrations in environment");
            }
            return ConditionOutcome.noMatch("No SAML 2.0 relying party registrations configured");
        }
    }
}
