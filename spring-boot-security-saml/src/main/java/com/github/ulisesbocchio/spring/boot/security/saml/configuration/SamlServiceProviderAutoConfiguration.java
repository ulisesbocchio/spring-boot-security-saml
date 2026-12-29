package com.github.ulisesbocchio.spring.boot.security.saml.configuration;

import com.github.ulisesbocchio.spring.boot.security.saml.aot.SamlServiceProviderRuntimeHints;
import com.github.ulisesbocchio.spring.boot.security.saml.authn.PropertiesSaml2AuthnRequestCustomizer;
import com.github.ulisesbocchio.spring.boot.security.saml.authn.Saml2AuthnRequestCustomizer;
import com.github.ulisesbocchio.spring.boot.security.saml.configurer.SamlServiceProviderCustomizer;
import com.github.ulisesbocchio.spring.boot.security.saml.credential.Saml2CredentialLoader;
import com.github.ulisesbocchio.spring.boot.security.saml.discovery.IdpDiscoveryService;
import com.github.ulisesbocchio.spring.boot.security.saml.metadata.AttributeConsumingServiceMetadataCustomizer;
import com.github.ulisesbocchio.spring.boot.security.saml.metadata.Saml2MetadataCustomizer;
import com.github.ulisesbocchio.spring.boot.security.saml.properties.SamlSsoProperties;
import com.github.ulisesbocchio.spring.boot.security.saml.user.DefaultSaml2AuthoritiesExtractor;
import com.github.ulisesbocchio.spring.boot.security.saml.user.DefaultSaml2UserDetailsMapper;
import com.github.ulisesbocchio.spring.boot.security.saml.user.Saml2AuthoritiesExtractor;
import com.github.ulisesbocchio.spring.boot.security.saml.user.Saml2ResponseAuthenticationConverter;
import com.github.ulisesbocchio.spring.boot.security.saml.user.Saml2UserDetails;
import com.github.ulisesbocchio.spring.boot.security.saml.user.Saml2UserDetailsMapper;
import com.github.ulisesbocchio.spring.boot.security.saml.web.ProxyUrlRelyingPartyRegistrationResolver;
import com.github.ulisesbocchio.spring.boot.security.saml.web.RedirectUrlValidator;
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
import org.springframework.context.annotation.ImportRuntimeHints;
import org.springframework.core.env.Environment;
import org.springframework.core.io.ResourceLoader;
import org.springframework.core.type.AnnotatedTypeMetadata;
import org.springframework.security.authentication.ProviderManager;
import org.springframework.security.config.Customizer;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configurers.saml2.Saml2LoginConfigurer;
import org.springframework.security.config.annotation.web.configurers.saml2.Saml2LogoutConfigurer;
import org.springframework.security.config.annotation.web.configurers.saml2.Saml2MetadataConfigurer;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.security.saml2.provider.service.authentication.OpenSaml5AuthenticationProvider;
import org.springframework.security.saml2.provider.service.authentication.Saml2AssertionAuthentication;
import org.springframework.security.saml2.provider.service.authentication.Saml2ResponseAssertionAccessor;
import org.springframework.security.saml2.provider.service.authentication.logout.OpenSaml5LogoutRequestValidator;
import org.springframework.security.saml2.provider.service.authentication.logout.Saml2LogoutRequestValidator;
import org.springframework.security.saml2.provider.service.authentication.logout.Saml2LogoutRequestValidatorParameters;
import org.springframework.security.saml2.provider.service.metadata.OpenSaml5MetadataResolver;
import org.springframework.security.saml2.provider.service.metadata.Saml2MetadataResponseResolver;
import org.springframework.security.saml2.provider.service.registration.RelyingPartyRegistrationRepository;
import org.springframework.security.saml2.provider.service.web.authentication.OpenSaml5AuthenticationRequestResolver;
import org.springframework.security.saml2.provider.service.web.authentication.Saml2AuthenticationRequestResolver;
import org.springframework.security.saml2.provider.service.web.authentication.logout.OpenSaml5LogoutRequestResolver;
import org.springframework.security.saml2.provider.service.web.metadata.RequestMatcherMetadataResponseResolver;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.util.matcher.RequestMatcher;
import org.springframework.util.ReflectionUtils;
import org.springframework.util.StringUtils;
import org.springframework.web.method.support.HandlerMethodArgumentResolver;
import org.springframework.web.servlet.config.annotation.WebMvcConfigurer;

import java.lang.reflect.Field;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Map;

/**
 * Spring Boot auto-configuration for {@code spring-boot-security-saml} 2.x.
 * <p>
 * Layers cleanly over Spring Security's first-party {@code spring-security-saml2-service-provider}
 * and Spring Boot's {@link Saml2RelyingPartyAutoConfiguration}, providing a configurable default
 * {@link SecurityFilterChain} that preserves CSRF protection, validates redirect URLs, supports
 * multi-IdP discovery, reverse-proxy base-URL resolution, hardened credential loading, and
 * {@code @SAMLUser} controller injection while backing off automatically for custom user beans.
 *
 * @author Ulises Bocchio
 */
@AutoConfiguration(before = {Saml2RelyingPartyAutoConfiguration.class, SecurityAutoConfiguration.class})
@ConditionalOnWebApplication(type = ConditionalOnWebApplication.Type.SERVLET)
@ConditionalOnClass({RelyingPartyRegistrationRepository.class, SecurityFilterChain.class, HttpSecurity.class})
@ConditionalOnProperty(prefix = "saml.sso", name = "enabled", havingValue = "true", matchIfMissing = true)
@EnableConfigurationProperties(SamlSsoProperties.class)
@ImportRuntimeHints(SamlServiceProviderRuntimeHints.class)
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
    @ConditionalOnMissingBean
    public IdpDiscoveryService idpDiscoveryService(
            RelyingPartyRegistrationRepository registrationRepository,
            SamlSsoProperties properties,
            Environment environment) {
        String contextPath = environment.getProperty("server.servlet.context-path", "");
        return new IdpDiscoveryService(
                registrationRepository,
                properties.getDiscovery().getDisplayNames(),
                contextPath
        );
    }

    @Bean
    @Conditional(RelyingPartyConfiguredCondition.class)
    @ConditionalOnMissingBean(SecurityFilterChain.class)
    @ConditionalOnProperty(prefix = "saml.sso", name = "security-filter-chain-enabled", havingValue = "true", matchIfMissing = true)
    public SecurityFilterChain samlServiceProviderSecurityFilterChain(
            HttpSecurity http,
            SamlSsoProperties properties,
            RelyingPartyRegistrationRepository registrationRepository,
            OpenSaml5AuthenticationProvider authenticationProvider,
            ObjectProvider<SamlServiceProviderCustomizer> customizers,
            ObjectProvider<Saml2MetadataCustomizer> metadataCustomizers,
            ObjectProvider<Saml2AuthnRequestCustomizer> authnRequestCustomizers,
            ObjectProvider<Saml2AuthenticationRequestResolver> existingAuthnRequestResolver,
            ObjectProvider<Saml2MetadataResponseResolver> existingMetadataResponseResolver) throws Exception {

        List<String> allowedHosts = properties.getProxy().getAllowedRedirectHosts();
        ProxyUrlRelyingPartyRegistrationResolver proxyResolver = properties.getProxy().isEnabled()
                ? new ProxyUrlRelyingPartyRegistrationResolver(registrationRepository, properties.getProxy().getBaseUrl())
                : null;
        RelyingPartyRegistrationRepository effectiveRepository =
                proxyResolver != null ? proxyResolver.asRepository() : registrationRepository;

        String validatedLoginPage = null;
        if (properties.getDiscovery().isEnabled() && StringUtils.hasText(properties.getDiscovery().getLoginPage())) {
            validatedLoginPage = RedirectUrlValidator.validate(
                    properties.getDiscovery().getLoginPage(), "saml.sso.discovery.login-page", allowedHosts);
        }

        final String loginPage = validatedLoginPage;
        http.saml2Login(saml2 -> {
            // Passing effectiveRepository directly preserves proxy URL resolution AND lets Spring Security
            // apply any custom loginProcessingUrl / authenticationRequestUriQuery configured by customizers.
            saml2.relyingPartyRegistrationRepository(effectiveRepository);
            saml2.authenticationManager(new ProviderManager(authenticationProvider));
            if (loginPage != null) {
                saml2.loginPage(loginPage);
            }
            if (StringUtils.hasText(properties.getDefaultSuccessUrl())) {
                String safeSuccessUrl = RedirectUrlValidator.validate(
                        properties.getDefaultSuccessUrl(), "saml.sso.default-success-url", allowedHosts);
                saml2.defaultSuccessUrl(safeSuccessUrl, properties.isAlwaysUseDefaultSuccessUrl());
            }
            if (StringUtils.hasText(properties.getDefaultFailureUrl())) {
                String safeFailureUrl = RedirectUrlValidator.validate(
                        properties.getDefaultFailureUrl(), "saml.sso.default-failure-url", allowedHosts);
                saml2.failureUrl(safeFailureUrl);
            }
        });

        List<Saml2MetadataCustomizer> effectiveMetadataCustomizers = buildMetadataCustomizers(
                properties, metadataCustomizers.orderedStream().toList());
        if (properties.isMetadataEnabled()) {
            http.saml2Metadata(Customizer.withDefaults());
        }

        if (properties.isSingleLogoutEnabled()) {
            Saml2LogoutRequestValidator logoutRequestValidator =
                    createNameIdPreservingLogoutRequestValidator(new OpenSaml5LogoutRequestValidator());
            http.saml2Logout(slo -> slo
                    .relyingPartyRegistrationRepository(effectiveRepository)
                    .logoutRequest(req -> req.logoutRequestValidator(logoutRequestValidator)));
        }

        if (StringUtils.hasText(properties.getLogoutSuccessUrl())) {
            String safeLogoutUrl = RedirectUrlValidator.validate(
                    properties.getLogoutSuccessUrl(), "saml.sso.logout-success-url", allowedHosts);
            http.logout(logout -> logout.logoutSuccessUrl(safeLogoutUrl));
        }

        List<String> permitAll = new ArrayList<>();
        if (properties.getPermitAllPaths() != null) {
            properties.getPermitAllPaths().stream()
                    .filter(StringUtils::hasText)
                    .forEach(permitAll::add);
        }
        if (loginPage != null && !permitAll.contains(loginPage)) {
            permitAll.add(loginPage);
        }
        if (!properties.isAuthorizeAnyRequestAuthenticated() && !permitAll.isEmpty()) {
            // Register permitAll paths BEFORE customizers when customizers own anyRequest() (e.g. anyRequest().permitAll())
            http.authorizeHttpRequests(auth -> auth.requestMatchers(permitAll.toArray(String[]::new)).permitAll());
        }

        for (SamlServiceProviderCustomizer customizer : customizers.orderedStream().toList()) {
            customizer.customize(http);
        }

        if (properties.isMetadataEnabled() && (proxyResolver != null || !effectiveMetadataCustomizers.isEmpty())) {
            wireMetadataResolverIfUnset(
                    http, effectiveRepository, effectiveMetadataCustomizers, existingMetadataResponseResolver);
        }

        List<Saml2AuthnRequestCustomizer> effectiveAuthnRequestCustomizers = buildAuthnRequestCustomizers(
                properties, authnRequestCustomizers.orderedStream().toList());
        if (!effectiveAuthnRequestCustomizers.isEmpty()) {
            wireAuthnRequestCustomizersIfUnset(
                    http, effectiveRepository, effectiveAuthnRequestCustomizers, existingAuthnRequestResolver);
        }

        if (properties.isSingleLogoutEnabled()) {
            wireNameIdPreservingLogoutRequestResolverIfUnset(http, effectiveRepository);
        }

        if (properties.isAuthorizeAnyRequestAuthenticated()) {
            http.authorizeHttpRequests(auth -> {
                if (!permitAll.isEmpty()) {
                    auth.requestMatchers(permitAll.toArray(String[]::new)).permitAll();
                }
                auth.anyRequest().authenticated();
            });
        }

        return http.build();
    }

    private static List<Saml2MetadataCustomizer> buildMetadataCustomizers(
            SamlSsoProperties properties,
            List<Saml2MetadataCustomizer> userCustomizers) {
        List<Saml2MetadataCustomizer> list = new ArrayList<>();
        SamlSsoProperties.AttributeConsumingServiceProperties acs =
                properties.getMetadata().getAttributeConsumingService();
        if (AttributeConsumingServiceMetadataCustomizer.isConfigured(acs)) {
            list.add(new AttributeConsumingServiceMetadataCustomizer(acs));
        }
        list.addAll(userCustomizers);
        return List.copyOf(list);
    }

    private static List<Saml2AuthnRequestCustomizer> buildAuthnRequestCustomizers(
            SamlSsoProperties properties,
            List<Saml2AuthnRequestCustomizer> userCustomizers) {
        List<Saml2AuthnRequestCustomizer> list = new ArrayList<>();
        if (PropertiesSaml2AuthnRequestCustomizer.isConfigured(properties.getAuthnRequest())) {
            list.add(new PropertiesSaml2AuthnRequestCustomizer(properties.getAuthnRequest()));
        }
        list.addAll(userCustomizers);
        return List.copyOf(list);
    }

    /**
     * Wire {@link RequestMatcherMetadataResponseResolver} with configured {@link Saml2MetadataCustomizer}
     * callbacks AFTER customizers have run, honoring any customizer-replaced login repository and
     * preserving any explicit DSL or bean {@link Saml2MetadataResponseResolver}.
     */
    @SuppressWarnings("unchecked")
    private static void wireMetadataResolverIfUnset(
            HttpSecurity http,
            RelyingPartyRegistrationRepository fallbackRepository,
            List<Saml2MetadataCustomizer> metadataCustomizers,
            ObjectProvider<Saml2MetadataResponseResolver> existingMetadataResponseResolver) throws Exception {
        if (existingMetadataResponseResolver.getIfUnique() != null) {
            return;
        }
        Saml2MetadataConfigurer<HttpSecurity> metaConfigurer = http.getConfigurer(Saml2MetadataConfigurer.class);
        if (metaConfigurer == null || readField(metaConfigurer, "metadataResponseResolver") != null) {
            return;
        }
        RelyingPartyRegistrationRepository finalRepo = resolveFinalLoginRepository(http, fallbackRepository);
        OpenSaml5MetadataResolver metadataResolver = new OpenSaml5MetadataResolver();
        if (!metadataCustomizers.isEmpty()) {
            metadataResolver.setEntityDescriptorCustomizer(params -> {
                for (Saml2MetadataCustomizer customizer : metadataCustomizers) {
                    customizer.customize(params);
                }
            });
        }
        http.saml2Metadata(meta -> meta.metadataResponseResolver(
                new RequestMatcherMetadataResponseResolver(finalRepo, metadataResolver)));
    }

    /**
     * Wire {@link Saml2AuthnRequestCustomizer} callbacks into {@link OpenSaml5AuthenticationRequestResolver}
     * AFTER {@link SamlServiceProviderCustomizer} beans have run, preserving any customizer-configured
     * repository, request matcher ({@code authenticationRequestUriQuery}), explicit DSL resolver, or
     * unique {@link Saml2AuthenticationRequestResolver} bean.
     */
    @SuppressWarnings("unchecked")
    private static void wireAuthnRequestCustomizersIfUnset(
            HttpSecurity http,
            RelyingPartyRegistrationRepository fallbackRepository,
            List<Saml2AuthnRequestCustomizer> authnRequestCustomizers,
            ObjectProvider<Saml2AuthenticationRequestResolver> existingAuthnRequestResolver) throws Exception {
        if (existingAuthnRequestResolver.getIfUnique() != null) {
            return;
        }
        Saml2LoginConfigurer<HttpSecurity> configurer = http.getConfigurer(Saml2LoginConfigurer.class);
        if (configurer == null) {
            return;
        }
        if (readField(configurer, "authenticationRequestResolver") != null) {
            return;
        }
        RelyingPartyRegistrationRepository loginRepo = resolveFinalLoginRepository(http, fallbackRepository);
        OpenSaml5AuthenticationRequestResolver resolver = new OpenSaml5AuthenticationRequestResolver(loginRepo);
        Object matcher = readField(configurer, "authenticationRequestMatcher");
        if (matcher instanceof RequestMatcher requestMatcher) {
            resolver.setRequestMatcher(requestMatcher);
        }
        resolver.setAuthnRequestCustomizer(context -> {
            for (Saml2AuthnRequestCustomizer customizer : authnRequestCustomizers) {
                customizer.customize(context);
            }
        });
        http.saml2Login(saml2 -> saml2.authenticationRequestResolver(resolver));
    }

    @SuppressWarnings("unchecked")
    private static RelyingPartyRegistrationRepository resolveFinalLoginRepository(
            HttpSecurity http,
            RelyingPartyRegistrationRepository fallbackRepository) {
        Saml2LoginConfigurer<HttpSecurity> loginConfigurer = http.getConfigurer(Saml2LoginConfigurer.class);
        if (loginConfigurer != null) {
            Object configuredRepo = readField(loginConfigurer, "relyingPartyRegistrationRepository");
            if (configuredRepo instanceof RelyingPartyRegistrationRepository repo) {
                return repo;
            }
        }
        return fallbackRepository;
    }

    /**
     * Wire the NameID-preserving outbound {@link OpenSaml5LogoutRequestResolver} AFTER customizers
     * have executed, so any {@code relyingPartyRegistrationRepository} override set by a
     * {@link SamlServiceProviderCustomizer} is honored and any explicit custom
     * {@code logoutRequestResolver} is preserved untouched.
     */
    @SuppressWarnings("unchecked")
    private static void wireNameIdPreservingLogoutRequestResolverIfUnset(
            HttpSecurity http,
            RelyingPartyRegistrationRepository fallbackRepository) throws Exception {
        Saml2LogoutConfigurer<HttpSecurity> configurer = http.getConfigurer(Saml2LogoutConfigurer.class);
        if (configurer == null) {
            return;
        }
        Object logoutReqConfigurer = readField(configurer, "logoutRequestConfigurer");
        if (logoutReqConfigurer != null && readField(logoutReqConfigurer, "logoutRequestResolver") != null) {
            // Customizer explicitly supplied its own LogoutRequestResolver; do not overwrite it.
            return;
        }
        Object configuredRepo = readField(configurer, "relyingPartyRegistrationRepository");
        RelyingPartyRegistrationRepository sloRepository =
                configuredRepo instanceof RelyingPartyRegistrationRepository repo ? repo : fallbackRepository;
        http.saml2Logout(slo -> slo.logoutRequest(req -> req.logoutRequestResolver(
                createNameIdPreservingLogoutRequestResolver(sloRepository))));
    }

    private static Object readField(Object target, String fieldName) {
        Field field = ReflectionUtils.findField(target.getClass(), fieldName);
        if (field == null) {
            return null;
        }
        ReflectionUtils.makeAccessible(field);
        return ReflectionUtils.getField(field, target);
    }

    static OpenSaml5LogoutRequestResolver createNameIdPreservingLogoutRequestResolver(
            RelyingPartyRegistrationRepository repository) {
        OpenSaml5LogoutRequestResolver resolver = new OpenSaml5LogoutRequestResolver(repository);
        resolver.setParametersConsumer(params -> {
            String assertionNameId = extractAssertionNameId(params.getAuthentication());
            if (StringUtils.hasText(assertionNameId)
                    && params.getLogoutRequest() != null
                    && params.getLogoutRequest().getNameID() != null) {
                params.getLogoutRequest().getNameID().setValue(assertionNameId);
            }
        });
        return resolver;
    }

    static Saml2LogoutRequestValidator createNameIdPreservingLogoutRequestValidator(
            Saml2LogoutRequestValidator delegate) {
        return parameters -> {
            Authentication auth = parameters.getAuthentication();
            String assertionNameId = extractAssertionNameId(auth);
            if (auth instanceof Saml2AssertionAuthentication assertionAuth
                    && StringUtils.hasText(assertionNameId)
                    && !assertionNameId.equals(auth.getName())) {
                Saml2AssertionAuthentication nameIdAuth = new Saml2AssertionAuthentication(
                        assertionNameId,
                        assertionAuth.getCredentials(),
                        assertionAuth.getAuthorities(),
                        assertionAuth.getRelyingPartyRegistrationId()
                );
                return delegate.validate(new Saml2LogoutRequestValidatorParameters(
                        parameters.getLogoutRequest(),
                        parameters.getRelyingPartyRegistration(),
                        nameIdAuth
                ));
            }
            return delegate.validate(parameters);
        };
    }

    private static String extractAssertionNameId(Authentication authentication) {
        if (authentication == null) {
            return null;
        }
        if (authentication instanceof Saml2AssertionAuthentication assertionAuth
                && assertionAuth.getCredentials() != null
                && StringUtils.hasText(assertionAuth.getCredentials().getNameId())) {
            return assertionAuth.getCredentials().getNameId();
        }
        if (authentication.getCredentials() instanceof Saml2ResponseAssertionAccessor accessor
                && StringUtils.hasText(accessor.getNameId())) {
            return accessor.getNameId();
        }
        if (authentication.getPrincipal() instanceof Saml2UserDetails userDetails
                && StringUtils.hasText(userDetails.getNameId())) {
            return userDetails.getNameId();
        }
        return null;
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
