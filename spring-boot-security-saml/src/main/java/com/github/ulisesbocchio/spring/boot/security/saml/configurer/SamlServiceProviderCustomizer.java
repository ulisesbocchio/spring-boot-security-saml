package com.github.ulisesbocchio.spring.boot.security.saml.configurer;

import org.springframework.security.config.annotation.web.builders.HttpSecurity;

/**
 * Callback interface for customizing the auto-configured SAML 2.0 {@link HttpSecurity} chain
 * without replacing the entire {@code SecurityFilterChain} bean.
 * <p>
 * Multiple customizer beans are invoked in Spring {@link org.springframework.core.annotation.Order}
 * order before {@link HttpSecurity#build()} is called.
 *
 * @author Ulises Bocchio
 */
@FunctionalInterface
public interface SamlServiceProviderCustomizer {

    /**
     * Customize the {@link HttpSecurity} instance used to construct the SAML 2.0
     * {@code SecurityFilterChain}.
     *
     * @param http the {@link HttpSecurity} builder
     * @throws Exception if an error occurs while configuring security
     */
    void customize(HttpSecurity http) throws Exception;
}
