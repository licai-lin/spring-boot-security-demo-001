package com.example.spring_security_demo.config;

import java.util.HashMap;
import java.util.Map;

import org.springframework.boot.web.servlet.ServletListenerRegistrationBean;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.annotation.Order;
import org.springframework.core.env.Environment;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.config.oauth2.client.CommonOAuth2Provider;
import org.springframework.security.oauth2.client.registration.ClientRegistration;
import org.springframework.security.oauth2.client.registration.ClientRegistrationRepository;
import org.springframework.security.oauth2.client.web.HttpSessionOAuth2AuthorizedClientRepository;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.context.NullSecurityContextRepository;
import org.springframework.util.StringUtils;
import org.springframework.web.client.RestClient;
import org.springframework.web.util.HttpSessionMutexListener;

import com.example.spring_security_demo.controller.SocialLoginController;

@Configuration
public class SocialLoginConfiguration {

    @Bean
    ClientRegistrationRepository socialClientRegistrations(Environment environment) {
        Map<String, ClientRegistration> registrations = new HashMap<>();
        register(registrations, environment, CommonOAuth2Provider.GOOGLE, "google", "openid", "profile", "email");
        register(registrations, environment, CommonOAuth2Provider.GITHUB, "github", "user:email");
        return registrations::get;
    }

    private void register(Map<String, ClientRegistration> registrations, Environment environment,
            CommonOAuth2Provider provider, String name, String... scopes) {
        String id = environment.getProperty("app.oauth." + name + ".client-id");
        String secret = environment.getProperty("app.oauth." + name + ".client-secret");
        if (StringUtils.hasText(id) != StringUtils.hasText(secret)) {
            throw new IllegalStateException("Provide both OAuth client credentials for " + name);
        }
        if (StringUtils.hasText(id)) {
            registrations.put(name, provider.getBuilder(name).clientId(id).clientSecret(secret).scope(scopes).build());
        }
    }

    @Bean
    HttpSessionOAuth2AuthorizedClientRepository socialAuthorizedClients() {
        return new HttpSessionOAuth2AuthorizedClientRepository();
    }

    @Bean
    RestClient githubEmailClient() {
        return RestClient.create("https://api.github.com");
    }

    @Bean
    ServletListenerRegistrationBean<HttpSessionMutexListener> socialSessionMutex() {
        return new ServletListenerRegistrationBean<>(new HttpSessionMutexListener());
    }

    @Bean
    @Order(1)
    SecurityFilterChain socialSecurityFilterChain(HttpSecurity http, ClientRegistrationRepository registrations,
            HttpSessionOAuth2AuthorizedClientRepository authorizedClients, SocialLoginController controller)
            throws Exception {
        return http.securityMatcher("/demo", "/demo/**", "/oauth2/authorization/**",
                        "/login/oauth2/code/**", "/auth/social/**")
                .authorizeHttpRequests(requests -> requests.anyRequest().permitAll())
                .requestCache(cache -> cache.disable())
                .sessionManagement(session -> session.sessionCreationPolicy(SessionCreationPolicy.IF_REQUIRED))
                .securityContext(context -> context.securityContextRepository(new NullSecurityContextRepository()))
                .logout(logout -> logout.logoutUrl("/demo/logout").logoutSuccessUrl("/demo"))
                .oauth2Login(login -> login.clientRegistrationRepository(registrations)
                        .authorizedClientRepository(authorizedClients)
                        .loginPage("/demo")
                        .successHandler(controller::oauthSuccess)
                        .failureHandler(controller::oauthFailure))
                .build();
    }
}
