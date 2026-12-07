// A package groups related Java classes and gives them a namespace, which keeps names distinct.
package com.example.spring_security_demo.config;

// Imports let Java code use a type's short name. List is Java's ordered collection type.
import java.util.List;

// Spring provides the annotations, HTTP constants, security rules, and browser access settings below.
import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.annotation.Order;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpMethod;
import org.springframework.http.HttpStatus;
import org.springframework.security.config.Customizer;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configuration.EnableWebSecurity;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.authentication.UsernamePasswordAuthenticationFilter;
import org.springframework.web.cors.CorsConfiguration;
import org.springframework.web.cors.UrlBasedCorsConfigurationSource;

// These application types look up users and validate JSON Web Tokens (JWTs), which this app
// uses as signed credentials that clients send to prove who they are.
import com.example.spring_security_demo.repository.UserRepository;
import com.example.spring_security_demo.service.JwtService;

// Jakarta Servlet supplies the types a Java web server uses to pass requests to the application.
import jakarta.servlet.DispatcherType;

// Annotations (names that start with @) give Spring instructions about this class.
// @Configuration marks it as a source of Spring-managed objects.
// @EnableWebSecurity activates Spring Security's web request processing.
// public makes the class accessible from other packages.
@Configuration
@EnableWebSecurity
public class SecurityConfiguration {

    // A bean is an object Spring creates and manages. At startup, Spring calls this
    // @Bean method
    // and supplies its arguments (dependency injection). HttpSecurity collects the
    // settings
    // for a filter chain, an ordered set of checks that runs before a controller
    // method handles a request.
    // If building the chain fails, throws Exception lets the error reach Spring and
    // startup fails.
    @Bean
    @Order(2)
    SecurityFilterChain securityFilterChain(HttpSecurity http, JwtService jwtService, UserRepository userRepository)
            throws Exception {
        // Enable Cross-Origin Resource Sharing (CORS) using Spring's defaults, which
        // use the
        // corsConfigurationSource bean below. CORS lets the server tell browsers which
        // other
        // origins may access the API. An origin combines a scheme such as https, a
        // host, and a port.
        // Check CORS before authentication so an allowed preflight, a browser's
        // preliminary OPTIONS
        // request, can finish without a token.
        // Each call configures part of the same builder, so the calls can be chained
        // with dots.
        return http.cors(Customizer.withDefaults())

                // Cross-Site Request Forgery (CSRF) tricks a browser into sending a request
                // with
                // credentials it attaches automatically, such as a session cookie. This API
                // skips
                // the CSRF check because clients explicitly send Authorization: Bearer <jwt>.
                // The -> introduces a lambda, a small function. Spring supplies the settings as
                // the csrf parameter, and the expression after the arrow disables the check.
                .csrf(csrf -> csrf.disable())

                // Skip Spring Security's built-in logout handling. The application's own
                // POST /auth/logout endpoint revokes the JWT so it cannot be reused.
                .logout(logout -> logout.disable())

                // Stateless means Spring Security neither creates an HTTP session (server-side
                // state
                // shared by a client's requests) nor uses one to remember who is logged in.
                // Each
                // protected request must establish the caller's identity again.
                .sessionManagement(session -> session.sessionCreationPolicy(SessionCreationPolicy.STATELESS))

                // Authorization decides whether a request may proceed. Spring uses the first
                // rule
                // that matches. Authentication is the separate step of establishing who is
                // calling.
                .authorizeHttpRequests(requests -> requests

                        // An ERROR dispatch is the server's internal handoff to its error handler.
                        // Allow it so the original error can be reported without another login check.
                        .dispatcherTypeMatchers(DispatcherType.ERROR).permitAll()

                        // The browser needs the demo page before it can send a bearer token.
                        .requestMatchers(HttpMethod.GET, "/demo", "/demo.js").permitAll()

                        // Swagger UI loads its assets and OpenAPI document before authorization.
                        .requestMatchers(HttpMethod.GET, "/swagger-ui.html", "/swagger-ui/**",
                                "/v3/api-docs/**", "/v3/api-docs.yaml").permitAll()

                        // These endpoints accept POST requests before the caller has a token.
                        // permitAll skips the authentication requirement for these matches.
                        .requestMatchers(HttpMethod.POST, "/auth/signup", "/auth/login", "/auth/verify", "/auth/resend")
                        .permitAll()

                        // Any request that reaches this line must come from an authenticated caller.
                        .anyRequest().authenticated())

                // An authentication entry point is a function Spring calls when a protected
                // request
                // reaches the access check without an authenticated caller. This lambda
                // receives the
                // incoming request, the outgoing response, and the exception describing the
                // failure.
                .exceptionHandling(exceptions -> exceptions.authenticationEntryPoint((request, response, exception) -> {

                    // WWW-Authenticate is a challenge, a header that tells the client how to
                    // authenticate. Bearer asks for a token. value() gets the number 401
                    // (Unauthorized) from Spring's named status constant.
                    response.setHeader(HttpHeaders.WWW_AUTHENTICATE, "Bearer");
                    response.setStatus(HttpStatus.UNAUTHORIZED.value());
                }))

                // new creates the JWT filter with the service and repository Spring supplied.
                // Java's .class syntax passes the username/password filter type so Spring knows
                // which standard filter position the JWT filter should run before.
                // A valid token and usable account establish the caller's identity for this
                // request.
                // If the bearer header is missing or the caller is already authenticated, the
                // filter skips validation and lets the chain continue to the access rules. If
                // it
                // rejects a token or account, it stops the chain with a 401 and an
                // invalid_token challenge.
                .addFilterBefore(new JwtAuthenticationFilter(jwtService, userRepository),
                        UsernamePasswordAuthenticationFilter.class)
                // Build and return the chain. Spring runs it for incoming requests after
                // startup.
                .build();
    }

    // Spring registers this second bean so the CORS filter can find the rules for a
    // request path.
    @Bean
    UrlBasedCorsConfigurationSource corsConfigurationSource(
        
            // @Value reads the named setting at startup. The colon supplies the default
            // origin
            // when the setting is missing. Spring converts comma-separated values to a
            // List<String>,
            // an ordered collection of text values.
            @Value("${APP_CORS_ALLOWED_ORIGINS:http://localhost:8080}") List<String> allowedOrigins) {

        // Store the origins, HTTP methods (actions), and headers (request metadata) a
        // browser may
        // use across origins. List.of makes a fixed, unmodifiable list from the
        // supplied values.
        // Authorization carries the token. Content-Type describes the format of the
        // request body.
        CorsConfiguration configuration = new CorsConfiguration();
        configuration.setAllowedOrigins(allowedOrigins);
        configuration.setAllowedMethods(List.of("GET", "POST", "PUT", "DELETE"));
        configuration.setAllowedHeaders(List.of(HttpHeaders.AUTHORIZATION, HttpHeaders.CONTENT_TYPE));

        // Register the same policy for every URL path. The double asterisk also matches
        // nested paths.
        // At request time, same-origin requests skip the CORS checks. A cross-origin
        // request that
        // fails them receives 403 Forbidden. If an actual request passes CORS, it
        // continues through
        // the chain. A successful preflight gets the CORS headers and finishes there.
        UrlBasedCorsConfigurationSource source = new UrlBasedCorsConfigurationSource();
        source.registerCorsConfiguration("/**", configuration);
        return source;
    }
}
