package com.example.spring_security_demo.config;

import java.io.IOException;

import org.jspecify.annotations.NonNull;
import org.springframework.http.HttpHeaders;
import org.springframework.security.authentication.AccountStatusUserDetailsChecker;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.AuthenticationException;
import org.springframework.security.core.context.SecurityContext;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.core.userdetails.UsernameNotFoundException;
import org.springframework.security.web.authentication.WebAuthenticationDetailsSource;
import org.springframework.web.filter.OncePerRequestFilter;

import com.example.spring_security_demo.repository.UserRepository;
import com.example.spring_security_demo.service.JwtService;
import com.example.spring_security_demo.service.JwtService.ValidatedToken;

import io.jsonwebtoken.JwtException;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;

public class JwtAuthenticationFilter extends OncePerRequestFilter {

    // A string literal can also be used as the value of the controller's @RequestAttribute.
    public static final String VALIDATED_TOKEN_ATTRIBUTE = "com.example.spring_security_demo.config.JwtAuthenticationFilter.validatedToken";

    private static final String BEARER_PREFIX = "Bearer ";

    private final JwtService jwtService;
    private final UserRepository userRepository;
    private final AccountStatusUserDetailsChecker userDetailsChecker = new AccountStatusUserDetailsChecker();
    private final WebAuthenticationDetailsSource authenticationDetailsSource = new WebAuthenticationDetailsSource();

    public JwtAuthenticationFilter(JwtService jwtService, UserRepository userRepository) {
        this.jwtService = jwtService;
        this.userRepository = userRepository;
    }

    // Spring calls this method before the request reaches a controller. The request
    // contains what the client sent, the response is what we send back, and the
    // filter chain lets the rest of the application continue processing the
    // request.
    @Override
    protected void doFilterInternal(@NonNull HttpServletRequest request, @NonNull HttpServletResponse response,
            @NonNull FilterChain filterChain) throws ServletException, IOException {

        // Read the Authorization header. A JWT client sends a value like "Bearer
        // <jwt>".
        String authorization = request.getHeader(HttpHeaders.AUTHORIZATION);

        // The || operator stops checking as soon as one condition is true. If the
        // header is missing, its value is null and we skip the remaining checks.
        if (authorization == null ||
        // regionMatches checks from index 0 for "Bearer " including the space.
        // The first argument, true, makes the comparison ignore case. The ! flips the
        // result.
                !authorization.regionMatches(true, 0, BEARER_PREFIX, 0, BEARER_PREFIX.length())
                ||
                // An Authentication already in the security context means this filter
                // can leave it in place and let the request continue.
                SecurityContextHolder.getContext().getAuthentication() != null) {

            // Let the remaining filters run. Spring Security still decides whether
            // the requested endpoint needs an authenticated user.
            filterChain.doFilter(request, response);
            // Exit this filter so it does not try to read or validate a JWT below.
            return;
        }

        // If token validation or an account check throws, jump to the catch block.
        try {
            // Skip the characters in "Bearer " to get just the JWT. trim() removes
            // any extra whitespace at the beginning or end of that value.
            String token = authorization.substring(BEARER_PREFIX.length()).trim();

            // Check the JWT signature and expiration, then look up its fingerprint
            // in the revocation table. On success, this returns the verified username
            // from the JWT's subject (sub), plus its fingerprint and expiration time.
            ValidatedToken validatedToken = jwtService.validateToken(token);

            // Use the verified username to load the current account from the database.
            // findByUsername returns an Optional. If it is empty, orElseThrow creates
            // and throws the exception inside the () -> expression.
            UserDetails user = userRepository.findByUsername(validatedToken.username())
                    .orElseThrow(() -> new UsernameNotFoundException("User not found"));

            // Spring Security reads the status flags on UserDetails. It throws if
            // the account is locked, disabled, or expired, or its credentials have expired.
            // This demo's User stores the enabled flag and uses the default passing
            // values for the lock and expiration checks.
            userDetailsChecker.check(user);

            // Create an object that tells Spring Security the user is already
            // authenticated.
            // The arguments are the principal (who the user is), null for credentials
            // because we already verified the JWT, and the user's granted roles or
            // permissions.
            UsernamePasswordAuthenticationToken authentication = UsernamePasswordAuthenticationToken.authenticated(
                    user, null, user.getAuthorities());

            // Attach request metadata such as the remote IP address and the session ID
            // if this request already has a session.
            authentication.setDetails(authenticationDetailsSource.buildDetails(request));

            // Create an empty SecurityContext, which is Spring Security's container
            // for the current Authentication.
            SecurityContext context = SecurityContextHolder.createEmptyContext();

            // Put the authenticated user and their permissions into that container.
            context.setAuthentication(authentication);

            // Make this context available to Spring Security and the rest of the
            // application as they handle this request.
            SecurityContextHolder.setContext(context);

            // Also save the validated token data on this HTTP request. The logout
            // controller reads it to revoke this specific token.
            request.setAttribute(VALIDATED_TOKEN_ATTRIBUTE, validatedToken);

        } catch (JwtException | IllegalArgumentException | AuthenticationException exception) {
            // Tell the client that Bearer authentication failed.
            response.setHeader(HttpHeaders.WWW_AUTHENTICATE, "Bearer error=\"invalid_token\"");
            // Set the HTTP response status to 401 Unauthorized.
            response.setStatus(HttpServletResponse.SC_UNAUTHORIZED);
            // Stop here so this rejected request cannot reach the remaining filters or
            // controller.
            return;
        }

        // Continue through the remaining filters with the authenticated user in the
        // security context. The controller runs if Spring Security allows access.
        filterChain.doFilter(request, response);
    }
}
