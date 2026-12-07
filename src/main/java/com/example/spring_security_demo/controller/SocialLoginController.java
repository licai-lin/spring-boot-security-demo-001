package com.example.spring_security_demo.controller;

import java.io.IOException;
import java.io.Serializable;
import java.time.Duration;
import java.time.Instant;
import java.util.Arrays;
import java.util.Optional;

import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.http.CacheControl;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.AuthenticationException;
import org.springframework.security.oauth2.client.OAuth2AuthorizedClient;
import org.springframework.security.oauth2.client.authentication.OAuth2AuthenticationToken;
import org.springframework.security.oauth2.client.web.HttpSessionOAuth2AuthorizedClientRepository;
import org.springframework.security.oauth2.core.oidc.user.OidcUser;
import org.springframework.stereotype.Controller;
import org.springframework.util.StringUtils;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.client.RestClient;
import org.springframework.web.client.RestClientException;
import org.springframework.web.server.ResponseStatusException;
import org.springframework.web.util.WebUtils;

import com.example.spring_security_demo.entity.User;
import com.example.spring_security_demo.repository.UserRepository;
import com.example.spring_security_demo.responses.LoginResponse;
import com.example.spring_security_demo.service.JwtService;
import com.example.spring_security_demo.service.SocialLoginEmail;
import com.example.spring_security_demo.service.SocialLoginService;
import com.example.spring_security_demo.service.SocialLoginService.Identity;
import com.fasterxml.jackson.annotation.JsonIgnoreProperties;

import io.swagger.v3.oas.annotations.Hidden;
import jakarta.mail.internet.AddressException;
import jakarta.mail.internet.InternetAddress;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import jakarta.servlet.http.HttpSession;

@Controller
public class SocialLoginController {

    static final String FLOW_ATTRIBUTE = "springSecurityDemo.socialLoginFlow";
    private static final Duration EMAIL_LIFETIME = Duration.ofMinutes(10);
    private static final Duration TOKEN_HANDOFF_LIFETIME = Duration.ofMinutes(2);
    private static final int CODE_ATTEMPTS = 5;

    private final HttpSessionOAuth2AuthorizedClientRepository authorizedClients;
    private final SocialLoginService accounts;
    private final SocialLoginEmail emailCodes;
    private final JwtService jwtService;
    private final RestClient github;

    public SocialLoginController(HttpSessionOAuth2AuthorizedClientRepository authorizedClients,
            SocialLoginService accounts, SocialLoginEmail emailCodes, JwtService jwtService, RestClient github) {
        this.authorizedClients = authorizedClients;
        this.accounts = accounts;
        this.emailCodes = emailCodes;
        this.jwtService = jwtService;
        this.github = github;
    }

    public void oauthSuccess(HttpServletRequest request, HttpServletResponse response, Authentication authentication)
            throws IOException {
        OAuth2AuthenticationToken login = (OAuth2AuthenticationToken) authentication;
        String provider = login.getAuthorizedClientRegistrationId();
        HttpSession session = request.getSession();
        synchronized (WebUtils.getSessionMutex(session)) {
            try {
                session.setAttribute(FLOW_ATTRIBUTE, start(login, request));
            } catch (ResponseStatusException exception) {
                session.setAttribute(FLOW_ATTRIBUTE, new Failure(exception.getReason()));
            } catch (DataIntegrityViolationException exception) {
                session.setAttribute(FLOW_ATTRIBUTE, new Failure("Start social sign-in again to continue."));
            } catch (RestClientException exception) {
                session.setAttribute(FLOW_ATTRIBUTE, new Failure("GitHub could not return your email. Try again."));
            } finally {
                authorizedClients.removeAuthorizedClient(provider, login, request, response);
            }
        }
        response.sendRedirect(request.getContextPath() + "/demo");
    }

    public void oauthFailure(HttpServletRequest request, HttpServletResponse response, AuthenticationException exception)
            throws IOException {
        request.getSession().setAttribute(FLOW_ATTRIBUTE, new Failure("Social sign-in couldn't finish. Try again."));
        response.sendRedirect(request.getContextPath() + "/demo");
    }

    private Flow start(OAuth2AuthenticationToken login, HttpServletRequest request) {
        String provider = login.getAuthorizedClientRegistrationId();
        Identity identity = new Identity(provider, providerSubject(login));
        Optional<User> linked = accounts.findLinkedAccount(identity);
        if (linked.isPresent()) {
            return ready(linked.get());
        }

        ProviderEmail providerEmail = providerEmail(login, request);
        if (providerEmail == null) {
            return new EmailStep(identity, Instant.now().plus(EMAIL_LIFETIME));
        }

        Optional<User> existing = accounts.findAccountByEmail(providerEmail.address());
        if (existing.isPresent() || !providerEmail.trustedForSignup()) {
            return sendCode(identity, providerEmail.address(), existing.orElse(null), existing.isPresent());
        }
        return ready(accounts.register(identity, providerEmail.address()));
    }

    private String providerSubject(OAuth2AuthenticationToken login) {
        if (login.getPrincipal() instanceof OidcUser google) {
            return google.getIdToken().getSubject();
        }
        Object githubId = login.getPrincipal().getAttribute("id");
        if (githubId instanceof Number id) {
            return id.toString();
        }
        throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "The provider didn't return an account ID.");
    }

    private ProviderEmail providerEmail(OAuth2AuthenticationToken login, HttpServletRequest request) {
        if (login.getPrincipal() instanceof OidcUser google) {
            var token = google.getIdToken();
            String email = validEmail(token.getEmail());
            if (email == null || !Boolean.TRUE.equals(token.getEmailVerified())) {
                return null;
            }
            return new ProviderEmail(email, email.endsWith("@gmail.com")
                    || StringUtils.hasText(token.getClaimAsString("hd")));
        }

        OAuth2AuthorizedClient client = authorizedClients.loadAuthorizedClient("github", login, request);
        if (client == null || !client.getAccessToken().getScopes().contains("user:email")) {
            return null;
        }
        GitHubEmail[] emails = github.get().uri("/user/emails")
                .headers(headers -> headers.setBearerAuth(client.getAccessToken().getTokenValue()))
                .header("Accept", "application/vnd.github+json")
                .retrieve().body(GitHubEmail[].class);
        if (emails == null) {
            return null;
        }
        return Arrays.stream(emails).filter(email -> email.primary() && email.verified())
                .map(email -> validEmail(email.email())).filter(email -> email != null).findFirst()
                .map(email -> new ProviderEmail(email, true)).orElse(null);
    }

    @PostMapping("/auth/social/email")
    public ResponseEntity<Void> submitEmail(HttpServletRequest request, @RequestParam String email) {
        HttpSession session = requireSession(request);
        synchronized (WebUtils.getSessionMutex(session)) {
            if (!(session.getAttribute(FLOW_ATTRIBUTE) instanceof EmailStep step) || !isLive(step.expiresAt())) {
                throw expired();
            }
            String address = validEmail(email);
            if (address == null) {
                throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Enter a valid email address.");
            }
            User existing = accounts.findAccountByEmail(address).orElse(null);
            session.setAttribute(FLOW_ATTRIBUTE, sendCode(step.identity(), address, existing, false));
        }
        return ResponseEntity.noContent().build();
    }

    private Challenge sendCode(Identity identity, String address, User existing, boolean showExisting) {
        String email = existing == null ? address : existing.getEmail();
        String codeHash = emailCodes.sendCode(identity, email);
        return new Challenge(identity, email, existing == null ? null : existing.getId(), showExisting,
                codeHash, Instant.now().plus(EMAIL_LIFETIME), CODE_ATTEMPTS);
    }

    @PostMapping("/auth/social/confirm")
    public ResponseEntity<LoginResponse> confirm(HttpServletRequest request, @RequestParam String code) {
        return token(confirmAccount(request, code));
    }

    @Hidden
    @PostMapping("/demo/social/confirm")
    public ResponseEntity<Void> confirmDemoLogin(HttpServletRequest request, @RequestParam String code) {
        return signInToDemo(request, confirmAccount(request, code));
    }

    private User confirmAccount(HttpServletRequest request, String code) {
        HttpSession session = requireSession(request);
        synchronized (WebUtils.getSessionMutex(session)) {
            if (!(session.getAttribute(FLOW_ATTRIBUTE) instanceof Challenge step) || !isLive(step.expiresAt())) {
                throw expired();
            }
            if (!emailCodes.matches(code, step.codeHash())) {
                if (step.attemptsLeft() <= 1) {
                    session.removeAttribute(FLOW_ATTRIBUTE);
                    throw new ResponseStatusException(HttpStatus.TOO_MANY_REQUESTS,
                            "Too many incorrect attempts. Start social sign-in again for a new code.");
                }
                session.setAttribute(FLOW_ATTRIBUTE, step.withFailedAttempt());
                throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "That code is incorrect. Try again.");
            }

            session.removeAttribute(FLOW_ATTRIBUTE);
            return step.userId() == null ? accounts.register(step.identity(), step.email())
                    : accounts.link(step.identity(), step.userId(), step.email());
        }
    }

    @PostMapping("/auth/social/token")
    public ResponseEntity<LoginResponse> exchange(HttpServletRequest request) {
        return token(consumeReadyAccount(request));
    }

    @Hidden
    @PostMapping("/demo/social/login")
    public ResponseEntity<Void> finishDemoLogin(HttpServletRequest request) {
        return signInToDemo(request, consumeReadyAccount(request));
    }

    private User consumeReadyAccount(HttpServletRequest request) {
        HttpSession session = requireSession(request);
        synchronized (WebUtils.getSessionMutex(session)) {
            if (!(session.getAttribute(FLOW_ATTRIBUTE) instanceof Ready step) || !isLive(step.expiresAt())) {
                throw expired();
            }
            session.removeAttribute(FLOW_ATTRIBUTE);
            return accounts.requireActiveAccount(step.userId());
        }
    }

    private ResponseEntity<Void> signInToDemo(HttpServletRequest request, User user) {
        DemoSession.signIn(request, user);
        return ResponseEntity.noContent().build();
    }

    private ResponseEntity<LoginResponse> token(User user) {
        return ResponseEntity.ok().cacheControl(CacheControl.noStore())
                .body(new LoginResponse(jwtService.generateToken(user), jwtService.getExpirationTime()));
    }

    @ExceptionHandler(ResponseStatusException.class)
    ResponseEntity<String> socialError(ResponseStatusException exception) {
        return ResponseEntity.status(exception.getStatusCode()).cacheControl(CacheControl.noStore())
                .body(exception.getReason());
    }

    @ExceptionHandler(DataIntegrityViolationException.class)
    ResponseEntity<String> conflictingAccount() {
        return ResponseEntity.status(HttpStatus.CONFLICT).cacheControl(CacheControl.noStore())
                .body("Start social sign-in again to continue.");
    }

    private static Ready ready(User user) {
        return new Ready(user.getId(), Instant.now().plus(TOKEN_HANDOFF_LIFETIME));
    }

    private static boolean isLive(Instant expiresAt) {
        return expiresAt.isAfter(Instant.now());
    }

    private static HttpSession requireSession(HttpServletRequest request) {
        HttpSession session = request.getSession(false);
        if (session == null) {
            throw expired();
        }
        return session;
    }

    private static ResponseStatusException expired() {
        return new ResponseStatusException(HttpStatus.BAD_REQUEST, "Start social sign-in again to get a new code.");
    }

    private static String validEmail(String input) {
        if (input == null || input.length() > 254) {
            return null;
        }
        String email = UserRepository.normalizeEmail(input);
        try {
            InternetAddress address = new InternetAddress(email, true);
            address.validate();
            return email.equals(address.getAddress()) && !address.isGroup() ? email : null;
        } catch (AddressException exception) {
            return null;
        }
    }

    private record ProviderEmail(String address, boolean trustedForSignup) {}

    @JsonIgnoreProperties(ignoreUnknown = true)
    private record GitHubEmail(String email, boolean primary, boolean verified) {}

    public sealed interface Flow extends Serializable permits EmailStep, Challenge, Ready, Failure {}

    public record EmailStep(Identity identity, Instant expiresAt) implements Flow {}

    public record Challenge(Identity identity, String email, Long userId, boolean showExisting, String codeHash,
            Instant expiresAt, int attemptsLeft) implements Flow {
        Challenge withFailedAttempt() {
            return new Challenge(identity, email, userId, showExisting, codeHash, expiresAt, attemptsLeft - 1);
        }
    }

    public record Ready(Long userId, Instant expiresAt) implements Flow {}

    public record Failure(String message) implements Flow {}
}
