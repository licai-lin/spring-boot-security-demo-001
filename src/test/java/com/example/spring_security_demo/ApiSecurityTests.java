package com.example.spring_security_demo;

import static org.assertj.core.api.Assertions.assertThat;
import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.matchesPattern;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.BDDMockito.given;
import static org.mockito.Mockito.verify;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import java.time.Instant;
import java.util.Optional;
import java.util.Properties;

import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.webmvc.test.autoconfigure.WebMvcTest;
import org.springframework.context.annotation.Import;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.mail.javamail.JavaMailSender;
import org.springframework.security.oauth2.client.registration.ClientRegistrationRepository;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.test.web.servlet.MockMvc;

import com.example.spring_security_demo.config.AuthenticationConfig;
import com.example.spring_security_demo.config.SecurityConfiguration;
import com.example.spring_security_demo.controller.AuthenticationController;
import com.example.spring_security_demo.controller.DemoController;
import com.example.spring_security_demo.controller.UserController;
import com.example.spring_security_demo.entity.User;
import com.example.spring_security_demo.repository.RevokedTokenRepository;
import com.example.spring_security_demo.repository.UserRepository;
import com.example.spring_security_demo.service.AuthenticationService;
import com.example.spring_security_demo.service.EmailService;
import com.example.spring_security_demo.service.JwtService;
import com.example.spring_security_demo.service.UserService;
import com.jayway.jsonpath.JsonPath;

import jakarta.mail.Session;
import jakarta.mail.internet.MimeMessage;

@WebMvcTest(controllers = {AuthenticationController.class, DemoController.class, UserController.class}, properties = {
        "security.jwt.secret-key=MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=",
        "security.jwt.expiration-time=3600000",
        "spring.mail.username=noreply@example.com",
        "APP_AUTH_INCLUDE_VERIFICATION_CODE=true"
})
@Import({AuthenticationConfig.class, SecurityConfiguration.class, AuthenticationService.class, EmailService.class,
        JwtService.class})
class ApiSecurityTests {

    @Autowired
    private MockMvc mvc;

    @Autowired
    private JwtService jwtService;

    @MockitoBean
    private JavaMailSender javaMailSender;

    @MockitoBean
    private ClientRegistrationRepository socialRegistrations;

    @MockitoBean
    private UserRepository userRepository;

    @MockitoBean
    private RevokedTokenRepository revokedTokens;

    @MockitoBean
    private UserService userService;

    @Test
    void browserCanOpenDemoAndLoadItsScriptWithoutAToken() throws Exception {
        mvc.perform(get("/demo").accept(MediaType.TEXT_HTML))
                .andExpect(status().isOk())
                .andExpect(content().contentTypeCompatibleWith(MediaType.TEXT_HTML))
                .andExpect(content().string(containsString("action=\"/demo/login\"")))
                .andExpect(content().string(containsString("src=\"/demo.js\"")));
        mvc.perform(get("/demo.js"))
                .andExpect(status().isOk())
                .andExpect(content().string(containsString("fetch(")));
    }

    @Test
    void localSignupReturnsCodeThatVerifiesTheAccount() throws Exception {
        given(userRepository.save(any(User.class))).willAnswer(invocation -> invocation.getArgument(0));
        MimeMessage verificationEmail = new MimeMessage(Session.getInstance(new Properties()));
        given(javaMailSender.createMimeMessage()).willReturn(verificationEmail);

        String signupResponse = mvc.perform(post("/auth/signup")
                .contentType(MediaType.APPLICATION_JSON)
                .accept(MediaType.APPLICATION_JSON)
                .content("""
                        {"username":"demo","email":"demo@example.com","password":"demo-password"}
                        """))
                .andExpect(status().isOk())
                .andExpect(header().doesNotExist(HttpHeaders.LOCATION))
                .andExpect(jsonPath("$.username").value("demo"))
                .andExpect(jsonPath("$.enabled").value(false))
                .andExpect(jsonPath("$.password").doesNotHaveJsonPath())
                .andExpect(jsonPath("$.verificationCode").value(matchesPattern("[0-9]{6}")))
                .andExpect(jsonPath("$.verificationCodeExpiresAt").exists())
                .andReturn().getResponse().getContentAsString();

        ArgumentCaptor<User> createdUser = ArgumentCaptor.forClass(User.class);
        verify(userRepository).save(createdUser.capture());
        User user = createdUser.getValue();
        given(userRepository.findByLoginEmail("demo@example.com")).willReturn(Optional.of(user));

        String code = JsonPath.read(signupResponse, "$.verificationCode");
        assertThat(user.getVerificationCode()).isEqualTo(code);
        verify(javaMailSender).send(verificationEmail);
        verificationEmail.saveChanges();
        assertThat(verificationEmail.isMimeType("text/html")).isTrue();
        assertThat(verificationEmail.getContent()).asString().contains(code);

        String verificationBody = """
                {"email":"demo@example.com","verificationCode":"%s"}
                """.formatted(code);
        mvc.perform(post("/auth/verify").contentType(MediaType.APPLICATION_JSON).content(verificationBody))
                .andExpect(status().isOk());
        assertThat(user.isEnabled()).isTrue();
        assertThat(user.getVerificationCode()).isNull();
        mvc.perform(post("/auth/verify").contentType(MediaType.APPLICATION_JSON).content(verificationBody))
                .andExpect(status().isBadRequest());
    }

    @Test
    void protectedEndpointReturnsUnauthorizedWithoutRedirect() throws Exception {
        mvc.perform(get("/users/me").accept(MediaType.TEXT_HTML))
                .andExpect(status().isUnauthorized())
                .andExpect(header().string(HttpHeaders.WWW_AUTHENTICATE, "Bearer"))
                .andExpect(header().doesNotExist(HttpHeaders.LOCATION));
    }

    @Test
    void protectedEndpointAcceptsBearerToken() throws Exception {
        User user = new User("demo", "demo@example.com", "password-hash");
        user.setEnabled(true);
        user.setVerificationCode("123456");
        given(userRepository.findByUsername("demo")).willReturn(Optional.of(user));

        mvc.perform(get("/users/me")
                .header(HttpHeaders.AUTHORIZATION, "Bearer " + jwtService.generateToken(user)))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.username").value("demo"))
                .andExpect(jsonPath("$.password").doesNotHaveJsonPath())
                .andExpect(jsonPath("$.verificationCode").doesNotHaveJsonPath());
    }

    @Test
    void logoutRevokesOnlyThePresentedBearerToken() throws Exception {
        User user = new User("demo", "demo@example.com", "password-hash");
        user.setEnabled(true);
        given(userRepository.findByUsername("demo")).willReturn(Optional.of(user));
        String bearer = "Bearer " + jwtService.generateToken(user);
        String otherBearer = "Bearer " + jwtService.generateToken(user);

        mvc.perform(post("/auth/logout"))
                .andExpect(status().isUnauthorized());
        mvc.perform(post("/auth/logout").header(HttpHeaders.AUTHORIZATION, bearer))
                .andExpect(status().isNoContent());

        ArgumentCaptor<String> revokedFingerprint = ArgumentCaptor.forClass(String.class);
        verify(revokedTokens).revoke(revokedFingerprint.capture(), any(Instant.class));
        given(revokedTokens.existsById(revokedFingerprint.getValue())).willReturn(true);

        mvc.perform(get("/users/me").header(HttpHeaders.AUTHORIZATION, bearer))
                .andExpect(status().isUnauthorized())
                .andExpect(header().string(HttpHeaders.WWW_AUTHENTICATE, "Bearer error=\"invalid_token\""));
        mvc.perform(get("/users/me").header(HttpHeaders.AUTHORIZATION, otherBearer))
                .andExpect(status().isOk());
    }
}
