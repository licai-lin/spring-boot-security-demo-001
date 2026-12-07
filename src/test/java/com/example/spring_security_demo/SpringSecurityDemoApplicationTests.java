package com.example.spring_security_demo;

import static org.assertj.core.api.Assertions.assertThat;
import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.not;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.csrf;
import static org.springframework.test.web.client.match.MockRestRequestMatchers.requestTo;
import static org.springframework.test.web.client.response.MockRestResponseCreators.withSuccess;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.redirectedUrl;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.regex.Pattern;

import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.context.TestConfiguration;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Import;
import org.springframework.context.annotation.Primary;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.mock.web.MockHttpSession;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.oauth2.client.OAuth2AuthorizedClient;
import org.springframework.security.oauth2.client.authentication.OAuth2AuthenticationToken;
import org.springframework.security.oauth2.client.registration.ClientRegistrationRepository;
import org.springframework.security.oauth2.client.web.HttpSessionOAuth2AuthorizedClientRepository;
import org.springframework.security.oauth2.core.OAuth2AccessToken;
import org.springframework.security.oauth2.core.oidc.OidcIdToken;
import org.springframework.security.oauth2.core.oidc.user.DefaultOidcUser;
import org.springframework.security.oauth2.core.user.DefaultOAuth2User;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.test.web.client.MockRestServiceServer;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.client.RestClient;

import com.example.spring_security_demo.controller.SocialLoginController;
import com.example.spring_security_demo.entity.User;
import com.example.spring_security_demo.repository.UserIdentityRepository;
import com.example.spring_security_demo.repository.UserRepository;
import com.example.spring_security_demo.service.EmailService;
import com.jayway.jsonpath.JsonPath;

@SpringBootTest(properties = {
		"app.oauth.google.client-id=google-test-id",
		"app.oauth.google.client-secret=google-test-secret",
		"app.oauth.github.client-id=github-test-id",
		"app.oauth.github.client-secret=github-test-secret"
})
@AutoConfigureMockMvc
@Import(SpringSecurityDemoApplicationTests.GitHubHttp.class)
@Transactional
class SpringSecurityDemoApplicationTests {

	@Autowired
	private MockMvc mvc;

	@Autowired
	private SocialLoginController socialLogin;

	@Autowired
	private UserRepository users;

	@Autowired
	private UserIdentityRepository identities;

	@Autowired
	private PasswordEncoder passwordEncoder;

	@Autowired
	private HttpSessionOAuth2AuthorizedClientRepository authorizedClients;

	@Autowired
	private ClientRegistrationRepository registrations;

	@Autowired
	private MockRestServiceServer githubServer;

	@MockitoBean
	private EmailService emailService;

	@Test
	void contextLoads() {
	}

	@Test
	void swaggerUiAndOpenApiAreAvailableWithoutAToken() throws Exception {
		mvc.perform(get("/swagger-ui.html"))
				.andExpect(status().isFound())
				.andExpect(redirectedUrl("/swagger-ui/index.html"));
		mvc.perform(get("/swagger-ui/index.html")).andExpect(status().isOk());
		mvc.perform(get("/v3/api-docs/swagger-config")).andExpect(status().isOk());
		mvc.perform(get("/v3/api-docs.yaml")).andExpect(status().isOk());
		mvc.perform(get("/v3/api-docs"))
				.andExpect(status().isOk())
				.andExpect(jsonPath("$.components.securitySchemes.bearerAuth.scheme").value("bearer"))
				.andExpect(jsonPath("$.paths['/auth/login'].post").exists())
				.andExpect(jsonPath("$.paths['/auth/login'].post.security").doesNotHaveJsonPath())
				.andExpect(jsonPath("$.paths['/auth/logout'].post.security[0].bearerAuth").isArray())
				.andExpect(jsonPath("$.paths['/users/me'].get.security[0].bearerAuth").isArray())
				.andExpect(jsonPath("$.paths['/users/'].get.security[0].bearerAuth").isArray());
	}

	@Test
	void demoStartsAuthorizationAtBothProviders() throws Exception {
		mvc.perform(get("/demo"))
				.andExpect(content().string(containsString("/oauth2/authorization/google")))
				.andExpect(content().string(containsString("/oauth2/authorization/github")));
		mvc.perform(get("/oauth2/authorization/google"))
				.andExpect(status().is3xxRedirection())
				.andExpect(header().string(HttpHeaders.LOCATION, containsString("https://accounts.google.com/")))
				.andExpect(header().string(HttpHeaders.LOCATION, containsString("/login/oauth2/code/google")))
				.andExpect(header().string(HttpHeaders.LOCATION, containsString("state=")));
		mvc.perform(get("/oauth2/authorization/github"))
				.andExpect(status().is3xxRedirection())
				.andExpect(header().string(HttpHeaders.LOCATION, containsString("https://github.com/login/oauth/authorize")))
				.andExpect(header().string(HttpHeaders.LOCATION, containsString("/login/oauth2/code/github")));
		mvc.perform(get("/login/oauth2/code/google").param("code", "unused").param("state", "unexpected"))
				.andExpect(redirectedUrl("/demo"));
	}

	@Test
	void demoRendersTheSignedInAccountOnRefreshAndClearsItOnLogout() throws Exception {
		String email = "demo-session@example.com";
		String password = "demo-session-password";
		User user = new User("demo-session-user", email, passwordEncoder.encode(password));
		user.setEnabled(true);
		users.save(user);

		mvc.perform(get("/demo/profile")).andExpect(status().isUnauthorized());
		MockHttpSession session = new MockHttpSession();
		String anonymousSessionId = session.getId();
		mvc.perform(post("/demo/login").session(session).param("email", email).param("password", password))
				.andExpect(status().isForbidden());
		mvc.perform(post("/demo/login").session(session).with(csrf()).param("email", email).param("password", "wrong"))
				.andExpect(redirectedUrl("/demo?loginError"));
		mvc.perform(post("/demo/login").session(session).with(csrf()).param("email", email).param("password", password))
				.andExpect(redirectedUrl("/demo"));
		assertThat(session.getId()).isNotEqualTo(anonymousSessionId);

		for (int visit = 0; visit < 2; visit++) {
			mvc.perform(get("/demo").session(session))
					.andExpect(content().string(containsString("id=\"account-username\">demo-session-user")))
					.andExpect(content().string(containsString("id=\"account-email\">" + email)))
					.andExpect(content().string(not(containsString("id=\"signup\""))))
					.andExpect(content().string(not(containsString("id=\"verify\""))))
					.andExpect(content().string(not(containsString("id=\"login\""))));
		}
		mvc.perform(get("/demo/profile").session(session)).andExpect(status().isOk())
				.andExpect(jsonPath("$.email").value(email));
		mvc.perform(get("/users/me").session(session)).andExpect(status().isUnauthorized());
		mvc.perform(post("/demo/logout").session(session)).andExpect(status().isForbidden());
		mvc.perform(post("/demo/logout").session(session).with(csrf())).andExpect(redirectedUrl("/demo"));
		assertThat(session.isInvalid()).isTrue();
		mvc.perform(get("/demo"))
				.andExpect(content().string(containsString("Log in to see your account.")))
				.andExpect(content().string(containsString("id=\"signup\"")))
				.andExpect(content().string(containsString("id=\"verify\"")))
				.andExpect(content().string(containsString("id=\"login\"")));
	}

	@Test
	void firstGoogleSignInLinksOnlyAfterEmailCodeAndKeepsPassword() throws Exception {
		String email = "social-existing@example.com";
		User user = new User("social-existing", email, passwordEncoder.encode("original-password"));
		user.setEnabled(true);
		users.save(user);

		MockHttpSession session = completeProviderLogin(google("existing-google-user", email, true));
		assertThat(identities.findLinkedUser("google", "existing-google-user")).isEmpty();
		mvc.perform(get("/demo").session(session))
				.andExpect(content().string(containsString("We found an existing account")))
				.andExpect(content().string(containsString("name=\"_csrf\"")));
		String code = emailedCode(email);

		mvc.perform(post("/auth/social/confirm").session(session).param("code", code))
				.andExpect(status().isForbidden());
		mvc.perform(post("/auth/social/confirm").with(csrf()).param("code", code))
				.andExpect(status().isBadRequest());
		mvc.perform(post("/auth/social/confirm").session(session).with(csrf()).param("code", "00000000"))
				.andExpect(status().isBadRequest())
				.andExpect(content().string(containsString("That code is incorrect")));
		String response = mvc.perform(post("/auth/social/confirm").session(session).with(csrf()).param("code", code))
				.andExpect(status().isOk())
				.andExpect(header().string(HttpHeaders.CACHE_CONTROL, "no-store"))
				.andReturn().getResponse().getContentAsString();
		String token = JsonPath.read(response, "$.token");
		mvc.perform(get("/users/me").header(HttpHeaders.AUTHORIZATION, "Bearer " + token))
				.andExpect(status().isOk()).andExpect(jsonPath("$.id").value(user.getId()));
		mvc.perform(post("/auth/social/confirm").session(session).with(csrf()).param("code", code))
				.andExpect(status().isBadRequest());
		assertThat(passwordEncoder.matches("original-password", user.getPassword())).isTrue();
		assertThat(users.findAllByEmailIgnoreCase(email)).extracting(User::getId).containsExactly(user.getId());
	}

	@Test
	void newGoogleAccountAndReturningSignInUseTheStableSubject() throws Exception {
		MockHttpSession firstSession = completeProviderLogin(google("new-google-user", "social-new@gmail.com", true));
		User user = identities.findLinkedUser("google", "new-google-user").orElseThrow();
		assertThat(user.getPassword()).isNull();
		assertThat(user.getEmail()).isEqualTo("social-new@gmail.com");
		mvc.perform(get("/demo").session(firstSession))
				.andExpect(content().string(containsString("id=\"social-login\"")));
		mvc.perform(get("/users/me").session(firstSession)).andExpect(status().isUnauthorized());
		mvc.perform(post("/demo/social/login").session(firstSession).with(csrf()))
				.andExpect(status().isNoContent());
		mvc.perform(get("/demo").session(firstSession))
				.andExpect(content().string(containsString("id=\"account-email\">social-new@gmail.com")));
		mvc.perform(post("/auth/social/token").session(firstSession).with(csrf())).andExpect(status().isBadRequest());

		MockHttpSession laterSession = completeProviderLogin(google("new-google-user", "different@example.com", false));
		mvc.perform(post("/auth/social/token").session(laterSession).with(csrf()))
				.andExpect(status().isOk()).andExpect(jsonPath("$.token").isString());
		assertThat(identities.findLinkedUser("google", "new-google-user")).hasValueSatisfying(linked ->
				assertThat(linked.getId()).isEqualTo(user.getId()));
		verify(emailService, never()).sendVerificationEmail(anyString(), anyString(), anyString());
	}

	@Test
	void githubWithoutEmailCanUseAnEmailCodeToReachTheSameAccountAsGoogle() throws Exception {
		String email = "multiple-providers@gmail.com";
		completeProviderLogin(google("multiple-providers-google", email, true));
		User user = identities.findLinkedUser("google", "multiple-providers-google").orElseThrow();
		DefaultOAuth2User github = new DefaultOAuth2User(List.of(new SimpleGrantedAuthority("OAUTH2_USER")),
				Map.of("id", 12345), "id");
		MockHttpSession session = completeProviderLogin(new OAuth2AuthenticationToken(github, github.getAuthorities(), "github"));
		mvc.perform(get("/demo").session(session))
				.andExpect(content().string(containsString("id=\"social-email\"")));
		mvc.perform(post("/auth/social/email").session(session).with(csrf()).param("email", email))
				.andExpect(status().isNoContent());
		mvc.perform(post("/demo/social/confirm").session(session).with(csrf()).param("code", emailedCode(email)))
				.andExpect(status().isNoContent());
		mvc.perform(get("/demo").session(session))
				.andExpect(content().string(containsString("id=\"account-email\">" + email)));
		assertThat(identities.findLinkedUser("github", "12345")).hasValueSatisfying(linked ->
				assertThat(linked.getId()).isEqualTo(user.getId()));
	}

	@Test
	void githubPrivateVerifiedPrimaryEmailSupportsNewUserSignup() throws Exception {
		githubServer.expect(requestTo("https://api.github.com/user/emails"))
				.andExpect(org.springframework.test.web.client.match.MockRestRequestMatchers.header(
						HttpHeaders.AUTHORIZATION, "Bearer test-github-access-token"))
				.andRespond(withSuccess("""
						[
						  {"email":"secondary@example.com","primary":false,"verified":true,"visibility":null},
						  {"email":"private-github@example.com","primary":true,"verified":true,"visibility":"private"}
						]
						""", MediaType.APPLICATION_JSON));
		DefaultOAuth2User github = new DefaultOAuth2User(List.of(new SimpleGrantedAuthority("OAUTH2_USER")),
				Map.of("id", 54321), "id");
		OAuth2AuthenticationToken login = new OAuth2AuthenticationToken(github, github.getAuthorities(), "github");
		MockHttpSession session = new MockHttpSession();
		MockHttpServletRequest request = new MockHttpServletRequest();
		request.setSession(session);
		MockHttpServletResponse response = new MockHttpServletResponse();
		Instant now = Instant.now();
		OAuth2AccessToken accessToken = new OAuth2AccessToken(OAuth2AccessToken.TokenType.BEARER,
				"test-github-access-token", now, now.plusSeconds(60), Set.of("user:email"));
		authorizedClients.saveAuthorizedClient(new OAuth2AuthorizedClient(registrations.findByRegistrationId("github"),
				login.getName(), accessToken), login, request, response);

		socialLogin.oauthSuccess(request, response, login);
		githubServer.verify();
		assertThat((OAuth2AuthorizedClient) authorizedClients.loadAuthorizedClient("github", login, request)).isNull();
		assertThat(identities.findLinkedUser("github", "54321")).hasValueSatisfying(linked ->
				assertThat(linked.getEmail()).isEqualTo("private-github@example.com"));
		mvc.perform(post("/auth/social/token").session(session).with(csrf())).andExpect(status().isOk());
		verify(emailService, never()).sendVerificationEmail(anyString(), anyString(), anyString());
	}

	@Test
	void matchingUnverifiedPasswordAccountIsNeverEnabledBySocialLogin() throws Exception {
		String email = "pending-local@gmail.com";
		users.save(new User("pending-local", email, passwordEncoder.encode("original-password")));
		MockHttpSession session = completeProviderLogin(google("pending-local-google", email, true));
		mvc.perform(get("/demo").session(session))
				.andExpect(content().string(containsString("Finish verifying your existing account")));
		assertThat(identities.findLinkedUser("google", "pending-local-google")).isEmpty();
		verify(emailService, never()).sendVerificationEmail(anyString(), anyString(), anyString());
	}

	private MockHttpSession completeProviderLogin(OAuth2AuthenticationToken authentication) throws Exception {
		MockHttpSession session = new MockHttpSession();
		MockHttpServletRequest request = new MockHttpServletRequest();
		request.setSession(session);
		MockHttpServletResponse response = new MockHttpServletResponse();
		socialLogin.oauthSuccess(request, response, authentication);
		assertThat(response.getRedirectedUrl()).isEqualTo("/demo");
		return session;
	}

	private OAuth2AuthenticationToken google(String subject, String email, boolean verified) {
		Instant now = Instant.now();
		OidcIdToken idToken = new OidcIdToken("test-id-token", now, now.plusSeconds(60),
				Map.of("sub", subject, "email", email, "email_verified", verified));
		DefaultOidcUser google = new DefaultOidcUser(List.of(new SimpleGrantedAuthority("OIDC_USER")), idToken);
		return new OAuth2AuthenticationToken(google, google.getAuthorities(), "google");
	}

	private String emailedCode(String email) throws Exception {
		ArgumentCaptor<String> body = ArgumentCaptor.forClass(String.class);
		verify(emailService).sendVerificationEmail(eq(email), anyString(), body.capture());
		var code = Pattern.compile("<strong>([0-9]{8})</strong>").matcher(body.getValue());
		assertThat(code.find()).isTrue();
		return code.group(1);
	}

	@TestConfiguration(proxyBeanMethods = false)
	static class GitHubHttp {

		private final RestClient.Builder builder = RestClient.builder().baseUrl("https://api.github.com");

		@Bean
		MockRestServiceServer githubServer() {
			return MockRestServiceServer.bindTo(builder).build();
		}

		@Bean
		@Primary
		RestClient testGitHubClient(MockRestServiceServer githubServer) {
			return builder.build();
		}
	}
}
