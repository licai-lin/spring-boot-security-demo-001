# Spring Security Demo architecture

One Spring Boot application serves the Thymeleaf demo at `/demo`, the REST API, and the springdoc Swagger UI and OpenAPI documents. The demo uses a server-side session for sign-in. API clients send a bearer JWT on each protected request.

## Request routing

```mermaid
flowchart TD
    Browser["Browser demo"] --> SessionChain["Browser and OAuth2 security chain"]
    Browser -->|Signup, verify, resend| ApiChain["Stateless API security chain"]
    Client["REST client or Swagger UI"] --> ApiChain
    SessionChain --> Demo["DemoController and SocialLoginController"]
    ApiChain --> Api["AuthenticationController and UserController"]
    Demo --> Services["Account, social login, and JWT services"]
    Api --> Services
    SessionChain <-->|Provider redirect and callback| Providers["Google and GitHub"]
    Services --> SMTP["Gmail SMTP for verification email"]
    Services -->|Spring Data JPA| Postgres[("PostgreSQL")]
    SessionChain -->|Spring Session JDBC in production| Postgres
```

`SocialLoginConfiguration` registers the first security filter chain for `/demo`, `/demo/**`, `/oauth2/authorization/**`, `/login/oauth2/code/**`, and `/auth/social/**`. It creates HTTP sessions as needed and applies CSRF protection to browser POSTs. OAuth authorization and callback handling use the browser session.

`SecurityConfiguration` handles the remaining routes. It applies the configured CORS policy and uses `JwtAuthenticationFilter` to authenticate bearer tokens without an HTTP session. Signup, verification, resend, login, and the OpenAPI and Swagger resources are public. The [README API table](../README.md#api-endpoints) lists the account and user endpoints.

## Email signup and the bearer API

1. **Signup and verification.** `AuthenticationService` normalizes the email, hashes the password with BCrypt, and creates a disabled account. It saves a verification code that expires after 15 minutes and sends it through `EmailService`. Resend replaces the code. Successful verification enables the account and clears the code and its expiration.
2. **Login.** Spring Security checks the email and password for an enabled account. `JwtService` signs a token with the username as its subject. Its default lifetime is one hour.
3. **Protected requests.** `JwtAuthenticationFilter` validates the token signature and expiration, checks the revocation table, then loads the current account by username and checks its status. A valid token and account populate the security context for that request.
4. **API logout.** `POST /auth/logout` stores a fingerprint of the validated token signature and its expiration in `revoked_tokens`. Subsequent requests with that token receive HTTP 401.

## Browser sessions

`DemoController` serves `templates/demo.html`, which loads `static/demo.js`. The signup, verification, and resend forms call the public API routes. The password login form posts to `/demo/login` and uses the same Spring Security authentication manager as the API.

On successful password or social sign-in, `DemoSession` rotates the session ID and stores the account ID in the server-side session. `GET /demo` reloads the enabled account for display. `GET /demo/profile` and `GET /demo/users` require an active demo session. `POST /demo/logout` invalidates that session and redirects to `/demo`.

## Google and GitHub sign-in

1. The demo shows a provider button when both of its OAuth credentials are configured. Spring Security starts the redirect at `/oauth2/authorization/{provider}` and handles the callback at `/login/oauth2/code/{provider}`.
2. `SocialLoginController` looks up the provider identity by the Google OpenID Connect subject or numeric GitHub user ID. If that identity is already linked to an enabled account, the controller prepares a one-time continuation that expires after two minutes.
3. For a new identity, the controller checks the provider email. A verified Gmail or Google Workspace address, or a primary verified GitHub email, can be used to create a new account directly. Other usable provider addresses require an email challenge. If the provider returns no usable address, `POST /auth/social/email` accepts one in the same browser session.
4. An email that matches an existing verified account always requires a code sent to the account's stored address before the provider can be linked. An unverified account must finish signup verification first. A social email challenge expires after ten minutes and allows up to five attempts.
5. `POST /demo/social/confirm` completes an email challenge and starts the demo session. `POST /demo/social/login` consumes the one-time continuation when a challenge was unnecessary. The controller also implements `POST /auth/social/confirm` and `POST /auth/social/token` for completing the same session-bound flows and receiving a JWT.

## Persistence and deployment

| PostgreSQL tables | Data |
| --- | --- |
| `users`, `user_authorities` | Accounts, signup verification state, and granted authorities. |
| `user_identities` | Provider identities linked to `users.id`. The pair `(provider, provider_user_id)` is unique. |
| `revoked_tokens` | Revoked JWT fingerprints and their expiration timestamps. |
| `spring_session`, `spring_session_attributes` | Browser sessions and their attributes in the production profile. |

Local development uses in-memory HTTP sessions by default. `Dockerfile.vercel` runs the production profile, which uses Spring Session JDBC so browser sessions and pending OAuth state can survive a change of container instance. The profile also enables secure session cookies and processes forwarded headers so OAuth callbacks use the public HTTPS origin.

GitHub Actions tests and packages changes against PostgreSQL. A successful CI run for a push or manual run on `main` deploys the tested commit to Vercel. Changes limited to the root `README.md` and files under `docs/` skip automatic CI and therefore do not start deployment. `vercel.json` disables Vercel's Git-triggered deployments and redirects `/` to `/demo`.
