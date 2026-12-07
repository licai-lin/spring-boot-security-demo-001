# Spring Security Demo architecture

The application is a Spring Boot REST API for account registration, email verification, and JWT-based authentication. PostgreSQL stores accounts, granted authorities, and revoked tokens. An SMTP server delivers verification emails.

## Component tree

```text
spring-security-demo/
├── pom.xml                                          Maven build and dependencies
├── src/
│   ├── main/
│   │                                                ├── java/com/example/spring_security_demo/
│   │   │   ├── SpringSecurityDemoApplication.java   Application entry point
│   │   │                                            ├── config/
│   │   │   │   ├── SecurityConfiguration.java       Stateless security, CORS, and route access
│   │   │   │   ├── JwtAuthenticationFilter.java     Bearer token and account checks
│   │   │   │   └── AuthenticationConfig.java        Email-based account lookup and BCrypt
│   │   │                                            ├── controller/
│   │   │   │   ├── AuthenticationController.java    Signup, verification, login, and logout
│   │   │   │   └── UserController.java              Current user and user list
│   │   │                                            ├── service/
│   │   │   │   ├── AuthenticationService.java       Registration, verification, and credentials
│   │   │   │   ├── JwtService.java                  Token issuance, validation, and revocation
│   │   │   │   ├── UserService.java                 User listing
│   │   │   │   └── EmailService.java                Verification email delivery
│   │   │                                            ├── repository/
│   │   │   │   ├── UserRepository.java              Account lookups and updates
│   │   │   │   └── RevokedTokenRepository.java      Revocation lookups and updates
│   │   │   ├── entity/                              User, Authority, and RevokedToken
│   │   │   ├── dto/                                 Signup, login, and verification inputs
│   │   │   └── responses/                           Signup and login outputs
│   │   └── resources/application.properties         Database, JWT, SMTP, and CORS settings
│   └── test/                                        API security and application context tests
└── docs/
    └── architecture.md
```

## Runtime architecture

```text
┌─────────────────────────────────────────────────┐
│ HTTP client                                     │
└─────────────────────────────────────────────────┘
                         │
                         ▼
┌─────────────────────────────────────────────────┐
│ Spring Security filter chain                    │
│ CORS, bearer JWT, and route access              │
└─────────────────────────────────────────────────┘
                         │
                         ▼
┌─────────────────────────────────────────────────┐
│ Spring MVC controllers                          │
│ AuthenticationController and UserController     │
└─────────────────────────────────────────────────┘
                         │
                         ▼
┌─────────────────────────────────────────────────┐    ┌──────────────────────┐
│ Application services                            │───▶│ SMTP server          │
│ AuthenticationService, JwtService,              │    │ Verification emails  │
│ UserService, and EmailService                   │    └──────────────────────┘
└─────────────────────────────────────────────────┘
                         │
                         ▼
┌─────────────────────────────────────────────────┐
│ Spring Data JPA repositories                    │
│ UserRepository and RevokedTokenRepository       │
└─────────────────────────────────────────────────┘
                         │
                         ▼
┌─────────────────────────────────────────────────┐
│ PostgreSQL                                      │
│ users, user_authorities, and revoked_tokens     │
└─────────────────────────────────────────────────┘
```

Spring Security runs before Spring MVC. For a bearer-authenticated request, the filter calls `JwtService` to check the token and consults `UserRepository` to load the current account. It then makes the authenticated user and their authorities available to the controller through the request's security context.

## API routes

| Method and path | Access | Purpose |
| --- | --- | --- |
| `POST /auth/signup` | Public | Create an account and email a code the user needs before they can sign in. |
| `POST /auth/verify` | Public | Verify the code and enable the account. |
| `POST /auth/resend` | Public | Replace and resend the verification code for an unverified account. |
| `POST /auth/login` | Public | Check email and password and return a signed JWT and its lifetime. |
| `POST /auth/logout` | Bearer JWT | Revoke the presented token. |
| `GET /users/me` | Bearer JWT | Return the authenticated user's profile. |
| `GET /users/` | Bearer JWT | List users. |

## Main request flows

1. **Signup and verification.** `AuthenticationService` hashes the password with BCrypt, saves a disabled account with a code that expires after 15 minutes, and sends the code through `EmailService`. Successful verification enables the account and clears the stored code and expiration.
2. **Login.** Spring Security authenticates the account by email and password. `JwtService` signs a token whose subject is the account's username. The client sends it on subsequent requests in the `Authorization: Bearer <token>` header.
3. **Authenticated requests.** The filter checks the JWT signature, expiration, and revocation status. It loads the account by username and checks its current status before setting the security context. Each request is authenticated independently of an HTTP session.
4. **Logout.** `JwtService` stores the presented token's fingerprint and expiration in PostgreSQL. Later requests that present the same token receive HTTP 401.

## Social sign-in

`SocialLoginConfiguration` uses Spring Security's OAuth2 client for the provider redirect and callback. The HTTP session holds the pending authorization request, a one-time email challenge when needed, and a short-lived sign-in result. A CSRF-protected POST completes the browser sign-in. Password and social sign-in both store the account ID in the server-side session. On each request to `/demo`, Thymeleaf renders the active account's username and email. Browser logout invalidates the session. The API authenticates requests with bearer JWTs.

`user_identities` maps a Google subject or GitHub user ID to an existing `users.id`. The database enforces uniqueness on `(provider, provider_user_id)`. A provider's email can identify a potential match. A first-time match to a verified account requires a code sent to the stored address before the app saves the new sign-in method. That challenge expires after ten minutes and allows five attempts.
