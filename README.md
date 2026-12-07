# Spring Security Demo

A Spring Boot API with email verification, JWT login and logout, and a Thymeleaf browser demo that supports Google and GitHub sign-in.

## Run locally

Install JDK 27 and create a PostgreSQL database. Add a `.env` file in the project root with your database credentials, a JWT key from `openssl rand -base64 32`, and a Gmail address with an app password.

```properties
SPRING_DATASOURCE_URL=jdbc:postgresql://localhost:5432/spring_security_demo
SPRING_DATASOURCE_USERNAME=your_database_user
SPRING_DATASOURCE_PASSWORD=your_database_password
JWT_SECRET_KEY=your_base64_key
SUPPORT_EMAIL=your_address@gmail.com
APP_PASSWORD=your_gmail_app_password
```

Start the app with `./mvnw spring-boot:run` or `mvnw.cmd spring-boot:run` on Windows.

## Enable Google or GitHub sign-in

Add both values for each provider you want to enable to your local `.env` or environment. The demo shows the corresponding button after you restart it.

```properties
GOOGLE_CLIENT_ID=your_google_client_id
GOOGLE_CLIENT_SECRET=your_google_client_secret
GITHUB_CLIENT_ID=your_github_client_id
GITHUB_CLIENT_SECRET=your_github_client_secret
```

| Provider | App registration | Local callback URL |
| --- | --- | --- |
| Google | Create a Web application OAuth client in [Google Auth Platform](https://console.cloud.google.com/auth/clients). | `http://localhost:8080/login/oauth2/code/google` |
| GitHub | Create a [GitHub OAuth App](https://github.com/settings/developers). | `http://localhost:8080/login/oauth2/code/github` |

Open [the browser demo](http://localhost:8080/demo) using the same host and port you registered. Use HTTPS and set `SERVER_SERVLET_SESSION_COOKIE_SECURE=true` for an HTTPS deployment.

The first time a provider returns an email that matches a verified account, the app sends a one-time code to the address on that account. Completing the check adds that provider as a sign-in method for the same account. If the provider supplies no usable email, the demo asks for an address and verifies it by email. Existing accounts awaiting signup verification must finish that flow before adding a social sign-in method. The code and temporary session are scoped to the browser, and the API continues to use bearer JWTs.

## Try it

- Create and verify an account, log in, and view your profile in the [browser demo](http://localhost:8080/demo). The Account section shows your username and email on each refresh while your browser's server-side session is active.
- In [Swagger UI](http://localhost:8080/swagger-ui.html), call `POST /auth/login` with a verified account. Paste the returned `token` into **Authorize**, then try `GET /users/me`.
- Download the OpenAPI spec as [JSON](http://localhost:8080/v3/api-docs) or [YAML](http://localhost:8080/v3/api-docs.yaml).

## Tests

Run `./mvnw test` with PostgreSQL running. For the API security tests with mocked database and mail dependencies, run `./mvnw -Dtest=ApiSecurityTests test`.

## Deploy to Vercel

[CI](.github/workflows/ci.yml) tests and packages the app with Java 27 and a disposable PostgreSQL database. The [deploy workflow](.github/workflows/deploy.yml) uploads the tested commit from `main` after CI succeeds.

1. Create a Vercel project for this repository with the **Container** preset and the repository root as its root directory. [Dockerfile.vercel](Dockerfile.vercel) builds the app and sets the `production` profile.
2. Set `PORT=8080`, `SPRING_DATASOURCE_URL`, `SPRING_DATASOURCE_USERNAME`, `SPRING_DATASOURCE_PASSWORD`, `JWT_SECRET_KEY`, `SUPPORT_EMAIL`, and `APP_PASSWORD` in the project's Vercel production environment. Use a hosted PostgreSQL database. The production profile stores browser sessions in PostgreSQL so login survives a change of container instance.
3. For Google or GitHub sign-in, set the corresponding OAuth credentials in Vercel and register `https://<your-vercel-domain>/login/oauth2/code/google` or `https://<your-vercel-domain>/login/oauth2/code/github` with the provider.
4. In GitHub Actions secrets, add `VERCEL_ORG_ID` (Vercel team ID), `VERCEL_PROJECT_ID`, and a team-scoped `VERCEL_TOKEN`. Run **CI** on `main` to trigger deployment and open `/demo` on the deployed domain.

See the [architecture guide](docs/architecture.md) for the request flow.
