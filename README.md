# Spring Security Demo

A Spring Boot security demo with email verification, JWT authentication, and a Thymeleaf UI. Google sign-in is disabled on the live demo until the Google OAuth app is published.

## URLs

| Resource | Live | Local |
| --- | --- | --- |
| Browser demo | [Live demo](https://spring-boot-security-demo-001.vercel.app/demo) | [Local demo](http://localhost:8080/demo) |
| Swagger UI | [Live Swagger UI](https://spring-boot-security-demo-001.vercel.app/swagger-ui/index.html) | [Local Swagger UI](http://localhost:8080/swagger-ui/index.html) |
| OpenAPI JSON | [Live JSON](https://spring-boot-security-demo-001.vercel.app/v3/api-docs) | [Local JSON](http://localhost:8080/v3/api-docs) |
| OpenAPI YAML | [Live YAML](https://spring-boot-security-demo-001.vercel.app/v3/api-docs.yaml) | [Local YAML](http://localhost:8080/v3/api-docs.yaml) |

## API endpoints

| Method and path | Access | Purpose |
| --- | --- | --- |
| `POST /auth/signup` | Public | Create an account and email a verification code. |
| `POST /auth/verify` | Public | Verify the code and enable the account. |
| `POST /auth/resend` | Public | Send a new code for the `email` query parameter. |
| `POST /auth/login` | Public | Return a JWT and its lifetime in milliseconds. |
| `GET /users/me` | Bearer JWT | Get your profile. |
| `GET /users/` | Bearer JWT | List users. |
| `POST /auth/logout` | Bearer JWT | Revoke the supplied token. |

To try a protected route in Swagger UI, log in through `POST /auth/login` and paste the returned `token` into **Authorize**.

## Run locally

Use JDK 27 and PostgreSQL. Create a `.env` in the repo root and generate the JWT key with `openssl rand -base64 32`.

```properties
SPRING_DATASOURCE_URL=jdbc:postgresql://localhost:5432/spring_security_demo
SPRING_DATASOURCE_USERNAME=your_database_user
SPRING_DATASOURCE_PASSWORD=your_database_password
JWT_SECRET_KEY=your_base64_key
SUPPORT_EMAIL=your_address@gmail.com
APP_PASSWORD=your_gmail_app_password
```

Start with `./mvnw spring-boot:run` (`mvnw.cmd spring-boot:run` on Windows). Run tests with `./mvnw test`.

For optional OAuth setup, configure `GOOGLE_CLIENT_ID` and `GOOGLE_CLIENT_SECRET` or `GITHUB_CLIENT_ID` and `GITHUB_CLIENT_SECRET`. Register `/login/oauth2/code/google` or `/login/oauth2/code/github` on the relevant origin.

## Deployment

Use the Vercel **Container** preset, set the app environment variables above and `PORT=8080`, and add `VERCEL_ORG_ID`, `VERCEL_PROJECT_ID`, and `VERCEL_TOKEN` to GitHub Actions secrets. Successful CI on `main` after a push or manual run triggers deployment. Changes limited to `README.md` and `docs/` skip automatic CI/CD.

See the [architecture guide](docs/architecture.md) for the request flow.
