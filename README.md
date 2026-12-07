# Spring Security Demo

A Spring Boot API with email verification, JWT login and logout, and a Thymeleaf browser demo.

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

## Try it

- Create and verify an account, log in, and view your profile in the [browser demo](http://localhost:8080/demo).
- In [Swagger UI](http://localhost:8080/swagger-ui.html), call `POST /auth/login` with a verified account. Paste the returned `token` into **Authorize**, then try `GET /users/me`.
- Download the OpenAPI spec as [JSON](http://localhost:8080/v3/api-docs) or [YAML](http://localhost:8080/v3/api-docs.yaml).

## Tests

Run `./mvnw test` with PostgreSQL running. For the API security tests with mocked database and mail dependencies, run `./mvnw -Dtest=ApiSecurityTests test`.

See the [architecture guide](docs/architecture.md) for the request flow.
