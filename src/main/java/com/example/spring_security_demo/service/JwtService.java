// A package is a named group of related Java classes. It gives this class its full name.
package com.example.spring_security_demo.service;

// Imports let this file use short type names. These Java types support hashing (turning
// bytes into a fixed-size digest), dates, maps (key-value pairs), random IDs, and functions.
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Instant;
import java.util.Date;
import java.util.HexFormat;
import java.util.Map;
import java.util.UUID;
import java.util.function.Function;

// Java's cryptography API uses SecretKey to represent a shared secret as a key object.
import javax.crypto.SecretKey;

// Annotations such as @Nullable and @Value attach information to the code. These
// imports also include Spring Security's UserDetails interface for account information.
import org.jspecify.annotations.Nullable;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

// A repository is an interface for database access. This one tracks revoked tokens
// so the server knows to reject them even before they expire.
import com.example.spring_security_demo.repository.RevokedTokenRepository;

// JJWT is the library that creates, reads, and verifies JSON Web Tokens.
import io.jsonwebtoken.Claims;
import io.jsonwebtoken.Jws;
import io.jsonwebtoken.JwtException;
import io.jsonwebtoken.JwtParser;
import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.io.Decoders;
import io.jsonwebtoken.security.Keys;

// A JWT (JSON Web Token) carries named values called claims, such as a username and
// an expiry time. JSON is a text format for structured data. A signature lets the
// server verify that the token came from a holder of the secret and detect changes.
// @Service lets Spring discover this class and manage a shared instance for callers.
@Service
public class JwtService {

    // These fields store the state this service reuses. Private limits direct access
    // to this class, and final means each field is assigned once in the constructor.
    private final SecretKey signingKey;
    private final JwtParser jwtParser;
    private final long jwtExpiration;
    private final RevokedTokenRepository revokedTokens;

    // Spring calls this constructor when it creates the service. @Value reads settings
    // and converts the expiration to a long (a 64-bit whole number). Spring also supplies
    // the repository it manages. Missing or unconvertible settings fail service creation.
    public JwtService(@Value("${security.jwt.secret-key}") String secretKey,
            @Value("${security.jwt.expiration-time}") long jwtExpiration,
            RevokedTokenRepository revokedTokens) {

        // Base64 represents bytes as text. Decode the setting back into bytes and build
        // an HMAC key. HMAC (hash-based message authentication code) uses the same
        // secret to create and verify a signature. If the text cannot be decoded or the
        // key is too short, setup throws an exception, which stops the current operation
        // and reports the error to the caller.
        this.signingKey = Keys.hmacShaKeyFor(Decoders.BASE64.decode(secretKey));

        // A parser reads the token string. Configure it once to verify each signature
        // with the same key used to sign tokens.
        this.jwtParser = Jwts.parser().verifyWith(signingKey).build();

        // Save the default token lifetime in milliseconds and the repository for later
        // database calls. Here, this identifies a field when a parameter has the same name.
        this.jwtExpiration = jwtExpiration;
        this.revokedTokens = revokedTokens;
    }

    // The subject (sub) claim names who the token is about. This app stores the username
    // there. @Nullable tells callers and code analysis tools that a missing subject can
    // return null. This method uses the parser's checks, skips the revocation lookup, and
    // lets parsing errors escape.
    public @Nullable String extractUsername(String token) {
        return extractAllClaims(token).getSubject();
    }

    // Run all of this service's token checks, then read the username from the result.
    // If validation throws, Java skips the username() call and passes the error upward.
    public String extractValidatedUsername(String token) {
        return validateToken(token).username();
    }

    public ValidatedToken validateToken(String token) {
        // JWS means JSON Web Signature, the signed form used here. <Claims> tells Java
        // that the payload (the token body) contains claims. JJWT verifies the signature
        // and checks any time limits in the token. An invalid or expired token raises a
        // JwtException. Blank input raises an IllegalArgumentException. In either case
        // the service skips the remaining claim checks and the database lookup.
        Jws<Claims> signedToken = jwtParser.parseSignedClaims(token);
        Claims claims = signedToken.getPayload();

        // Require both a username and an expiration (exp). A missing claim returns null.
        // Java checks || conditions left to right and stops at the first true result,
        // so isBlank() is skipped when username is null. isBlank() also catches a username
        // made of only whitespace. Throwing stops validation before the database lookup.
        String username = claims.getSubject();
        Date expiration = claims.getExpiration();
        if (username == null || username.isBlank() || expiration == null) {
            throw new JwtException("JWT must contain a subject and expiration");
        }

        // A fingerprint is a fixed-length identifier derived from the verified signature bytes.
        // Token strings that decode to the same signature bytes share a revocation lookup.
        // The repository checks whether that fingerprint already exists as a database ID.
        String fingerprint = fingerprint(signedToken.getDigest());
        if (revokedTokens.existsById(fingerprint)) {
            throw new JwtException("JWT has been revoked");
        }

        // With no matching revocation, return the verified data. toInstant() converts
        // the Date to an Instant, Java's representation of a point on the timeline.
        return new ValidatedToken(username, fingerprint, expiration.toInstant());
    }

    // Spring wraps calls through the managed service in a database transaction, which
    // groups the cleanup and insert. On success both changes are committed together.
    // An uncaught runtime exception, such as a database write error, rolls them back.
    @Transactional
    public void revokeToken(ValidatedToken token) {

        // Delete revocation records whose expiry time has passed. With no matches,
        // the delete changes zero rows and execution continues to the insert.
        revokedTokens.deleteExpired(Instant.now());

        // Store this token's fingerprint and when it expires. The repository's insert
        // skips a duplicate fingerprint, so a second revocation keeps the existing entry.
        revokedTokens.revoke(token.fingerprint(), token.expiresAt());
    }

    // <T> is a type placeholder. The caller supplies a Function that takes Claims and
    // returns a value of type T, such as a String for the subject. final prevents the
    // local claims variable from being reassigned. Parsing errors skip apply(), and any
    // error thrown by the supplied function also goes back to the caller.
    public <T> T extractClaim(String token, Function<Claims, T> claimsResolver) {
        final Claims claims = extractAllClaims(token);
        return claimsResolver.apply(claims);
    }

    // These generateToken methods are overloads, which share a name and take different
    // arguments. With just UserDetails, Map.of() supplies an empty, read-only claim map.
    public String generateToken(UserDetails userDetails) {
        return generateToken(userDetails, Map.of());
    }

    // With extra claims, map each claim name (String) to its value (Object, so values
    // can have different types). Both overloads use the configured lifetime.
    public String generateToken(UserDetails userDetails, Map<String, Object> extraClaims) {
        return buildToken(userDetails, extraClaims, jwtExpiration);
    }

    public String buildToken(UserDetails userDetails, Map<String, Object> extraClaims, long expiration) {
        // Here expiration is a lifetime in milliseconds. Read the clock once so the
        // issue time and expiry share the same starting point. The clock and Date
        // constructor both use milliseconds since January 1, 1970 at midnight UTC.
        long now = System.currentTimeMillis();

        // A builder collects token settings in steps. Each call returns the builder
        // so the next call can add another setting. compact() produces the final string.
        return Jwts.builder()

                // Give each token a random UUID (universally unique identifier) as its jti claim.
                .id(UUID.randomUUID().toString())

                // An empty map adds nothing. Extra claims can replace the ID set above.
                .claims(extraClaims)

                // These calls set the subject, issue time (iat), and expiration (exp)
                // after the extra claims, so these values take precedence.
                .subject(userDetails.getUsername())
                .issuedAt(new Date(now))
                .expiration(new Date(now + expiration))

                // JJWT chooses a signing algorithm for the key. compact() encodes and signs
                // the header (which names that algorithm) and the claims, then returns the
                // dot-separated JWT. Encoding or signing errors reach the caller.
                .signWith(signingKey)
                .compact();
    }

    public boolean isTokenValide(String token, UserDetails userDetails) {
        try {
            // Return true only if validation succeeds and the usernames match exactly.
            // A valid token with a different username returns false from equals().
            return userDetails.getUsername().equals(extractValidatedUsername(token));

        } catch (JwtException | IllegalArgumentException exception) {
            // Java jumps here if either named exception type is thrown, for example
            // for a revoked token or blank input. Other failures propagate to the caller.
            return false;
        }
    }

    // This helper returns the claims after JJWT verifies and parses the signed token.
    // It skips the service's required-claim and revocation checks.
    private Claims extractAllClaims(String token) {
        return jwtParser.parseSignedClaims(token).getPayload();
    }

    // static means this helper belongs to the class and can run without a service instance.
    // byte[] is an array containing the raw bytes of the verified signature.
    private static String fingerprint(byte[] signature) {
        try {
            // SHA-256 produces a 32-byte digest. Hexadecimal (base 16) uses two characters
            // per byte, giving the database a stable 64-character fingerprint.
            return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(signature));
            
        } catch (NoSuchAlgorithmException exception) {
            // Java requires us to handle or declare this checked exception. If SHA-256
            // is unavailable, throw a runtime exception and keep the original error as its cause.
            throw new IllegalStateException("SHA-256 unavailable", exception);
        }
    }

    // Return the configured lifetime in milliseconds. The login response includes it
    // alongside the new token so the client knows how long the token lasts.
    public long getExpirationTime() {
        return jwtExpiration;
    }

    // A record groups values into a small data object. Java creates a constructor and
    // accessor methods named username(), fingerprint(), and expiresAt(). The fields
    // cannot be reassigned after construction. Validation returns this data for logout.
    public record ValidatedToken(String username, String fingerprint, Instant expiresAt) {
    }
}
