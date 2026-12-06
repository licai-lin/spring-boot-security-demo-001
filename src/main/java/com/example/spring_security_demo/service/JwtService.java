package com.example.spring_security_demo.service;

import java.util.Date;
import java.util.Map;
import java.util.function.Function;

import javax.crypto.SecretKey;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.stereotype.Service;

import io.jsonwebtoken.Claims;
import io.jsonwebtoken.JwtException;
import io.jsonwebtoken.JwtParser;
import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.io.Decoders;
import io.jsonwebtoken.security.Keys;

@Service
public class JwtService {

    private final SecretKey signingKey;
    private final JwtParser jwtParser;
    private final long jwtExpiration;

    // Initialize the signing key and parser once for reuse.
    public JwtService(@Value("${security.jwt.secret-key}") String secretKey,
            @Value("${security.jwt.expiration-time}") long jwtExpiration) {

        // Decode the Base64-encoded secret into an HMAC signing key.
        this.signingKey = Keys.hmacShaKeyFor(Decoders.BASE64.decode(secretKey));

        // Configure the parser to verify JWT signatures with the signing key.
        this.jwtParser = Jwts.parser().verifyWith(signingKey).build();

        // Store the configured token expiration duration in milliseconds.
        this.jwtExpiration = jwtExpiration;
    }

    public String extractUsername(String token) {
        return extractClaim(token, Claims::getSubject);
    }

    public String extractValidatedUsername(String token) {
        Claims claims = extractAllClaims(token);
        String username = claims.getSubject();
        if (username == null || username.isBlank() || claims.getExpiration() == null) {
            throw new JwtException("JWT must contain a subject and expiration");
        }
        return username;
    }

    public <T> T extractClaim(String token, Function<Claims, T> claimsResolver) {
        final Claims claims = extractAllClaims(token);
        return claimsResolver.apply(claims);
    }

    public String generateToken(UserDetails userDetails) {
        return generateToken(userDetails, Map.of());
    }

    public String generateToken(UserDetails userDetails, Map<String, Object> extraClaims) {
        return buildToken(userDetails, extraClaims, jwtExpiration);
    }

    public String buildToken(UserDetails userDetails, Map<String, Object> extraClaims, long expiration) {
        long now = System.currentTimeMillis();
        return Jwts.builder()
                .claims(extraClaims)
                .subject(userDetails.getUsername())
                .issuedAt(new Date(now))
                .expiration(new Date(now + expiration))
                .signWith(signingKey)
                .compact();
    }

    public boolean isTokenValide(String token, UserDetails userDetails) {
        try {
            Claims claims = extractAllClaims(token);
            return userDetails.getUsername().equals(claims.getSubject()) && claims.getExpiration() != null;
        } catch (JwtException | IllegalArgumentException exception) {
            return false;
        }
    }

    private Claims extractAllClaims(String token) {
        return jwtParser.parseSignedClaims(token).getPayload();
    }

    public long getExpirationTime() {
        return jwtExpiration;
    }

}
