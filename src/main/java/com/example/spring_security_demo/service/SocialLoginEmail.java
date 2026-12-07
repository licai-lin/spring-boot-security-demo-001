package com.example.spring_security_demo.service;

import java.security.SecureRandom;
import java.time.Duration;

import org.springframework.http.HttpStatus;
import org.springframework.mail.MailException;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.web.server.ResponseStatusException;

import com.example.spring_security_demo.repository.UserRepository;
import com.example.spring_security_demo.service.SocialLoginService.Identity;
import com.github.benmanes.caffeine.cache.Cache;
import com.github.benmanes.caffeine.cache.Caffeine;

import jakarta.mail.MessagingException;

@Service
public class SocialLoginEmail {

    private final EmailService mail;
    private final PasswordEncoder encoder;
    private final SecureRandom random = new SecureRandom();
    private final Cache<Object, Object> recentlySent = Caffeine.newBuilder()
            .expireAfterWrite(Duration.ofMinutes(1)).maximumSize(10_000).build();

    public SocialLoginEmail(EmailService mail, PasswordEncoder encoder) {
        this.mail = mail;
        this.encoder = encoder;
    }

    public String sendCode(Identity identity, String email) {
        String addressKey = UserRepository.normalizeEmail(email);
        Object delivery = new Object();
        if (recentlySent.asMap().putIfAbsent(identity, delivery) != null) {
            throw tooManyRequests();
        }
        if (recentlySent.asMap().putIfAbsent(addressKey, delivery) != null) {
            recentlySent.asMap().remove(identity, delivery);
            throw tooManyRequests();
        }

        String code = Integer.toString(random.nextInt(10_000_000, 100_000_000));
        try {
            mail.sendVerificationEmail(email, "Confirm " + identity.label() + " sign-in",
                    "<p>Your code is <strong>" + code + "</strong>. It expires in 10 minutes.</p>"
                    + "<p>Enter this code only if you want to add " + identity.label()
                    + " as a sign-in method for your account.</p>");
        } catch (MessagingException | MailException exception) {
            recentlySent.asMap().remove(identity, delivery);
            recentlySent.asMap().remove(addressKey, delivery);
            throw new ResponseStatusException(HttpStatus.SERVICE_UNAVAILABLE,
                    "We couldn't send the email code. Try again shortly.", exception);
        }
        return encoder.encode(code);
    }

    public boolean matches(String code, String hash) {
        return code != null && code.matches("[0-9]{8}") && encoder.matches(code, hash);
    }

    private ResponseStatusException tooManyRequests() {
        return new ResponseStatusException(HttpStatus.TOO_MANY_REQUESTS,
                "An email code was sent recently. Wait a minute and try again.");
    }
}
