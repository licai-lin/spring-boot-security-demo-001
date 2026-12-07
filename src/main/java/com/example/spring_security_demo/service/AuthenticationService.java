package com.example.spring_security_demo.service;

import java.security.SecureRandom;
import java.time.Duration;
import java.time.Instant;

import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.BadCredentialsException;
import org.springframework.security.authentication.DisabledException;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;

import com.example.spring_security_demo.dto.LoginUserDto;
import com.example.spring_security_demo.dto.RegisterUserDto;
import com.example.spring_security_demo.dto.VerifyUserDto;
import com.example.spring_security_demo.entity.User;
import com.example.spring_security_demo.repository.UserRepository;

import jakarta.mail.MessagingException;

@Service
public class AuthenticationService {

    private static final Duration VERIFICATION_CODE_LIFETIME = Duration.ofMinutes(15);

    private final SecureRandom verificationRandom = new SecureRandom();
    private final UserRepository userRepository;
    private final PasswordEncoder passwordEncoder;
    private final AuthenticationManager authenticationManager;

    private final EmailService emailService;

    public AuthenticationService(UserRepository userRepository, PasswordEncoder passwordEncoder,
            AuthenticationManager authenticationManager,
            EmailService emailService) {
                
        this.userRepository = userRepository;
        this.passwordEncoder = passwordEncoder;
        this.authenticationManager = authenticationManager;
        this.emailService = emailService;

    }

    public User signup(RegisterUserDto input) {
        String email = UserRepository.normalizeEmail(input.getEmail());
        if (!userRepository.findAllByEmailIgnoreCase(email).isEmpty()) {
            throw new IllegalArgumentException("An account with this email already exists");
        }
        User user = new User(input.getUsername(), email, passwordEncoder.encode(input.getPassword()));
        return issueVerificationCode(user);
    }

    public User authenticate(LoginUserDto input) {
        User user = userRepository.findByLoginEmail(input.getEmail())
                .orElseThrow(() -> new RuntimeException("User not found"));

        if (!user.isEnabled()) {
            throw new DisabledException("Account not verified");
        }
        if (user.getPassword() == null) {
            throw new BadCredentialsException("Invalid email or password");
        }
        authenticationManager.authenticate(
                new UsernamePasswordAuthenticationToken(input.getEmail(), input.getPassword()));

        return user;
    }

    public void verifiUser(VerifyUserDto input) {
        User user = userRepository.findByLoginEmail(input.getEmail())
                .orElseThrow(() -> new RuntimeException("User not found"));
        if (user.getVerificationCode() == null || user.getVerificationCodeExpiresAt() == null) {
            throw new RuntimeException("No pending verification code");
        }
        if (!user.getVerificationCodeExpiresAt().isAfter(Instant.now())) {
            throw new RuntimeException("Verification code has expired");
        }
        if (!user.getVerificationCode().equals(input.getVerificationCode())) {
            throw new RuntimeException("Invalid verification code");
        }

        user.setEnabled(true);
        user.setVerificationCode(null);
        user.setVerificationCodeExpiresAt(null);
        userRepository.save(user);
    }

    public void resendVerificationCode(String email) {
        User user = userRepository.findByLoginEmail(email).orElseThrow(() -> new RuntimeException("User not found"));
        if (user.isEnabled()) {
            throw new RuntimeException("Account is already verified");
        }
        issueVerificationCode(user);
    }

    private User issueVerificationCode(User user) {
        user.setVerificationCode(Integer.toString(verificationRandom.nextInt(100_000, 1_000_000)));
        user.setVerificationCodeExpiresAt(Instant.now().plus(VERIFICATION_CODE_LIFETIME));
        User savedUser = userRepository.save(user);
        sendVerificationEmail(savedUser);
        return savedUser;
    }

    public void sendVerificationEmail(User user) {
        String subject = "Account Verification";
        String verificationCode = "VERIFICATION CODE " + user.getVerificationCode();
        String htmlMessage = "<html>"
                + "<body style=\"font-family: Arial, sans-serif;\">"
                + "<div style=\"background-color: #f5f5f5; padding: 20px;\">"
                + "<h2 style=\"color: #333;\">Welcome to our app!</h2>"
                + "<p style=\"font-size: 16px;\">Please enter the verification code below to continue:</p>"
                + "<div style=\"background-color: #fff; padding: 20px; border-radius: 5px; box-shadow: 0 0 10px rgba(0,0,0,0.1);\">"
                + "<h3 style=\"color: #333;\">Verification Code:</h3>"
                + "<p style=\"font-size: 18px; font-weight: bold; color: #007bff;\">" + verificationCode + "</p>"
                + "</div>"
                + "</div>"
                + "</body>"
                + "</html>";

        try {
            emailService.sendVerificationEmail(user.getEmail(), subject, htmlMessage);
        } catch (MessagingException e) {
            // Handle email sending exception
            e.printStackTrace();
        }

    }
}
