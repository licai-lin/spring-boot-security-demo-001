package com.example.spring_security_demo.controller;

import static com.example.spring_security_demo.config.JwtAuthenticationFilter.VALIDATED_TOKEN_ATTRIBUTE;
import static com.example.spring_security_demo.config.OpenApiConfiguration.BEARER_AUTH;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

import com.example.spring_security_demo.dto.LoginUserDto;
import com.example.spring_security_demo.dto.RegisterUserDto;
import com.example.spring_security_demo.dto.VerifyUserDto;
import com.example.spring_security_demo.entity.User;
import com.example.spring_security_demo.responses.LoginResponse;
import com.example.spring_security_demo.responses.SignupResponse;
import com.example.spring_security_demo.service.AuthenticationService;
import com.example.spring_security_demo.service.JwtService;
import com.example.spring_security_demo.service.JwtService.ValidatedToken;

import io.swagger.v3.oas.annotations.security.SecurityRequirement;

@RequestMapping("/auth")
@RestController
public class AuthenticationController {
    private final JwtService jwtService;

    private final AuthenticationService authenticationService;
    private final boolean includeVerificationCode;

    public AuthenticationController(JwtService jwtService, AuthenticationService authenticationService,
            @Value("${APP_AUTH_INCLUDE_VERIFICATION_CODE:false}") boolean includeVerificationCode) {
        this.jwtService = jwtService;
        this.authenticationService = authenticationService;
        this.includeVerificationCode = includeVerificationCode;
    }

    @PostMapping("/signup")
    public ResponseEntity<SignupResponse> register(@RequestBody RegisterUserDto registerUserDto) {
        User registeredUser = authenticationService.signup(registerUserDto);
        String verificationCode = includeVerificationCode ? registeredUser.getVerificationCode() : null;
        return ResponseEntity.ok(new SignupResponse(registeredUser, verificationCode,
                registeredUser.getVerificationCodeExpiresAt()));
    }

    @PostMapping("/login")
    public ResponseEntity<LoginResponse> authenticate(@RequestBody LoginUserDto loginUserDto){
        User authenticatedUser = authenticationService.authenticate(loginUserDto);
        String jwtToken = jwtService.generateToken(authenticatedUser);
        LoginResponse loginResponse = new LoginResponse(jwtToken, jwtService.getExpirationTime());
        return ResponseEntity.ok(loginResponse);
    }

    @PostMapping("/logout")
    @SecurityRequirement(name = BEARER_AUTH)
    public ResponseEntity<Void> logout(@RequestAttribute(VALIDATED_TOKEN_ATTRIBUTE) ValidatedToken token) {
        jwtService.revokeToken(token);
        return ResponseEntity.noContent().build();
    }

    @PostMapping("/verify")
    public ResponseEntity<?> verifyUser(@RequestBody VerifyUserDto verifyUserDto) {
        try {
            authenticationService.verifiUser(verifyUserDto);
            return ResponseEntity.ok("Account verified successfully");
        } catch (RuntimeException e) {
            return ResponseEntity.badRequest().body(e.getMessage());
        }
    }

    @PostMapping("/resend")
    public ResponseEntity<?> resendVerificationCode(@RequestParam String email) {
        try {
            authenticationService.resendVerificationCode(email);
            return ResponseEntity.ok("Verification code sent");
        } catch (RuntimeException e) {
            return ResponseEntity.badRequest().body(e.getMessage());
        }
    }
}
