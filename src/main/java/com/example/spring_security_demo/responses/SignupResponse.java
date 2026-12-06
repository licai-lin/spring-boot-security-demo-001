package com.example.spring_security_demo.responses;

import java.time.Instant;

import com.example.spring_security_demo.entity.User;
import com.fasterxml.jackson.annotation.JsonInclude;
import com.fasterxml.jackson.annotation.JsonUnwrapped;

public record SignupResponse(
        @JsonUnwrapped User user,
        @JsonInclude(JsonInclude.Include.NON_NULL) String verificationCode,
        Instant verificationCodeExpiresAt) {
}
