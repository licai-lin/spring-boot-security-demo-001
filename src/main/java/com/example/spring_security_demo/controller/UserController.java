package com.example.spring_security_demo.controller;

import static com.example.spring_security_demo.config.OpenApiConfiguration.BEARER_AUTH;

import org.springframework.http.ResponseEntity;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import com.example.spring_security_demo.entity.User;
import com.example.spring_security_demo.service.UserService;

import io.swagger.v3.oas.annotations.security.SecurityRequirement;

import java.util.List;

@RequestMapping("/users")
@RestController
@SecurityRequirement(name = BEARER_AUTH)
public class UserController {

    private final UserService userService;
    public UserController(UserService userService) {
        this.userService = userService;
    }

    @GetMapping("/me")
    public ResponseEntity<User> authenticatedUser() {
        Authentication authentication = SecurityContextHolder.getContext().getAuthentication();
       User currentUser = (User) authentication.getPrincipal();
        return ResponseEntity.ok(currentUser);
    }

    @GetMapping("/")
    public ResponseEntity<List<User>> allUsers() {
        List <User> users = userService.allUsers();
        return ResponseEntity.ok(users);
    }
}
