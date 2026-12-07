package com.example.spring_security_demo.controller;

import java.util.List;

import org.springframework.http.HttpStatus;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.AuthenticationException;
import org.springframework.security.oauth2.client.registration.ClientRegistrationRepository;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.ResponseBody;
import org.springframework.web.bind.annotation.SessionAttribute;
import org.springframework.web.server.ResponseStatusException;

import com.example.spring_security_demo.controller.SocialLoginController.Challenge;
import com.example.spring_security_demo.controller.SocialLoginController.EmailStep;
import com.example.spring_security_demo.controller.SocialLoginController.Failure;
import com.example.spring_security_demo.controller.SocialLoginController.Flow;
import com.example.spring_security_demo.controller.SocialLoginController.Ready;
import com.example.spring_security_demo.entity.User;
import com.example.spring_security_demo.repository.UserRepository;
import com.example.spring_security_demo.service.UserService;

import io.swagger.v3.oas.annotations.Hidden;
import jakarta.servlet.http.HttpServletRequest;

@Controller
@Hidden
public class DemoController {

    private final ClientRegistrationRepository registrations;
    private final AuthenticationManager authenticationManager;
    private final UserRepository users;
    private final UserService userService;

    public DemoController(ClientRegistrationRepository registrations, AuthenticationManager authenticationManager,
            UserRepository users, UserService userService) {
        this.registrations = registrations;
        this.authenticationManager = authenticationManager;
        this.users = users;
        this.userService = userService;
    }

    @GetMapping("/demo")
    public String showDemo(Model model,
            @SessionAttribute(name = DemoSession.USER_ID, required = false) Long userId,
            @SessionAttribute(name = SocialLoginController.FLOW_ATTRIBUTE, required = false) Flow flow) {
        model.addAttribute("currentUser", findCurrentUser(userId));
        model.addAttribute("googleEnabled", registrations.findByRegistrationId("google") != null);
        model.addAttribute("githubEnabled", registrations.findByRegistrationId("github") != null);
        switch (flow) {
            case EmailStep step -> model.addAttribute("socialEmail", step);
            case Challenge step -> model.addAttribute("socialChallenge", step);
            case Ready step -> model.addAttribute("socialReady", true);
            case Failure failure -> model.addAttribute("socialError", failure.message());
            case null -> { }
        }
        return "demo";
    }

    @PostMapping("/demo/login")
    public String login(@RequestParam String email, @RequestParam String password, HttpServletRequest request) {
        User user;
        try {
            var credentials = UsernamePasswordAuthenticationToken.unauthenticated(email, password);
            user = (User) authenticationManager.authenticate(credentials).getPrincipal();
        } catch (AuthenticationException exception) {
            return "redirect:/demo?loginError";
        }
        DemoSession.signIn(request, user);
        return "redirect:/demo";
    }

    @GetMapping("/demo/profile")
    @ResponseBody
    public User profile(@SessionAttribute(name = DemoSession.USER_ID, required = false) Long userId) {
        return requireCurrentUser(userId);
    }

    @GetMapping("/demo/users")
    @ResponseBody
    public List<User> listUsers(@SessionAttribute(name = DemoSession.USER_ID, required = false) Long userId) {
        requireCurrentUser(userId);
        return userService.allUsers();
    }

    private User findCurrentUser(Long userId) {
        return userId == null ? null : users.findById(userId).filter(User::isEnabled).orElse(null);
    }

    private User requireCurrentUser(Long userId) {
        User user = findCurrentUser(userId);
        if (user == null) {
            throw new ResponseStatusException(HttpStatus.UNAUTHORIZED);
        }
        return user;
    }
}
