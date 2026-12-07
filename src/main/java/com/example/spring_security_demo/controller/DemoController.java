package com.example.spring_security_demo.controller;

import org.springframework.security.oauth2.client.registration.ClientRegistrationRepository;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.SessionAttribute;

import com.example.spring_security_demo.controller.SocialLoginController.Challenge;
import com.example.spring_security_demo.controller.SocialLoginController.EmailStep;
import com.example.spring_security_demo.controller.SocialLoginController.Failure;
import com.example.spring_security_demo.controller.SocialLoginController.Flow;
import com.example.spring_security_demo.controller.SocialLoginController.Ready;

@Controller
public class DemoController {

    private final ClientRegistrationRepository registrations;

    public DemoController(ClientRegistrationRepository registrations) {
        this.registrations = registrations;
    }

    @GetMapping("/demo")
    public String showDemo(Model model,
            @SessionAttribute(name = SocialLoginController.FLOW_ATTRIBUTE, required = false) Flow flow) {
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
}
