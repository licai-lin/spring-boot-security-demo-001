package com.example.spring_security_demo.controller;

import org.springframework.stereotype.Controller;
import org.springframework.web.bind.annotation.GetMapping;

@Controller
public class DemoController {

    @GetMapping("/demo")
    public String showDemo() {
        // Thymeleaf renders src/main/resources/templates/demo.html.
        return "demo";
    }
}
