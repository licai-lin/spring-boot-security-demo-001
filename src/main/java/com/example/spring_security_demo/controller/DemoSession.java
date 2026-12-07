package com.example.spring_security_demo.controller;

import com.example.spring_security_demo.entity.User;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpSession;

final class DemoSession {

    static final String USER_ID = "springSecurityDemo.userId";

    private DemoSession() {}

    static void signIn(HttpServletRequest request, User user) {
        HttpSession session = request.getSession();
        request.changeSessionId();
        session.removeAttribute(SocialLoginController.FLOW_ATTRIBUTE);
        session.setAttribute(USER_ID, user.getId());
    }
}
