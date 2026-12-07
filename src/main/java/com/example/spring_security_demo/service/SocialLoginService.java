package com.example.spring_security_demo.service;

import java.io.Serializable;
import java.util.List;
import java.util.Optional;
import java.util.UUID;

import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.server.ResponseStatusException;

import com.example.spring_security_demo.entity.User;
import com.example.spring_security_demo.entity.UserIdentity;
import com.example.spring_security_demo.repository.UserIdentityRepository;
import com.example.spring_security_demo.repository.UserRepository;

@Service
public class SocialLoginService {

    private final UserRepository users;
    private final UserIdentityRepository identities;

    public SocialLoginService(UserRepository users, UserIdentityRepository identities) {
        this.users = users;
        this.identities = identities;
    }

    public record Identity(String provider, String subject) implements Serializable {
        public String label() {
            return provider.equals("google") ? "Google" : "GitHub";
        }
    }

    public Optional<User> findLinkedAccount(Identity identity) {
        return identities.findLinkedUser(identity.provider(), identity.subject()).map(this::requireEnabled);
    }

    public User requireActiveAccount(Long userId) {
        return users.findById(userId).map(this::requireEnabled).orElseThrow(SocialLoginService::restart);
    }

    public Optional<User> findAccountByEmail(String email) {
        List<User> matches = users.findAllByEmailIgnoreCase(email);
        if (matches.size() > 1) {
            throw new ResponseStatusException(HttpStatus.CONFLICT,
                    "Use your existing sign-in method. This email matches more than one account.");
        }
        return matches.stream().findFirst().map(this::requireEnabled);
    }

    @Transactional
    public User register(Identity identity, String email) {
        if (findAccountByEmail(email).isPresent()) {
            throw restart();
        }
        User user = users.save(User.socialAccount("user-" + UUID.randomUUID(), email));
        identities.save(new UserIdentity(user, identity.provider(), identity.subject()));
        return user;
    }

    @Transactional
    public User link(Identity identity, Long userId, String verifiedEmail) {
        User user = users.findForSocialLoginById(userId).map(this::requireEnabled)
                .orElseThrow(SocialLoginService::restart);
        if (!user.getEmail().equals(verifiedEmail)) {
            throw restart();
        }
        // The database constraint prevents the same identity from being attached twice or moved.
        identities.save(new UserIdentity(user, identity.provider(), identity.subject()));
        return user;
    }

    private User requireEnabled(User user) {
        if (!user.isEnabled()) {
            throw new ResponseStatusException(HttpStatus.FORBIDDEN,
                    "Finish verifying your existing account before using social sign-in.");
        }
        return user;
    }

    private static ResponseStatusException restart() {
        return new ResponseStatusException(HttpStatus.CONFLICT, "Start social sign-in again to continue.");
    }
}
