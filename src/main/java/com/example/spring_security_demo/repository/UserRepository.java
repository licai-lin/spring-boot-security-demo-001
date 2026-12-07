package com.example.spring_security_demo.repository;

import java.util.List;
import java.util.Locale;
import java.util.Optional;

import org.springframework.data.jpa.repository.Lock;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.CrudRepository;

import jakarta.persistence.LockModeType;

import com.example.spring_security_demo.entity.User;

public interface UserRepository extends CrudRepository<User, Long>{


    // Find a user by email, is not found, return Optional.empty()
    Optional<User> findByEmail(String email);

    default Optional<User> findByLoginEmail(String email) {
        String normalized = normalizeEmail(email);
        if (normalized.equals(email)) {
            return findByEmail(email);
        }
        return findByEmail(email).or(() -> findByEmail(normalized));
    }

    static String normalizeEmail(String email) {
        return email.strip().toLowerCase(Locale.ROOT);
    }

    List<User> findAllByEmailIgnoreCase(String email);

    @Lock(LockModeType.PESSIMISTIC_WRITE)
    @Query("select u from User u where u.id = :id")
    Optional<User> findForSocialLoginById(Long id);

    Optional<User> findByUsername(String username);

    Optional<User> findByVerificationCode(String verificationCode); 
}
