package com.example.spring_security_demo.repository;

import java.util.Optional;

import org.springframework.data.repository.CrudRepository;

import com.example.spring_security_demo.entity.User;

public interface UserRepository extends CrudRepository<User, Long>{


    // Find a user by email, is not found, return Optional.empty()
    Optional<User> findByEmail(String email);

    Optional<User> findByUsername(String username);

    Optional<User> findByVerificationCode(String verificationCode); 
}
