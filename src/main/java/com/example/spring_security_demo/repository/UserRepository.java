package com.example.spring_security_demo.repository;

import java.util.Optional;

import org.springframework.data.repository.CrudRepository;
import org.springframework.stereotype.Repository;

import com.example.spring_security_demo.entity.User;
import java.util.List;


@Repository 
public interface UserRepository extends CrudRepository<User, Long>{


    // Find a user by email, is not found, return Optional.empty()
    Optional<User> findByEmail(String email);

    Optional<User> findByUsername(String username);

    Optional<User> findByVerificationCode(String verificationCode); 
}
