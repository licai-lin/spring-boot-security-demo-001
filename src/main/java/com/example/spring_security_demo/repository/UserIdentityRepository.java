package com.example.spring_security_demo.repository;

import java.util.Optional;

import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.CrudRepository;

import com.example.spring_security_demo.entity.User;
import com.example.spring_security_demo.entity.UserIdentity;

public interface UserIdentityRepository extends CrudRepository<UserIdentity, Long> {

    @Query("select identity.user from UserIdentity identity where identity.provider = :provider "
            + "and identity.providerUserId = :providerUserId")
    Optional<User> findLinkedUser(String provider, String providerUserId);
}
