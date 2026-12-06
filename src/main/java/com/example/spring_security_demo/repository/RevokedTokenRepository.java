package com.example.spring_security_demo.repository;

import java.time.Instant;

import org.springframework.data.jpa.repository.Modifying;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.CrudRepository;
import org.springframework.data.repository.query.Param;

import com.example.spring_security_demo.entity.RevokedToken;

public interface RevokedTokenRepository extends CrudRepository<RevokedToken, String> {

    @Modifying
    @Query("delete from RevokedToken token where token.expiresAt < :now")
    void deleteExpired(@Param("now") Instant now);

    @Modifying
    @Query(value = """
            insert into revoked_tokens (fingerprint, expires_at) values (:fingerprint, :expiresAt)
            on conflict (fingerprint) do nothing
            """, nativeQuery = true)
    void revoke(@Param("fingerprint") String fingerprint, @Param("expiresAt") Instant expiresAt);
}
