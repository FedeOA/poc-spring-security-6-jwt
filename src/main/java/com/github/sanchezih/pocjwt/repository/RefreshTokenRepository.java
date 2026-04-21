package com.github.sanchezih.pocjwt.repository;

import com.github.sanchezih.pocjwt.entity.RefreshToken;
import com.github.sanchezih.pocjwt.entity.User;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;

import java.time.LocalDateTime;
import java.util.Optional;


public interface RefreshTokenRepository extends JpaRepository<RefreshToken, Integer> {

    @Modifying
    @Query("UPDATE RefreshToken t SET t.revoked = true WHERE t.user = :user AND t.revoked = false")
    void revokeAllByUser(@Param("user") User user);

    Optional<RefreshToken> findByTokenAndRevokedFalseAndExpirationAfter(
            String token,
            LocalDateTime now
    );
}
