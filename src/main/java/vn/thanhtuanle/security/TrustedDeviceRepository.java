package vn.thanhtuanle.security;

import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;
import vn.thanhtuanle.entity.TrustedDevice;

import java.time.LocalDateTime;
import java.util.Optional;
import java.util.UUID;

public interface TrustedDeviceRepository extends JpaRepository<TrustedDevice, UUID> {

    boolean existsByTokenHashAndUserUsernameAndExpiresAtAfter(String tokenHash, String username, LocalDateTime now);

    Optional<TrustedDevice> findByTokenHashAndUserId(String tokenHash, UUID userId);

    @Modifying
    @Query("delete from TrustedDevice d where d.user.id = :userId")
    int deleteAllByUserId(@Param("userId") UUID userId);

    @Modifying
    @Query("delete from TrustedDevice d where d.expiresAt < :cutoff")
    int deleteExpiredBefore(@Param("cutoff") LocalDateTime cutoff);
}
