package vn.thanhtuanle.contact;

import org.springframework.data.jpa.repository.JpaRepository;

import java.time.LocalDateTime;
import java.util.UUID;

public interface ContactMessageRepository extends JpaRepository<ContactMessage, UUID> {

    long countByHandledFalse();

    long deleteByHandledTrueAndCreatedAtBefore(LocalDateTime cutoff);
}
