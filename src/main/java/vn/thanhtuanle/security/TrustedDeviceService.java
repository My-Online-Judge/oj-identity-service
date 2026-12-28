package vn.thanhtuanle.security;

import lombok.RequiredArgsConstructor;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import vn.thanhtuanle.auth.TokenHasher;
import vn.thanhtuanle.entity.TrustedDevice;
import vn.thanhtuanle.entity.User;

import java.security.SecureRandom;
import java.time.Duration;
import java.time.LocalDateTime;
import java.util.Base64;
import java.util.Optional;
import java.util.UUID;

/**
 * The browsers that proved they belong to an account, by signing in to it (OWASP's "device cookies"). Usernames are
 * public, so anyone can fail an account's logins; {@link LoginRateLimiter} counts a trusted browser apart, and locking
 * every unknown client out of the account leaves its owner's browser working. The proof is a random value in an HttpOnly
 * cookie, bound to one account: the address changes and is shared, and {@code X-Device-Id} is whatever the client sends.
 */
@Service
@RequiredArgsConstructor
public class TrustedDeviceService {

    /** Counted from the browser's last login to the account. */
    public static final Duration LIFETIME = Duration.ofDays(180);

    private static final SecureRandom SECURE_RANDOM = new SecureRandom();

    private final TrustedDeviceRepository repository;

    /** The key the limiter counts this browser under, or empty when {@code token} is not a proof for {@code username}. */
    @Transactional(readOnly = true)
    public Optional<String> trustedKey(String username, String token) {
        if (token == null || token.isBlank()) {
            return Optional.empty();
        }
        String hash = TokenHasher.sha256Hex(token);
        return repository.existsByTokenHashAndUserUsernameAndExpiresAtAfter(hash, username, LocalDateTime.now())
                ? Optional.of(hash) : Optional.empty();
    }

    /**
     * Trusts the browser that just signed in to {@code user}: the token it already has for this account lives on, else it
     * gets a new one. Returns the token for its cookie. Called under the user's row lock, so that a password change
     * committed meanwhile ({@link #forgetAll}) is not undone.
     */
    @Transactional
    public String trust(User user, String presented) {
        LocalDateTime expiresAt = LocalDateTime.now().plus(LIFETIME);
        if (presented != null && !presented.isBlank()) {
            Optional<TrustedDevice> known =
                    repository.findByTokenHashAndUserId(TokenHasher.sha256Hex(presented), user.getId());
            if (known.isPresent()) {
                known.get().setExpiresAt(expiresAt);
                return presented;
            }
        }
        byte[] bytes = new byte[32];
        SECURE_RANDOM.nextBytes(bytes);
        String token = Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
        repository.save(TrustedDevice.builder()
                .user(user).tokenHash(TokenHasher.sha256Hex(token)).expiresAt(expiresAt).build());
        return token;
    }

    /** After a password change or reset: whoever knew the old password may hold one of these. */
    @Transactional
    public void forgetAll(UUID userId) {
        repository.deleteAllByUserId(userId);
    }

    @Scheduled(cron = "0 45 3 * * *")
    @Transactional
    public void pruneExpired() {
        repository.deleteExpiredBefore(LocalDateTime.now());
    }
}
