package vn.thanhtuanle.passwordreset;

import lombok.RequiredArgsConstructor;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.stereotype.Component;
import vn.thanhtuanle.auth.TokenHasher;
import vn.thanhtuanle.entity.User;
import vn.thanhtuanle.user.UserService;

import java.security.SecureRandom;
import java.time.Duration;
import java.util.Base64;
import java.util.Optional;
import java.util.UUID;

/**
 * The reset links in flight, in Redis: the SHA-256 of a link's token, never the token, for {@link #LIFETIME}. A link
 * remembers the credential it was made for, so any password or email change since makes it worthless.
 */
@Component
@RequiredArgsConstructor
class PasswordResetLinks {

    static final String KEY_PREFIX = "oj:pwreset:";
    static final Duration LIFETIME = Duration.ofMinutes(30);
    private static final SecureRandom SECURE_RANDOM = new SecureRandom();

    private final StringRedisTemplate redis;

    /** The account a link is for, and {@link UserService#credentialFingerprint} at the time it was made. */
    record Target(UUID userId, String fingerprint) {
    }

    String create(User user) {
        byte[] bytes = new byte[32];
        SECURE_RANDOM.nextBytes(bytes);
        String token = Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
        redis.opsForValue().set(KEY_PREFIX + TokenHasher.sha256Hex(token),
                user.getId() + ":" + UserService.credentialFingerprint(user), LIFETIME);
        return token;
    }

    /** Uses the link up: of two requests with the same token, one gets the target. */
    Optional<Target> consume(String token) {
        String value = redis.opsForValue().getAndDelete(KEY_PREFIX + TokenHasher.sha256Hex(token));
        if (value == null) {
            return Optional.empty();
        }
        String[] parts = value.split(":", 2);
        return Optional.of(new Target(UUID.fromString(parts[0]), parts[1]));
    }
}
