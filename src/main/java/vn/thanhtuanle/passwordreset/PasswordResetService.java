package vn.thanhtuanle.passwordreset;

import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.stereotype.Service;
import vn.thanhtuanle.auth.TokenHasher;
import vn.thanhtuanle.common.exception.ErrorCode;
import vn.thanhtuanle.common.util.FixedWindow;
import vn.thanhtuanle.mail.Mailer;
import vn.thanhtuanle.oj.common.web.error.AppException;
import vn.thanhtuanle.oj.common.web.error.RateLimitedException;
import vn.thanhtuanle.user.UserService;

import java.time.Duration;
import java.util.Locale;
import java.util.function.Supplier;

/** "Forgot password" by email. */
@Service
@Slf4j
@RequiredArgsConstructor
public class PasswordResetService {

    static final String LIMIT_PREFIX = "oj:rl:pwreset:";
    static final int LIMIT = 3;
    static final Duration WINDOW = Duration.ofHours(1);

    private final Mailer mailer;
    private final PasswordResetMail mail;
    private final PasswordResetLinks links;
    private final UserService userService;
    private final StringRedisTemplate redis;

    /**
     * Mails a link if the address has an account that may use one. The caller learns nothing about that: the answer is
     * the same, and the limits count addresses, whether or not they have an account.
     */
    public void request(String email, String ip) {
        if (!mailer.isEnabled()) {
            throw new AppException(ErrorCode.PASSWORD_RESET_UNAVAILABLE);
        }
        String address = email.trim();
        limit("ip:" + ip);
        limit("email:" + TokenHasher.sha256Hex(address.toLowerCase(Locale.ROOT)));
        mail.sendLink(address);
    }

    public void confirm(String token, String newPassword) {
        // Before the link is used up: a password that breaks the rule must not cost it.
        UserService.validatePassword(newPassword);
        PasswordResetLinks.Target target = orUnavailable(() -> links.consume(token))
                .orElseThrow(() -> new AppException(ErrorCode.PASSWORD_RESET_INVALID));
        userService.resetForgottenPassword(target.userId(), target.fingerprint(), newPassword);
    }

    /** Fails closed: without Redis nothing would bound the mail anyone can make this service send. */
    private void limit(String key) {
        long wait = orUnavailable(() -> FixedWindow.secondsToWait(redis, LIMIT_PREFIX + key, LIMIT, WINDOW));
        if (wait > 0) {
            throw new RateLimitedException(ErrorCode.PASSWORD_RESET_RATE_LIMITED, wait);
        }
    }

    private static <T> T orUnavailable(Supplier<T> redisCall) {
        try {
            return redisCall.get();
        } catch (RuntimeException e) {
            log.warn("Redis is unavailable, refusing a password reset: {}", e.getMessage());
            throw new AppException(ErrorCode.PASSWORD_RESET_UNAVAILABLE);
        }
    }
}
