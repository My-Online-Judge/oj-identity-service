package vn.thanhtuanle.contact;

import io.micrometer.core.instrument.Gauge;
import io.micrometer.core.instrument.MeterRegistry;
import lombok.extern.slf4j.Slf4j;
import org.springframework.data.domain.PageRequest;
import org.springframework.data.domain.Sort;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationToken;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import vn.thanhtuanle.common.exception.ErrorCode;
import vn.thanhtuanle.common.util.FixedWindow;
import vn.thanhtuanle.oj.common.web.error.AppException;
import vn.thanhtuanle.oj.common.web.error.RateLimitedException;
import vn.thanhtuanle.oj.common.web.payload.PageResponse;
import vn.thanhtuanle.oj.common.web.payload.PageSizes;

import java.time.Duration;
import java.time.LocalDateTime;
import java.util.UUID;

/** Messages to the admins. Anyone may write one, a banned address included, so each address gets a few an hour. */
@Service
@Slf4j
public class ContactService {

    static final String KEY_PREFIX = "oj:rl:contact:";
    static final int LIMIT = 3;
    static final Duration WINDOW = Duration.ofHours(1);
    static final int RETENTION_DAYS = 90;

    private final ContactMessageRepository repository;
    private final StringRedisTemplate redis;

    public ContactService(ContactMessageRepository repository, StringRedisTemplate redis, MeterRegistry registry) {
        this.repository = repository;
        this.redis = redis;
        // Read on each scrape, so the ContactMessageWaiting alert survives a restart and clears when it is handled.
        Gauge.builder("oj.contact.unhandled", repository, ContactMessageRepository::countByHandledFalse)
                .description("Messages to the admins that nobody has marked as handled")
                .register(registry);
    }

    public void send(ContactRequest request, String ip) {
        acquire(ip);
        repository.save(ContactMessage.builder()
                .message(request.message().trim())
                .replyTo(request.replyTo().trim())
                .username(signedInUsername())
                .ip(ip)
                .handled(false)
                .build());
        log.info("New contact message from {}", ip);
    }

    /** Unlike the login limiter this fails closed: without Redis nothing would bound what strangers store here. */
    private void acquire(String ip) {
        long wait;
        try {
            wait = FixedWindow.secondsToWait(redis, KEY_PREFIX + ip, LIMIT, WINDOW);
        } catch (Exception e) {
            log.warn("Contact limiter unavailable, refusing the message: {}", e.getMessage());
            throw new AppException(ErrorCode.CONTACT_UNAVAILABLE);
        }
        if (wait > 0) {
            throw new RateLimitedException(ErrorCode.CONTACT_RATE_LIMITED, wait);
        }
    }

    private static String signedInUsername() {
        return SecurityContextHolder.getContext().getAuthentication() instanceof JwtAuthenticationToken jwt
                ? jwt.getName() : null;
    }

    /** Those still waiting first, then the newest. */
    public PageResponse<ContactMessageResponse> list(int page, int size) {
        return PageResponse.of(repository.findAll(PageRequest.of(page, PageSizes.cap(size),
                        Sort.by(Sort.Order.asc("handled"), Sort.Order.desc("createdAt"))))
                .map(ContactMessageResponse::of));
    }

    @Transactional
    public void markHandled(UUID id) {
        repository.findById(id)
                .orElseThrow(() -> new AppException(ErrorCode.CONTACT_NOT_FOUND))
                .setHandled(true);
    }

    @Scheduled(cron = "0 50 3 * * *")
    @Transactional
    public void prune() {
        repository.deleteByHandledTrueAndCreatedAtBefore(LocalDateTime.now().minusDays(RETENTION_DAYS));
    }
}
