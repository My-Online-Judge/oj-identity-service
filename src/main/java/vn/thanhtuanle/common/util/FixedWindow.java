package vn.thanhtuanle.common.util;

import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.data.redis.core.script.RedisScript;

import java.time.Duration;
import java.util.List;

/** Counts requests per key in Redis. The window starts with a key's first request. */
public final class FixedWindow {

    /** Counts one request for KEYS[1] (window ARGV[1] ms). Returns {count, ms left}. */
    @SuppressWarnings("rawtypes")
    private static final RedisScript<List> COUNT = RedisScript.of("""
            local count = redis.call('INCR', KEYS[1])
            if count == 1 then
              redis.call('PEXPIRE', KEYS[1], ARGV[1])
            end
            return {count, redis.call('PTTL', KEYS[1])}
            """, List.class);

    private FixedWindow() {
    }

    /**
     * Takes one place for {@code key}: 0 when it is within {@code limit}, else the seconds until the window ends. A
     * Redis failure is thrown: the caller decides whether to go on without a limit.
     */
    @SuppressWarnings("unchecked")
    public static long secondsToWait(StringRedisTemplate redis, String key, int limit, Duration window) {
        List<Long> result = redis.execute(COUNT, List.of(key), String.valueOf(window.toMillis()));
        return result.get(0) <= limit ? 0 : Math.max(1, (result.get(1) + 999) / 1000);
    }
}
