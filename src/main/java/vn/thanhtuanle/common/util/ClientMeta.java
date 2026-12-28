package vn.thanhtuanle.common.util;

import jakarta.servlet.http.Cookie;
import jakarta.servlet.http.HttpServletRequest;
import org.springframework.web.util.WebUtils;
import vn.thanhtuanle.oj.common.client.ClientFingerprint;
import vn.thanhtuanle.oj.common.client.ClientIpResolver;


/**
 * Per-request client telemetry captured at login / token issue. {@code deviceHash} follows
 * {@link ClientFingerprint} — the same rule the api-gateway uses to enforce device bans. All fields
 * are sized to their DB columns.
 */
public record ClientMeta(String ip, String deviceHash, String userAgent, String deviceToken) {

    /** Holds the value that proves a browser is trusted ({@link vn.thanhtuanle.security.TrustedDeviceService}). */
    public static final String TRUSTED_DEVICE_COOKIE = "trustedDevice";

    /** A client that presents no trusted-device cookie. */
    public ClientMeta(String ip, String deviceHash, String userAgent) {
        this(ip, deviceHash, userAgent, null);
    }

    public static ClientMeta from(HttpServletRequest request) {
        String userAgent = ClientFingerprint.truncate(request.getHeader("User-Agent"), ClientFingerprint.USER_AGENT_MAX);
        String deviceHash = ClientFingerprint.deviceHash(request.getHeader("X-Device-Id"), request.getHeader("User-Agent"));
        Cookie device = WebUtils.getCookie(request, TRUSTED_DEVICE_COOKIE);
        return new ClientMeta(ClientIpResolver.resolve(request), deviceHash, userAgent,
                device == null ? null : device.getValue());
    }

    /** Without the device token, which is a secret. */
    @Override
    public String toString() {
        return "ClientMeta[ip=" + ip + ", deviceHash=" + deviceHash + ", userAgent=" + userAgent + "]";
    }
}
