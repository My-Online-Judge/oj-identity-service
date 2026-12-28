package vn.thanhtuanle.security;

import jakarta.servlet.http.Cookie;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.http.MediaType;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.request.MockHttpServletRequestBuilder;
import org.testcontainers.containers.GenericContainer;
import org.testcontainers.junit.jupiter.Container;
import org.testcontainers.junit.jupiter.Testcontainers;
import vn.thanhtuanle.auth.TokenHasher;
import vn.thanhtuanle.common.enums.CommonStatus;
import vn.thanhtuanle.common.util.ClientMeta;
import vn.thanhtuanle.entity.TrustedDevice;
import vn.thanhtuanle.entity.User;
import vn.thanhtuanle.user.UserRepository;
import vn.thanhtuanle.user.UserService;

import java.time.Duration;
import java.time.LocalDateTime;
import java.util.HashSet;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;

/** The trusted-device cookie over HTTP, with a real limiter: whose account it opens, and when it stops working. */
@SpringBootTest
@AutoConfigureMockMvc
@ActiveProfiles("test")
@Testcontainers(disabledWithoutDocker = true)
class TrustedDeviceLoginTest {

    private static final String PASSWORD = "Secret123";

    @Container
    static final GenericContainer<?> REDIS = new GenericContainer<>("redis:7-alpine").withExposedPorts(6379);

    @DynamicPropertySource
    static void redis(DynamicPropertyRegistry registry) {
        registry.add("spring.data.redis.host", REDIS::getHost);
        registry.add("spring.data.redis.port", () -> REDIS.getMappedPort(6379));
    }

    @Autowired MockMvc mockMvc;
    @Autowired UserRepository userRepository;
    @Autowired UserService userService;
    @Autowired TrustedDeviceRepository devices;
    @Autowired PasswordEncoder passwordEncoder;
    @Autowired StringRedisTemplate redis;

    private User alice;

    @BeforeEach
    void seed() {
        alice = seedUser();
    }

    private User seedUser() {
        String username = "td_" + UUID.randomUUID().toString().substring(0, 8);
        return userRepository.save(User.builder().username(username).name(username).email(username + "@example.com")
                .password(passwordEncoder.encode(PASSWORD)).status(CommonStatus.ACTIVE.getValue())
                .roles(new HashSet<>()).build());
    }

    private MockHttpServletResponse login(User user, String password, Cookie device) throws Exception {
        MockHttpServletRequestBuilder request = post("/api/v1/auth/login").contentType(MediaType.APPLICATION_JSON)
                .content("{\"username\":\"" + user.getUsername() + "\",\"password\":\"" + password + "\"}");
        return mockMvc.perform(device == null ? request : request.cookie(device)).andReturn().getResponse();
    }

    private Cookie trustedBrowserOf(User user) throws Exception {
        Cookie cookie = login(user, PASSWORD, null).getCookie(ClientMeta.TRUSTED_DEVICE_COOKIE);
        assertThat(cookie).isNotNull();
        return cookie;
    }

    /** What an attacker's 50 failures from many addresses leave behind. */
    private void shutToUnknownClients(User user) {
        redis.opsForValue().set("oj:rl:lock:account:" + user.getUsername(), "fail:x", Duration.ofHours(1));
    }

    @Test
    void aLoginMarksTheBrowser_andOnlyTheHashIsStored() throws Exception {
        Cookie cookie = trustedBrowserOf(alice);

        assertThat(cookie.isHttpOnly()).isTrue();
        assertThat(cookie.getPath()).isEqualTo("/api/v1/auth");
        assertThat(cookie.getMaxAge()).isEqualTo(180 * 24 * 3600);
        assertThat(devices.findByTokenHashAndUserId(TokenHasher.sha256Hex(cookie.getValue()), alice.getId()))
                .isPresent();
        assertThat(devices.findAll()).extracting(TrustedDevice::getTokenHash).doesNotContain(cookie.getValue());
    }

    @Test
    void anAttackOnTheAccountLeavesItsOwnersBrowserWorking() throws Exception {
        Cookie mine = trustedBrowserOf(alice);
        shutToUnknownClients(alice);

        assertThat(login(alice, PASSWORD, null).getStatus()).isEqualTo(429);
        MockHttpServletResponse known = login(alice, PASSWORD, mine);

        assertThat(known.getStatus()).isEqualTo(200);
        // The same value lives on: one row per browser, not one per login.
        assertThat(known.getCookie(ClientMeta.TRUSTED_DEVICE_COOKIE).getValue()).isEqualTo(mine.getValue());
        assertThat(userRepository.findByUsername(alice.getUsername()).orElseThrow().getStatus())
                .isEqualTo(CommonStatus.ACTIVE.getValue());
    }

    @Test
    void aForgedValueOrAnotherAccountsBrowserIsAnUnknownClient() throws Exception {
        Cookie mallorys = trustedBrowserOf(seedUser());
        shutToUnknownClients(alice);

        assertThat(login(alice, PASSWORD, mallorys).getStatus()).isEqualTo(429);
        assertThat(login(alice, PASSWORD, new Cookie(ClientMeta.TRUSTED_DEVICE_COOKIE, "forged")).getStatus())
                .isEqualTo(429);
    }

    @Test
    void aPasswordResetForgetsEveryBrowser() throws Exception {
        Cookie mine = trustedBrowserOf(alice);

        userService.resetPassword(alice.getId(), "Another456");
        shutToUnknownClients(alice);

        assertThat(login(alice, "Another456", mine).getStatus()).isEqualTo(429);
    }

    @Test
    void anExpiredValueIsAnUnknownClient() throws Exception {
        Cookie mine = trustedBrowserOf(alice);
        TrustedDevice device = devices
                .findByTokenHashAndUserId(TokenHasher.sha256Hex(mine.getValue()), alice.getId()).orElseThrow();
        device.setExpiresAt(LocalDateTime.now().minusMinutes(1));
        devices.save(device);
        shutToUnknownClients(alice);

        assertThat(login(alice, PASSWORD, mine).getStatus()).isEqualTo(429);
    }
}
