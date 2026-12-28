package vn.thanhtuanle.passwordreset;

import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.ArgumentCaptor;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.system.CapturedOutput;
import org.springframework.boot.test.system.OutputCaptureExtension;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.http.MediaType;
import org.springframework.mail.MailSendException;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.ResultActions;
import org.testcontainers.containers.GenericContainer;
import org.testcontainers.junit.jupiter.Container;
import org.testcontainers.junit.jupiter.Testcontainers;
import vn.thanhtuanle.common.enums.UserStatus;
import vn.thanhtuanle.entity.Role;
import vn.thanhtuanle.entity.User;
import vn.thanhtuanle.mail.Mailer;
import vn.thanhtuanle.oj.common.redis.RedisKeys;
import vn.thanhtuanle.user.RoleRepository;
import vn.thanhtuanle.user.UserRepository;

import java.util.HashSet;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.concurrent.TimeUnit;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.after;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.reset;
import static org.mockito.Mockito.timeout;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@SpringBootTest(properties = "app.base-url=https://oj.example.com")
@AutoConfigureMockMvc
@ActiveProfiles("test")
@Testcontainers(disabledWithoutDocker = true)
@ExtendWith(OutputCaptureExtension.class)
class PasswordResetTest {

    private static final String EMAIL = "reset-alice@example.com";
    private static final int MAIL_WAIT_MS = 5000;

    @Container
    static final GenericContainer<?> REDIS = new GenericContainer<>("redis:7-alpine").withExposedPorts(6379);

    @DynamicPropertySource
    static void redis(DynamicPropertyRegistry registry) {
        registry.add("spring.data.redis.host", REDIS::getHost);
        registry.add("spring.data.redis.port", () -> REDIS.getMappedPort(6379));
    }

    @Autowired MockMvc mvc;
    @Autowired ObjectMapper json;
    @Autowired UserRepository users;
    @Autowired RoleRepository roles;
    @Autowired PasswordEncoder encoder;
    @Autowired StringRedisTemplate redis;
    @MockitoBean Mailer mailer;

    private User alice;

    @BeforeEach
    void setUp() {
        users.findLiveByEmail(EMAIL).ifPresent(users::delete);
        redis.execute((org.springframework.data.redis.core.RedisCallback<Void>) c -> {
            c.serverCommands().flushAll();
            return null;
        });
        reset(mailer);
        when(mailer.isEnabled()).thenReturn(true);
        alice = save(encoder.encode("OldPass12"), UserStatus.ACTIVE, Set.of());
    }

    private User save(String password, UserStatus status, Set<Role> withRoles) {
        return users.save(User.builder().username("reset_alice").email(EMAIL).password(password)
                .status(status.getValue()).enabledMfa(false).roles(new HashSet<>(withRoles)).build());
    }

    private ResultActions ask(String email) throws Exception {
        return mvc.perform(post("/api/v1/auth/password-reset").contentType(MediaType.APPLICATION_JSON)
                .content(json.writeValueAsString(Map.of("email", email))));
    }

    private ResultActions confirm(String token, String password) throws Exception {
        return mvc.perform(post("/api/v1/auth/password-reset/confirm").contentType(MediaType.APPLICATION_JSON)
                .content(json.writeValueAsString(Map.of("token", token, "newPassword", password))));
    }

    private String mailedToken() throws Exception {
        ask(EMAIL).andExpect(status().isOk());
        ArgumentCaptor<String> text = ArgumentCaptor.forClass(String.class);
        verify(mailer, timeout(MAIL_WAIT_MS)).send(eq(EMAIL), anyString(), text.capture());
        reset(mailer);
        when(mailer.isEnabled()).thenReturn(true);
        String link = text.getValue().lines().filter(l -> l.startsWith("https://")).findFirst().orElseThrow();
        assertThat(link).startsWith("https://oj.example.com/reset-password#token=");
        return link.substring(link.indexOf('=') + 1);
    }

    private boolean passwordIs(String password) {
        return encoder.matches(password, users.findById(alice.getId()).orElseThrow().getPassword());
    }

    @Test
    void theMailedLinkSetsANewPasswordOnceAndEndsEverySession() throws Exception {
        String token = mailedToken();

        confirm(token, "NewPass12").andExpect(status().isOk());

        assertThat(passwordIs("NewPass12")).isTrue();
        assertThat(redis.hasKey(RedisKeys.tokenRevokedBefore(alice.getId()))).isTrue();
        confirm(token, "Another12").andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.code").value("PASSWORD_RESET_INVALID"));
        assertThat(passwordIs("NewPass12")).isTrue();
    }

    @Test
    void keepsOnlyTheHashOfTheTokenForThirtyMinutes() throws Exception {
        String token = mailedToken();

        Set<String> keys = Objects.requireNonNull(redis.keys(PasswordResetLinks.KEY_PREFIX + "*"));

        assertThat(keys).singleElement().satisfies(key -> {
            assertThat(key).doesNotContain(token);
            assertThat(redis.opsForValue().get(key)).doesNotContain(token).doesNotContain(alice.getPassword());
            assertThat(redis.getExpire(key, TimeUnit.SECONDS)).isBetween(1700L, 1800L);
        });
    }

    @Test
    void aWrongTokenOrAnExpiredLinkChangesNothing() throws Exception {
        String token = mailedToken();

        confirm(token + "x", "NewPass12").andExpect(status().isBadRequest());
        redis.delete(Objects.requireNonNull(redis.keys(PasswordResetLinks.KEY_PREFIX + "*")));
        confirm(token, "NewPass12").andExpect(status().isBadRequest());

        assertThat(passwordIs("OldPass12")).isTrue();
    }

    @Test
    void aPasswordThatBreaksTheRuleDoesNotUseTheLinkUp() throws Exception {
        String token = mailedToken();

        confirm(token, "short").andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.code").value("PASSWORD_INVALID"));
        confirm(token, "a1".repeat(37)).andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.code").value("PASSWORD_TOO_LONG"));

        confirm(token, "NewPass12").andExpect(status().isOk());
    }

    @Test
    void aLinkDiesWhenThePasswordIsChangedAnotherWayOrTheAccountIsDisabled() throws Exception {
        String first = mailedToken();
        String second = mailedToken();
        confirm(second, "NewPass12").andExpect(status().isOk());

        confirm(first, "Another12").andExpect(status().isBadRequest());
        assertThat(passwordIs("NewPass12")).isTrue();

        String third = mailedToken();
        User disabled = users.findById(alice.getId()).orElseThrow();
        disabled.setStatus(UserStatus.DISABLED.getValue());
        users.save(disabled);
        confirm(third, "Another12").andExpect(status().isBadRequest());
        assertThat(passwordIs("NewPass12")).isTrue();
    }

    @Test
    void theAnswerIsTheSameForAnAddressThatCannotResetAndNothingIsMailed() throws Exception {
        String known = ask(EMAIL).andExpect(status().isOk()).andReturn().getResponse().getContentAsString();
        verify(mailer, timeout(MAIL_WAIT_MS)).send(any(), any(), any());
        reset(mailer);
        when(mailer.isEnabled()).thenReturn(true);

        String unknown = ask("nobody@example.com").andExpect(status().isOk())
                .andReturn().getResponse().getContentAsString();

        assertThat(json.readTree(unknown).path("message")).isEqualTo(json.readTree(known).path("message"));
        assertThat(json.readTree(unknown).size()).isEqualTo(json.readTree(known).size());
        verify(mailer, after(500).never()).send(any(), any(), any());
    }

    @Test
    void aGoogleOnlyDisabledOrRootAccountGetsNoMail() throws Exception {
        users.delete(alice);
        alice = save(null, UserStatus.ACTIVE, Set.of());
        ask(EMAIL).andExpect(status().isOk());
        verify(mailer, after(300).never()).send(any(), any(), any());

        users.delete(alice);
        alice = save(encoder.encode("OldPass12"), UserStatus.DISABLED, Set.of());
        ask(EMAIL).andExpect(status().isOk());
        verify(mailer, after(300).never()).send(any(), any(), any());

        users.delete(alice);
        Role root = roles.findByName("SYS_ROOT")
                .orElseGet(() -> roles.save(Role.builder().name("SYS_ROOT").build()));
        alice = save(encoder.encode("OldPass12"), UserStatus.ACTIVE, Set.of(root));
        ask(EMAIL).andExpect(status().isOk());
        verify(mailer, after(300).never()).send(any(), any(), any());
    }

    @Test
    void theFourthRequestWithinAnHourIsRefusedForAnAddressOrAnEmail() throws Exception {
        for (int i = 0; i < 3; i++) {
            ask("nobody" + i + "@example.com").andExpect(status().isOk());
        }
        ask(EMAIL).andExpect(status().isTooManyRequests()).andExpect(header().exists("Retry-After"))
                .andExpect(jsonPath("$.code").value("PASSWORD_RESET_RATE_LIMITED"));

        redis.delete(PasswordResetService.LIMIT_PREFIX + "ip:127.0.0.1");
        for (int i = 0; i < 3; i++) {
            ask(i == 1 ? EMAIL.toUpperCase() : EMAIL).andExpect(status().isOk());
        }
        redis.delete(PasswordResetService.LIMIT_PREFIX + "ip:127.0.0.1");
        ask(EMAIL).andExpect(status().isTooManyRequests());
    }

    @Test
    void aMailServerThatIsDownIsLoggedAndNotTold(CapturedOutput output) throws Exception {
        doThrow(new MailSendException("connection refused")).when(mailer).send(any(), any(), any());

        ask(EMAIL).andExpect(status().isOk());

        verify(mailer, timeout(MAIL_WAIT_MS)).send(any(), any(), any());
        org.awaitility.Awaitility.await().untilAsserted(
                () -> assertThat(output).contains("Could not mail a password reset link"));
        assertThat(output).doesNotContain("#token=");
    }

    @Test
    void withoutAMailServerItSaysSo() throws Exception {
        when(mailer.isEnabled()).thenReturn(false);

        ask(EMAIL).andExpect(status().isServiceUnavailable())
                .andExpect(jsonPath("$.code").value("PASSWORD_RESET_UNAVAILABLE"));
        verify(mailer, never()).send(any(), any(), any());
    }

    @Test
    void refusesAnEmptyOrOversizedRequest() throws Exception {
        ask(" ").andExpect(status().isBadRequest());
        ask("x".repeat(250) + "@example.com").andExpect(status().isBadRequest());
        confirm("", "NewPass12").andExpect(status().isBadRequest());
        confirm("x".repeat(129), "NewPass12").andExpect(status().isBadRequest());
    }
}
