package vn.thanhtuanle.contact;

import com.fasterxml.jackson.databind.ObjectMapper;
import io.micrometer.core.instrument.MeterRegistry;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.http.MediaType;
import org.springframework.security.test.context.support.WithMockUser;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.ResultActions;
import org.testcontainers.containers.GenericContainer;
import org.testcontainers.junit.jupiter.Container;
import org.testcontainers.junit.jupiter.Testcontainers;

import java.util.Map;
import java.util.UUID;
import java.util.concurrent.TimeUnit;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.put;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@SpringBootTest
@AutoConfigureMockMvc
@ActiveProfiles("test")
@Testcontainers(disabledWithoutDocker = true)
class ContactMessagesTest {

    private static final String REPLY_TO = "someone@example.com";

    @Container
    static final GenericContainer<?> REDIS = new GenericContainer<>("redis:7-alpine").withExposedPorts(6379);

    @DynamicPropertySource
    static void redis(DynamicPropertyRegistry registry) {
        registry.add("spring.data.redis.host", REDIS::getHost);
        registry.add("spring.data.redis.port", () -> REDIS.getMappedPort(6379));
    }

    @Autowired MockMvc mockMvc;
    @Autowired ContactMessageRepository repository;
    @Autowired StringRedisTemplate redis;
    @Autowired MeterRegistry registry;
    @Autowired ObjectMapper objectMapper;

    @BeforeEach
    void clean() {
        repository.deleteAll();
        redis.delete(ContactService.KEY_PREFIX + "127.0.0.1");
    }

    private ResultActions send(String message, String replyTo) throws Exception {
        return mockMvc.perform(post("/api/v1/contact").contentType(MediaType.APPLICATION_JSON)
                .content(objectMapper.writeValueAsString(Map.of("message", message, "replyTo", replyTo))));
    }

    private double unhandled() {
        return registry.get("oj.contact.unhandled").gauge().value();
    }

    @Test
    void anyoneMaySend_andTheTextIsKeptAsWritten() throws Exception {
        send("  <script>alert(1)</script> please unban me ", REPLY_TO).andExpect(status().isCreated());

        assertThat(repository.findAll()).singleElement().satisfies(m -> {
            assertThat(m.getMessage()).isEqualTo("<script>alert(1)</script> please unban me");
            assertThat(m.getReplyTo()).isEqualTo(REPLY_TO);
            assertThat(m.getIp()).isEqualTo("127.0.0.1");
            assertThat(m.getUsername()).isNull();
            assertThat(m.isHandled()).isFalse();
        });
        assertThat(unhandled()).isEqualTo(1);
    }

    @Test
    void theFourthMessageOfAnAddressWithinAnHourIsRefused() throws Exception {
        for (int i = 0; i < 3; i++) {
            send("message " + i, REPLY_TO).andExpect(status().isCreated());
        }

        send("message 4", REPLY_TO).andExpect(status().isTooManyRequests()).andExpect(header().exists("Retry-After"));

        assertThat(repository.count()).isEqualTo(3);
        assertThat(redis.getExpire(ContactService.KEY_PREFIX + "127.0.0.1", TimeUnit.SECONDS)).isBetween(3500L, 3600L);
    }

    @Test
    void anEmptyTooLongOrUnstorableMessageIsRefusedAndNotCounted() throws Exception {
        send(" ", REPLY_TO).andExpect(status().isBadRequest());
        send("x".repeat(2001), REPLY_TO).andExpect(status().isBadRequest());
        send("a\0b", REPLY_TO).andExpect(status().isBadRequest());
        send("hello", " ").andExpect(status().isBadRequest());
        send("hello", "x".repeat(255)).andExpect(status().isBadRequest());

        assertThat(repository.count()).isZero();
        send("x".repeat(2000), "y".repeat(254)).andExpect(status().isCreated());
    }

    @Test
    @WithMockUser(authorities = {"ban:read", "ban:delete"})
    void anAdminListsThemAndSettlesOne() throws Exception {
        send("first", REPLY_TO);
        send("second", REPLY_TO);
        ContactMessage second = repository.findAll().stream()
                .filter(m -> m.getMessage().equals("second")).findFirst().orElseThrow();

        mockMvc.perform(put("/api/v1/security/contacts/{id}/handled", second.getId())).andExpect(status().isOk());

        assertThat(unhandled()).isEqualTo(1);
        mockMvc.perform(get("/api/v1/security/contacts")).andExpect(status().isOk())
                .andExpect(jsonPath("$.data[0].message").value("first"))
                .andExpect(jsonPath("$.data[0].handled").value(false))
                .andExpect(jsonPath("$.data[1].message").value("second"))
                .andExpect(jsonPath("$.data[1].handled").value(true));
        mockMvc.perform(put("/api/v1/security/contacts/{id}/handled", UUID.randomUUID()))
                .andExpect(status().isNotFound());
    }

    @Test
    void visitorsCannotReadThem() throws Exception {
        mockMvc.perform(get("/api/v1/security/contacts")).andExpect(status().isUnauthorized());
    }

    @Test
    @WithMockUser(authorities = "ban:read")
    void readingDoesNotAllowSettling() throws Exception {
        mockMvc.perform(put("/api/v1/security/contacts/{id}/handled", UUID.randomUUID()))
                .andExpect(status().isForbidden());
    }

    @Test
    @WithMockUser(authorities = "submission:read")
    void anotherPermissionDoesNotOpenTheList() throws Exception {
        mockMvc.perform(get("/api/v1/security/contacts")).andExpect(status().isForbidden());
    }
}
