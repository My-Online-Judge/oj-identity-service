package vn.thanhtuanle.user;

import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.http.MediaType;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.security.core.authority.AuthorityUtils;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.ResultActions;
import org.springframework.test.web.servlet.request.MockHttpServletRequestBuilder;
import org.testcontainers.containers.PostgreSQLContainer;
import org.testcontainers.junit.jupiter.Container;
import org.testcontainers.junit.jupiter.Testcontainers;
import vn.thanhtuanle.entity.Role;
import vn.thanhtuanle.entity.User;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.jwt;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.put;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/** Importing accounts, changing one's own name, and the audit log of both, on identity's real schema. */
@SpringBootTest
@AutoConfigureMockMvc
@ActiveProfiles("test")
@Testcontainers(disabledWithoutDocker = true)
class UserImportOnPostgresTest {

    @Container
    static final PostgreSQLContainer<?> POSTGRES = new PostgreSQLContainer<>("postgres:16");

    @DynamicPropertySource
    static void identityDb(DynamicPropertyRegistry registry) {
        registry.add("spring.datasource.url", POSTGRES::getJdbcUrl);
        registry.add("spring.datasource.username", POSTGRES::getUsername);
        registry.add("spring.datasource.password", POSTGRES::getPassword);
        registry.add("spring.datasource.driver-class-name", () -> "org.postgresql.Driver");
        registry.add("spring.jpa.database-platform", () -> "org.hibernate.dialect.PostgreSQLDialect");
        registry.add("spring.jpa.hibernate.ddl-auto", () -> "validate");
        registry.add("spring.flyway.enabled", () -> "true");
    }

    @Autowired MockMvc mvc;
    @Autowired ObjectMapper json;
    @Autowired UserRepository users;
    @Autowired PasswordEncoder encoder;
    @Autowired JdbcTemplate jdbc;

    private long before;

    @BeforeEach
    void setUp() {
        users.findAll().stream().filter(u -> u.getUsername().startsWith("imp_")).forEach(users::delete);
        jdbc.update("DELETE FROM t_admin_audit");
        before = users.count();
    }

    private ResultActions as(UUID uid, MockHttpServletRequestBuilder request, Object body, String... authorities)
            throws Exception {
        return mvc.perform(request.contentType(MediaType.APPLICATION_JSON).content(json.writeValueAsString(body))
                .with(jwt().jwt(t -> t.subject("root").claim("uid", uid.toString()))
                        .authorities(AuthorityUtils.createAuthorityList(authorities))));
    }

    private ResultActions importUsers(List<Map<String, Object>> rows) throws Exception {
        return as(UUID.randomUUID(), post("/api/v1/users/import"), Map.of("users", rows), "user:create");
    }

    private static Map<String, Object> row(String username, String email, String password) {
        return Map.of("username", username, "name", "Name of " + username, "email", email, "password", password);
    }

    @Test
    void createsEveryRowAsAPlainUserWhateverElseItAsksFor() throws Exception {
        Map<String, Object> wantsAdmin = Map.of("username", "imp_b", "email", "imp_b@example.com",
                "password", "Secret12", "roleIds", List.of(UUID.randomUUID()), "roles", List.of("ADMIN"), "status", 0);

        importUsers(List.of(row(" imp_a ", "imp_a@example.com", "Secret12"), wantsAdmin))
                .andExpect(status().isOk()).andExpect(jsonPath("$.data").value(2));

        for (String name : List.of("imp_a", "imp_b")) {
            User user = users.findByUsername(name).orElseThrow();
            assertThat(user.getRoles()).extracting(Role::getName).containsExactly("USER");
            assertThat(user.getStatus()).isEqualTo(1);
            assertThat(encoder.matches("Secret12", user.getPassword())).isTrue();
        }
    }

    @Test
    void namesEveryWrongRowAndCreatesNothing() throws Exception {
        importUsers(List.of(row("imp_a", "imp_a@example.com", "Secret12"),
                row("ADMIN", "imp_x@example.com", "Secret12"),
                row("IMP_A", "imp_y@example.com", "Secret12"),
                row("imp_c", "IMP_A@example.com", "Secret12"),
                row("imp_d", "nope", "Secret12"),
                row("imp_e", "imp_e@example.com", ""),
                Map.of()))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.code").value("USERS_IMPORT_INVALID"))
                .andExpect(jsonPath("$.errors.length()").value(6))
                .andExpect(jsonPath("$.errors['1']").doesNotExist())
                .andExpect(jsonPath("$.errors['2']").value("Username already exists"))
                .andExpect(jsonPath("$.errors['3']").value("Username appears twice in the file"))
                .andExpect(jsonPath("$.errors['4']").value("Email appears twice in the file"))
                .andExpect(jsonPath("$.errors['5']").value("Email is not valid"));

        assertThat(users.count()).isEqualTo(before);
    }

    @Test
    void refusesNoRowTooManyRowsAndANullRow() throws Exception {
        importUsers(List.of()).andExpect(status().isBadRequest());
        List<Map<String, Object>> rows = new ArrayList<>();
        for (int i = 0; i < 101; i++) {
            rows.add(row("imp_" + i, "imp_" + i + "@example.com", "Secret12"));
        }
        importUsers(rows).andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.message").value("At most 100 accounts at once"));
        List<Map<String, Object>> withNull = new ArrayList<>();
        withNull.add(null);
        importUsers(withNull).andExpect(status().isBadRequest());
        assertThat(users.count()).isEqualTo(before);
    }

    @Test
    void sendingTheSameFileAgainCreatesNothingMore() throws Exception {
        List<Map<String, Object>> rows = List.of(row("imp_a", "imp_a@example.com", "Secret12"));
        importUsers(rows).andExpect(status().isOk());

        importUsers(rows).andExpect(status().isBadRequest());

        assertThat(users.count()).isEqualTo(before + 1);
    }

    @Test
    void everyoneMayChangeTheirOwnNameOnly() throws Exception {
        importUsers(List.of(row("imp_a", "imp_a@example.com", "Secret12"))).andExpect(status().isOk());
        UUID id = users.findByUsername("imp_a").orElseThrow().getId();

        as(id, put("/api/v1/users/me"), Map.of("name", "  Ánh Nguyễn ", "email", "new@example.com", "username", "x"))
                .andExpect(status().isOk()).andExpect(jsonPath("$.data.name").value("Ánh Nguyễn"));

        assertThat(users.findById(id).orElseThrow()).satisfies(u -> {
            assertThat(u.getName()).isEqualTo("Ánh Nguyễn");
            assertThat(u.getEmail()).isEqualTo("imp_a@example.com");
            assertThat(u.getUsername()).isEqualTo("imp_a");
        });
        for (String bad : List.of("", "   ", "x".repeat(101), "a\u0000b")) {
            as(id, put("/api/v1/users/me"), Map.of("name", bad)).andExpect(status().isBadRequest())
                    .andExpect(jsonPath("$.code").value("NAME_INVALID"));
        }
        as(id, put("/api/v1/users/me"), Map.of()).andExpect(status().isBadRequest());
        mvc.perform(put("/api/v1/users/me").contentType(MediaType.APPLICATION_JSON).content("{\"name\":\"x\"}"))
                .andExpect(status().isUnauthorized());
    }

    @Test
    void anAdminActionIsRecordedWithoutThePasswordAndAUsersOwnIsNot() throws Exception {
        importUsers(List.of(row("imp_a", "imp_a@example.com", "Secret12")));
        UUID id = users.findByUsername("imp_a").orElseThrow().getId();
        as(id, put("/api/v1/users/me"), Map.of("name", "New"));
        as(id, post("/api/v1/users/import"), Map.of("users", List.of(row("imp_b", "imp_b@example.com", "Secret12"))),
                "user:read").andExpect(status().isForbidden());

        as(id, get("/api/v1/audit/identity"), Map.of(), "audit:read").andExpect(status().isOk())
                .andExpect(jsonPath("$.data.length()").value(2))
                .andExpect(jsonPath("$.data[0].status").value(403))
                .andExpect(jsonPath("$.data[1].status").value(200))
                .andExpect(jsonPath("$.data[1].username").value("root"))
                .andExpect(jsonPath("$.data[1].path").value("/api/v1/users/import"));
        as(id, get("/api/v1/audit/identity"), Map.of(), "user:read").andExpect(status().isForbidden());
        assertThat(jdbc.queryForList("SELECT * FROM t_admin_audit").toString()).doesNotContain("Secret12");
    }
}
