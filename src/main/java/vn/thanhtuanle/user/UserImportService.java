package vn.thanhtuanle.user;

import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.support.TransactionTemplate;
import vn.thanhtuanle.common.enums.UserStatus;
import vn.thanhtuanle.common.exception.ErrorCode;
import vn.thanhtuanle.entity.Role;
import vn.thanhtuanle.entity.User;
import vn.thanhtuanle.oj.common.web.error.AppException;
import vn.thanhtuanle.user.dto.ImportUsersRequest.Row;

import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

/** Creates the accounts of a class or a contest together: every row, or none when one is wrong. */
@Service
@Slf4j
@RequiredArgsConstructor
public class UserImportService {

    private static final String USER = "USER";

    private final UserService userService;
    private final UserRepository userRepository;
    private final RoleRepository roleRepository;
    private final PasswordEncoder passwordEncoder;
    private final TransactionTemplate transactionTemplate;

    /**
     * Not {@code @Transactional}: 100 BCrypt hashes take about 10 seconds, and must hold no connection. A username or
     * email taken meanwhile is refused by V6's unique indexes, as a 409, with nothing created.
     */
    public int create(List<Row> rows) {
        rejectWrongRows(rows);
        Role role = roleRepository.findByName(USER)
                .orElseThrow(() -> new AppException(ErrorCode.ROLE_NOT_EXISTED));
        List<User> users = rows.stream().<User>map(row -> User.builder()
                .username(row.username().trim())
                .name(UserService.cleanName(row.name()))
                .email(row.email().trim())
                .password(passwordEncoder.encode(row.password()))
                .status(UserStatus.ACTIVE.getValue())
                .enabledMfa(false)
                .roles(new HashSet<>(Set.of(role)))
                .build()).toList();
        transactionTemplate.executeWithoutResult(status -> userRepository.saveAllAndFlush(users));
        log.info("Imported {} users", users.size());
        return users.size();
    }

    private void rejectWrongRows(List<Row> rows) {
        Map<String, String> errors = new LinkedHashMap<>();
        Set<String> usernames = new HashSet<>();
        Set<String> emails = new HashSet<>();
        for (int i = 0; i < rows.size(); i++) {
            Row row = rows.get(i);
            try {
                userService.checkNewUser(row.username(), row.name(), row.email(), row.password());
                if (!usernames.add(row.username().trim().toLowerCase(Locale.ROOT))) {
                    errors.put(String.valueOf(i + 1), "Username appears twice in the file");
                } else if (!emails.add(row.email().trim().toLowerCase(Locale.ROOT))) {
                    errors.put(String.valueOf(i + 1), "Email appears twice in the file");
                }
            } catch (AppException e) {
                errors.put(String.valueOf(i + 1), e.getErrorCode().getMessage());
            }
        }
        if (!errors.isEmpty()) {
            throw new ImportRejectedException(errors);
        }
    }
}
