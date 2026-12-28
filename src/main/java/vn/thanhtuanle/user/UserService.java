package vn.thanhtuanle.user;

import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.PageRequest;
import org.springframework.data.domain.Pageable;
import org.springframework.data.domain.Sort;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.transaction.support.TransactionSynchronization;
import org.springframework.transaction.support.TransactionSynchronizationManager;
import vn.thanhtuanle.auth.Caller;
import vn.thanhtuanle.auth.SessionRevoker;
import vn.thanhtuanle.auth.TokenHasher;
import vn.thanhtuanle.common.enums.UserStatus;
import vn.thanhtuanle.oj.common.web.error.AppException;
import vn.thanhtuanle.common.exception.ErrorCode;
import vn.thanhtuanle.oj.common.web.payload.PageResponse;
import vn.thanhtuanle.oj.common.web.payload.PageSizes;
import vn.thanhtuanle.entity.Role;
import vn.thanhtuanle.entity.User;
import vn.thanhtuanle.repository.TokenRepository;
import vn.thanhtuanle.security.LoginRateLimiter;
import vn.thanhtuanle.security.LoginRateLimiter.PasswordChangeAttempt;
import vn.thanhtuanle.security.TrustedDeviceService;
import vn.thanhtuanle.oj.common.web.error.ResourceNotFoundException;
import vn.thanhtuanle.user.dto.CreateUserRequest;
import vn.thanhtuanle.user.dto.PublicProfileResponse;
import vn.thanhtuanle.user.dto.UpdateUserRequest;
import vn.thanhtuanle.user.dto.UserResponse;
import vn.thanhtuanle.user.mapper.UserMapper;

import java.nio.charset.StandardCharsets;
import java.time.LocalDate;
import java.util.HashSet;
import java.util.List;
import java.util.Objects;
import java.util.Set;
import java.util.UUID;
import java.util.regex.Pattern;

@Service
@Slf4j
@RequiredArgsConstructor
public class UserService {

    private static final String SYS_ROOT = "SYS_ROOT";
    private static final Pattern USERNAME = Pattern.compile("^[a-zA-Z0-9_]{3,32}$");
    private static final Pattern EMAIL = Pattern.compile("^[^@\\s]+@[^@\\s]+\\.[^@\\s]+$");
    private static final int EMAIL_MAX = 254;
    private static final int NAME_MAX = 100;
    private static final int PASSWORD_MAX_BYTES = 72;

    private final UserRepository userRepository;
    private final RoleRepository roleRepository;
    private final UserMapper userMapper;
    private final PasswordEncoder passwordEncoder;
    private final SessionRevoker sessionRevoker;
    private final TrustedDeviceService trustedDevices;
    private final TokenRepository tokenRepository;
    private final DefaultAdminPasswordGauge defaultAdminPasswordGauge;
    private final LoginRateLimiter loginRateLimiter;

    /** A lazy reference by id — no query — for linking an entity to the user behind the request. */
    public User getReference(UUID id) {
        return userRepository.getReferenceById(id);
    }

    /** The signed-in user: the live account the access token names by id ({@link Caller}), never by username. */
    public User getCurrentUser() {
        return Caller.id().flatMap(userRepository::findLiveById)
                .orElseThrow(() -> new AppException(ErrorCode.USER_NOT_EXISTED));
    }

    // ----- read -----

    public PageResponse<UserResponse> list(int page, int size, String search, Integer status, UUID roleId,
            LocalDate createdFrom, LocalDate createdTo) {
        Pageable pageable = PageRequest.of(page, PageSizes.cap(size), Sort.by("createdAt").descending());
        Page<UserResponse> dtoPage = userRepository
                .findAll(UserSpecifications.filter(search, status, roleId, createdFrom, createdTo), pageable)
                .map(userMapper::toResponse);
        return PageResponse.of(dtoPage);
    }

    public UserResponse getById(UUID id) {
        return userRepository.findById(id)
                .map(userMapper::toResponse)
                .orElseThrow(() -> new AppException(ErrorCode.USER_NOT_FOUND));
    }

    /** Anyone's view of a live account (disabled included) by username in any case; deleted or unknown is 404. */
    @Transactional(readOnly = true)
    public PublicProfileResponse publicProfile(String username) {
        return userRepository.findLiveByUsernameIgnoreCase(username)
                .map(UserService::toPublicProfile)
                .orElseThrow(() -> new ResourceNotFoundException("User not found"));
    }

    /** Public views of the live accounts among these ids; unknown and deleted ones are left out. */
    @Transactional(readOnly = true)
    public List<PublicProfileResponse> publicProfiles(List<UUID> ids) {
        return userRepository.findLiveByIdIn(ids).stream().map(UserService::toPublicProfile).toList();
    }

    /**
     * Email is never public: a username with an '@' is left out, never derived. Since V8 no live username has one; the
     * guard stays as defence in depth. The avatar is never public either (see {@link PublicProfileResponse}).
     */
    private static PublicProfileResponse toPublicProfile(User u) {
        String username = u.getUsername() == null || u.getUsername().contains("@") ? null : u.getUsername();
        return new PublicProfileResponse(u.getId(), username, u.getName(), u.getCreatedAt());
    }

    // ----- create -----

    @Transactional
    public UserResponse create(CreateUserRequest req) {
        checkNewUser(req.getUsername(), req.getName(), req.getEmail(), req.getPassword());
        String username = req.getUsername().trim();

        Set<Role> roles = resolveRoles(req.getRoleIds());
        int status = req.getStatus() == null ? UserStatus.ACTIVE.getValue() : activeOrDisabled(req.getStatus());

        User user = User.builder()
                .username(username)
                .name(cleanName(req.getName()))
                .email(req.getEmail().trim())
                .password(passwordEncoder.encode(req.getPassword()))
                .status(status)
                .enabledMfa(false)
                .roles(roles)
                .build();
        // Flushed now: V6's unique indexes (usernames and emails in any case) refuse a taken one here, as a 409.
        userRepository.saveAndFlush(user);
        log.info("Created user {}", username);
        return userMapper.toResponse(user);
    }

    /** The rules of a new account, whether an admin creates one or imports many ({@link UserImportService}). */
    void checkNewUser(String rawUsername, String name, String rawEmail, String password) {
        String username = rawUsername == null ? "" : rawUsername.trim();
        if (!USERNAME.matcher(username).matches()) {
            throw new AppException(ErrorCode.USERNAME_INVALID);
        }
        // Live accounts only and in any case, like V6's unique indexes: a deleted account's name may be taken again.
        if (userRepository.existsLiveByUsername(username)) {
            throw new AppException(ErrorCode.USERNAME_EXISTED);
        }
        String email = rawEmail == null ? "" : rawEmail.trim();
        if (!isEmail(email)) {
            throw new AppException(ErrorCode.EMAIL_INVALID);
        }
        if (userRepository.existsLiveByEmail(email)) {
            throw new AppException(ErrorCode.EMAIL_EXISTED);
        }
        cleanName(name);
        validatePassword(password);
    }

    // ----- update -----

    /** The signed-in user's own display name (SYS_ROOT included). Other services show the old one for up to 5 minutes. */
    @Transactional
    public UserResponse updateOwnProfile(String name) {
        if (name == null || name.isBlank()) {
            throw new AppException(ErrorCode.NAME_INVALID);
        }
        User user = getCurrentUser();
        user.setName(cleanName(name));
        return userMapper.toResponse(userRepository.save(user));
    }

    @Transactional
    public UserResponse update(UUID id, UpdateUserRequest req) {
        User user = loadModifiable(id);
        if (req.getName() != null) {
            user.setName(cleanName(req.getName()));
        }
        if (req.getEmail() != null) {
            String email = req.getEmail().trim();
            if (!isEmail(email)) {
                throw new AppException(ErrorCode.EMAIL_INVALID);
            }
            if (userRepository.existsLiveByEmailAndIdNot(email, id)) {
                throw new AppException(ErrorCode.EMAIL_EXISTED);
            }
            user.setEmail(email);
        }
        if (req.getStatus() != null) {
            assertNotSelf(id);
            user.setStatus(activeOrDisabled(req.getStatus()));
        }
        // Flushed now: V6's unique index refuses an email another account has in any case, as a 409.
        userRepository.saveAndFlush(user);
        // The edit form can disable too; like updateStatus, that must end the user's sessions now.
        if (req.getStatus() != null && user.getStatus() != UserStatus.ACTIVE.getValue()) {
            sessionRevoker.revokeAccessTokensAfterCommit(List.of(id));
        }
        return userMapper.toResponse(user);
    }

    @Transactional
    public UserResponse updateStatus(UUID id, Integer status) {
        User user = loadModifiable(id);
        assertNotSelf(id);
        user.setStatus(activeOrDisabled(status));
        userRepository.save(user);
        if (user.getStatus() != UserStatus.ACTIVE.getValue()) {
            sessionRevoker.revokeAccessTokensAfterCommit(List.of(id));
        }
        return userMapper.toResponse(user);
    }

    @Transactional
    public UserResponse updateRoles(UUID id, Set<UUID> roleIds) {
        User user = loadModifiable(id);
        assertNotSelf(id);
        user.setRoles(resolveRoles(roleIds));
        userRepository.save(user);
        sessionRevoker.revokeAccessTokensAfterCommit(List.of(id));
        return userMapper.toResponse(user);
    }

    @Transactional
    public void resetPassword(UUID id, String newPassword) {
        User user = loadModifiable(id);
        validatePassword(newPassword);
        user.setPassword(passwordEncoder.encode(newPassword));
        userRepository.save(user);
        endSessions(user.getId());
        log.info("Reset password for user {}", user.getUsername());
    }

    /** Whether "forgot password" may work for this account: a live one with a password that is not the root admin's. */
    public static boolean mayResetByEmail(User user) {
        return Objects.equals(user.getStatus(), UserStatus.ACTIVE.getValue()) && user.getPassword() != null
                && !hasSysRoot(user);
    }

    /** Changes with the account's password and email, and tells neither. */
    public static String credentialFingerprint(User user) {
        return TokenHasher.sha256Hex(user.getPassword() + "\n" + user.getEmail());
    }

    /**
     * Sets a new password for whoever followed a reset link, and ends every session. {@code fingerprint} is
     * {@link #credentialFingerprint} when the link was made: a password or email changed since makes the link invalid.
     */
    @Transactional
    public void resetForgottenPassword(UUID id, String fingerprint, String newPassword) {
        validatePassword(newPassword);
        User user = userRepository.lockById(id)
                .filter(UserService::mayResetByEmail)
                .filter(u -> credentialFingerprint(u).equals(fingerprint))
                .orElseThrow(() -> new AppException(ErrorCode.PASSWORD_RESET_INVALID));
        user.setPassword(passwordEncoder.encode(newPassword));
        userRepository.save(user);
        endSessions(user.getId());
        log.info("User {} reset their password by email", user.getUsername());
    }

    /**
     * Change the signed-in user's own password (SYS_ROOT included); every session of theirs ends. Wrong current
     * passwords are throttled like logins, so a stolen session cannot guess it: each change takes its place in the
     * limiter before BCrypt runs (5 per 5 minutes and one probe, then 429), and the fifth failure locks changes for 15
     * minutes. Only a wrong current password keeps its place; every other outcome hands it back.
     */
    @Transactional
    public void changeOwnPassword(String current, String next) {
        User user = getCurrentUser();
        PasswordChangeAttempt attempt = loginRateLimiter.reservePasswordChange(user.getId());
        boolean failed = false;
        try {
            if (!passwordEncoder.matches(current, user.getPassword())) {
                failed = true;
                loginRateLimiter.recordPasswordChangeFailure(attempt);
                throw new AppException(ErrorCode.CURRENT_PASSWORD_INCORRECT);
            }
            if (next != null && next.equals(current)) {
                throw new AppException(ErrorCode.PASSWORD_UNCHANGED);
            }
            validatePassword(next);
            user.setPassword(passwordEncoder.encode(next));
            userRepository.save(user);
            endSessions(user.getId());
            log.info("User {} changed their password", user.getUsername());
        } finally {
            if (!failed) {
                loginRateLimiter.releasePasswordChange(attempt);
            }
        }
    }

    /**
     * At startup ({@link AdminPasswordBootstrap}): while the root admin still has the published seed password, replace
     * it with {@code password} and end every session of the admin. Returns false, and changes nothing, when there is
     * no admin or its password was changed already.
     *
     * @throws IllegalStateException when the seed is still in place and {@code password} is empty, the seed itself, or
     *         breaks the password rule: the service must not run with a root login anyone can look up
     */
    @Transactional
    public boolean replaceSeedAdminPassword(String password) {
        User admin = userRepository.findByUsername("admin").orElse(null);
        if (admin == null || admin.getPassword() == null
                || !passwordEncoder.matches(DefaultAdminPasswordGauge.SEED_PASSWORD, admin.getPassword())) {
            return false;
        }
        if (password == null || password.isBlank() || password.equals(DefaultAdminPasswordGauge.SEED_PASSWORD)) {
            throw new IllegalStateException("OJ_ADMIN_PASSWORD must be set (and not the published seed password): "
                    + "user 'admin' still has the seed password");
        }
        try {
            validatePassword(password);
        } catch (AppException e) {
            throw new IllegalStateException(
                    "OJ_ADMIN_PASSWORD must be at least 8 characters with a letter and a digit", e);
        }
        admin.setPassword(passwordEncoder.encode(password));
        userRepository.save(admin);
        endSessions(admin.getId());
        log.info("Replaced the seed password of user admin with OJ_ADMIN_PASSWORD");
        return true;
    }

    /** A new credential invalidates refresh tokens now and live access tokens once the transaction commits. */
    private void endSessions(UUID userId) {
        userRepository.lockById(userId);
        tokenRepository.deleteAllByUserId(userId);
        trustedDevices.forgetAll(userId);
        sessionRevoker.revokeAccessTokensAfterCommit(List.of(userId));
        // A BCrypt check (~100 ms): after the commit, not while the user's row is locked.
        afterCommit(defaultAdminPasswordGauge::refresh);
    }

    private static void afterCommit(Runnable action) {
        if (TransactionSynchronizationManager.isSynchronizationActive()) {
            TransactionSynchronizationManager.registerSynchronization(new TransactionSynchronization() {
                @Override
                public void afterCommit() {
                    action.run();
                }
            });
        } else {
            action.run();
        }
    }

    @Transactional
    public void softDelete(UUID id) {
        User user = loadModifiable(id);
        assertNotSelf(id);
        user.setStatus(UserStatus.DELETED.getValue());
        userRepository.save(user);
        sessionRevoker.revokeAccessTokensAfterCommit(List.of(id));
        log.info("Soft-deleted user {}", user.getUsername());
    }

    // ----- helpers -----

    /** Load a user for modification, refusing missing users (404) and protected SYS_ROOT accounts (409). */
    private User loadModifiable(UUID id) {
        User user = userRepository.findById(id)
                .orElseThrow(() -> new AppException(ErrorCode.USER_NOT_FOUND));
        if (hasSysRoot(user)) {
            throw new AppException(ErrorCode.USER_PROTECTED);
        }
        return user;
    }

    private void assertNotSelf(UUID id) {
        if (id.equals(getCurrentUser().getId())) {
            throw new AppException(ErrorCode.USER_SELF_MODIFY);
        }
    }

    private static boolean hasSysRoot(User user) {
        return user.getRoles() != null
                && user.getRoles().stream().anyMatch(r -> SYS_ROOT.equals(r.getName()));
    }

    /** Resolve role ids to entities; every id must exist and none may be SYS_ROOT (seed-only). */
    private Set<Role> resolveRoles(Set<UUID> roleIds) {
        Set<Role> roles = new HashSet<>();
        if (roleIds == null || roleIds.isEmpty()) {
            return roles;
        }
        for (UUID roleId : roleIds) {
            Role role = roleRepository.findById(roleId)
                    .orElseThrow(() -> new AppException(ErrorCode.ROLE_NOT_EXISTED));
            if (SYS_ROOT.equals(role.getName())) {
                throw new AppException(ErrorCode.ROLE_NOT_ASSIGNABLE);
            }
            roles.add(role);
        }
        return roles;
    }

    private static boolean isEmail(String email) {
        return email.length() <= EMAIL_MAX && EMAIL.matcher(email).matches();
    }

    /** Trimmed, null for none. Refuses what the column or a page cannot take: over {@link #NAME_MAX}, control characters. */
    static String cleanName(String name) {
        if (name == null || name.isBlank()) {
            return null;
        }
        String clean = name.trim();
        if (clean.length() > NAME_MAX || clean.chars().anyMatch(Character::isISOControl)) {
            throw new AppException(ErrorCode.NAME_INVALID);
        }
        return clean;
    }

    public static void validatePassword(String password) {
        String pwd = password == null ? "" : password;
        if (pwd.length() < 8 || !pwd.matches(".*[a-zA-Z].*") || !pwd.matches(".*\\d.*")) {
            throw new AppException(ErrorCode.PASSWORD_INVALID);
        }
        // BCrypt reads no further, and Spring's encoder refuses more.
        if (pwd.getBytes(StandardCharsets.UTF_8).length > PASSWORD_MAX_BYTES) {
            throw new AppException(ErrorCode.PASSWORD_TOO_LONG);
        }
    }

    /** Accept only ACTIVE/DISABLED for status writes; DELETED is reachable only via soft-delete. */
    private static int activeOrDisabled(Integer status) {
        if (status == null
                || (status != UserStatus.ACTIVE.getValue() && status != UserStatus.DISABLED.getValue())) {
            throw new AppException(ErrorCode.USER_STATUS_INVALID);
        }
        return status;
    }
}
