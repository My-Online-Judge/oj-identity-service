package vn.thanhtuanle.auth;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.PlainJWT;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.ArgumentCaptor;
import org.mockito.InOrder;
import org.mockito.InjectMocks;
import org.mockito.Mock;
import org.mockito.Spy;
import org.mockito.junit.jupiter.MockitoExtension;
import org.hibernate.exception.ConstraintViolationException;
import org.springframework.boot.test.system.CapturedOutput;
import org.springframework.boot.test.system.OutputCaptureExtension;
import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.http.HttpEntity;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.support.TransactionTemplate;
import org.springframework.test.util.ReflectionTestUtils;
import org.springframework.util.MultiValueMap;
import org.springframework.web.client.HttpClientErrorException;
import org.springframework.web.client.ResourceAccessException;
import org.springframework.web.client.RestTemplate;
import org.springframework.web.util.UriComponentsBuilder;
import vn.thanhtuanle.auth.dto.AuthResponse;
import vn.thanhtuanle.auth.dto.ExchangeTokenResponse;
import vn.thanhtuanle.common.enums.CommonStatus;
import vn.thanhtuanle.common.exception.ErrorCode;
import vn.thanhtuanle.common.util.ClientMeta;
import vn.thanhtuanle.common.util.JwtUtil;
import vn.thanhtuanle.entity.Role;
import vn.thanhtuanle.entity.Token;
import vn.thanhtuanle.entity.User;
import vn.thanhtuanle.oj.common.web.error.AppException;
import vn.thanhtuanle.repository.TokenRepository;
import vn.thanhtuanle.security.LoginAttemptService;
import vn.thanhtuanle.user.HandleAllocator;
import vn.thanhtuanle.user.RoleRepository;
import vn.thanhtuanle.user.UserRepository;

import java.net.SocketTimeoutException;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.sql.SQLException;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.Base64;
import java.util.Date;
import java.util.List;
import java.util.Optional;
import java.util.concurrent.atomic.AtomicReference;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatCode;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.doReturn;
import static org.mockito.Mockito.inOrder;
import static org.mockito.Mockito.lenient;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.verifyNoMoreInteractions;
import static org.mockito.Mockito.when;

@ExtendWith({MockitoExtension.class, OutputCaptureExtension.class})
class AuthServiceGoogleTest {

    private static final String CLIENT_ID = "client-123.apps.googleusercontent.com";
    private static final String CLIENT_SECRET = "fake-secret";
    private static final String REDIRECT_URI = "https://oj.example/api/v1/auth/outbound/google/callback";
    private static final String AUTHORIZATION_URI = "https://accounts.google.com/o/oauth2/auth";
    private static final String TOKEN_URI = "https://oauth2.googleapis.com/token";
    private static final Instant NOW = Instant.parse("2026-10-20T05:00:00Z");
    private static final ClientMeta META = new ClientMeta("1.2.3.4", "dev-1", "browser/1.0");
    private static final String CODE = "the-code";
    private static final String VERIFIER = "the-verifier";
    private static final String NONCE = "the-nonce";
    private static final String SUB = "google-sub-1";
    private static final String EMAIL = "alice@example.com";

    @Mock UserRepository userRepository;
    @Mock JwtUtil jwtUtil;
    @Mock TokenRepository tokenRepository;
    @Mock RoleRepository roleRepository;
    @Mock RestTemplate restTemplate;
    @Mock LoginAttemptService loginAttemptService;
    @Mock HandleAllocator handleAllocator;

    @Spy Clock clock = Clock.fixed(NOW, ZoneOffset.UTC);
    @Spy GoogleIdTokenVerifier googleIdTokenVerifier = new GoogleIdTokenVerifier(CLIENT_ID, clock);

    private final PlatformTransactionManager transactionManager = mock(PlatformTransactionManager.class);
    @Spy TransactionTemplate transactionTemplate = new TransactionTemplate(transactionManager);

    @Mock vn.thanhtuanle.security.TrustedDeviceService trustedDevices;
    @InjectMocks AuthService authService;

    @BeforeEach
    void setUp() {
        ReflectionTestUtils.setField(authService, "clientId", CLIENT_ID);
        ReflectionTestUtils.setField(authService, "clientSecret", CLIENT_SECRET);
        ReflectionTestUtils.setField(authService, "redirectUri", REDIRECT_URI);
        ReflectionTestUtils.setField(authService, "authorizationUri", AUTHORIZATION_URI);
        ReflectionTestUtils.setField(authService, "tokenUri", TOKEN_URI);
    }

    /** The id token Google's token endpoint returns for this login. */
    private static String idToken(boolean emailVerified) {
        return idToken(emailVerified, EMAIL, null);
    }

    /** The same, for this email; {@code hd} is the Workspace domain claim (null: a consumer Google account). */
    private static String idToken(boolean emailVerified, String email, String hd) {
        return idToken(emailVerified, email, hd, "Alice");
    }

    /** The same, with this Google display name. */
    private static String idToken(boolean emailVerified, String email, String hd, String name) {
        JWTClaimsSet.Builder claims = new JWTClaimsSet.Builder()
                .issuer("https://accounts.google.com")
                .audience(CLIENT_ID)
                .subject(SUB)
                .expirationTime(Date.from(NOW.plusSeconds(3600)))
                .claim("nonce", NONCE)
                .claim("email", email)
                .claim("email_verified", emailVerified)
                .claim("name", name)
                .claim("picture", "https://example.com/alice.png");
        if (hd != null) {
            claims.claim("hd", hd);
        }
        return new PlainJWT(claims.build()).serialize();
    }

    private void googleAnswers(String idToken) {
        when(restTemplate.postForEntity(eq(TOKEN_URI), any(HttpEntity.class), eq(ExchangeTokenResponse.class)))
                .thenReturn(ResponseEntity.ok(new ExchangeTokenResponse("google-access", null, null, null, null, idToken)));
    }

    private User account(String googleId) {
        return account(googleId, EMAIL);
    }

    /** An account whose username is already a handle, as every live one is after V8. */
    private static User account(String googleId, String email) {
        User u = User.builder().username("alice").name("Alice").email(email).googleId(googleId)
                .status(CommonStatus.ACTIVE.getValue()).build();
        u.setId(UUID.randomUUID());
        return u;
    }

    /** An existing account with this email; the session's writes find it again under the row lock. */
    private User existingAccount(String googleId) {
        return existingAccount(googleId, EMAIL);
    }

    private User existingAccount(String googleId, String email) {
        User u = account(googleId, email);
        when(userRepository.findLiveByEmail(email)).thenReturn(Optional.of(u));
        when(userRepository.lockById(u.getId())).thenReturn(Optional.of(u));
        return u;
    }

    private void assertLoginFailsWith(ErrorCode expected) {
        assertThatThrownBy(() -> authService.authenticateGoogleUser(CODE, VERIFIER, NONCE, META))
                .isInstanceOfSatisfying(AppException.class, e -> assertThat(e.getErrorCode()).isEqualTo(expected));
    }

    /** The login is refused with this code, writes nothing, and is audited once its transaction has rolled back. */
    private void assertRefusedAndAudited(ErrorCode code, String auditedEmail) {
        assertLoginFailsWith(code);
        verify(userRepository, never()).save(any());
        verifyNoInteractions(tokenRepository, jwtUtil);
        InOrder order = inOrder(transactionManager, loginAttemptService);
        order.verify(transactionManager).rollback(any());
        order.verify(loginAttemptService).record(auditedEmail, META, false, code.name());
    }

    private void mints(User u) {
        when(jwtUtil.generateToken(eq(u), anyLong())).thenReturn("AT");
        when(jwtUtil.generateRefreshToken(u)).thenReturn("RT");
    }

    private static String base64UrlSha256(String ascii) throws Exception {
        byte[] digest = MessageDigest.getInstance("SHA-256").digest(ascii.getBytes(StandardCharsets.US_ASCII));
        return Base64.getUrlEncoder().withoutPadding().encodeToString(digest);
    }

    @Test
    void authUrl_hasPkceS256AndNonce_andNoOfflineAccess() throws Exception {
        GoogleAuthorization auth = authService.getGoogleAuthUrl();

        assertThat(auth.url()).startsWith(AUTHORIZATION_URI + "?");
        MultiValueMap<String, String> query = UriComponentsBuilder.fromUriString(auth.url()).build().getQueryParams();
        assertThat(query.toSingleValueMap()).containsOnlyKeys("client_id", "redirect_uri", "response_type", "scope",
                "state", "nonce", "code_challenge", "code_challenge_method");
        assertThat(query.getFirst("client_id")).isEqualTo(CLIENT_ID);
        assertThat(query.getFirst("redirect_uri")).isEqualTo(REDIRECT_URI);
        assertThat(query.getFirst("response_type")).isEqualTo("code");
        assertThat(query.getFirst("scope")).isEqualTo("openid%20email%20profile");
        assertThat(query.getFirst("state")).isEqualTo(auth.state());
        assertThat(query.getFirst("nonce")).isEqualTo(auth.nonce());
        assertThat(query.getFirst("code_challenge_method")).isEqualTo("S256");
        assertThat(query.getFirst("code_challenge")).isEqualTo(base64UrlSha256(auth.codeVerifier()));
        // No refresh token from Google: nothing here ever uses one.
        assertThat(auth.url()).doesNotContain("access_type");

        // Each is 32 random bytes, base64url without padding (43 characters, a valid PKCE verifier).
        for (String value : new String[] {auth.state(), auth.codeVerifier(), auth.nonce()}) {
            assertThat(value).matches("[A-Za-z0-9_-]{43}");
            assertThat(Base64.getUrlDecoder().decode(value)).hasSize(32);
        }
        assertThat(auth.state()).isNotEqualTo(auth.codeVerifier()).isNotEqualTo(auth.nonce());
        assertThat(authService.getGoogleAuthUrl().codeVerifier()).isNotEqualTo(auth.codeVerifier());
    }

    @Test
    @SuppressWarnings("unchecked")
    void codeExchange_sendsTheVerifier() {
        googleAnswers(idToken(true));
        mints(existingAccount(SUB));

        authService.authenticateGoogleUser(CODE, VERIFIER, NONCE, META);

        ArgumentCaptor<HttpEntity<MultiValueMap<String, String>>> request = ArgumentCaptor.forClass(HttpEntity.class);
        verify(restTemplate).postForEntity(eq(TOKEN_URI), request.capture(), eq(ExchangeTokenResponse.class));
        MultiValueMap<String, String> form = request.getValue().getBody();
        assertThat(form.toSingleValueMap()).containsExactlyInAnyOrderEntriesOf(java.util.Map.of(
                "code", CODE,
                "code_verifier", VERIFIER,
                "client_id", CLIENT_ID,
                "client_secret", CLIENT_SECRET,
                "redirect_uri", REDIRECT_URI,
                "grant_type", "authorization_code"));
        // The identity comes from the id token: no userinfo call.
        verifyNoMoreInteractions(restTemplate);
    }

    @Test
    void tokenResponse_bindsGooglesIdTokenField() throws Exception {
        ExchangeTokenResponse parsed = new ObjectMapper().readValue(
                "{\"access_token\":\"a\",\"id_token\":\"header.payload.\",\"expires_in\":3599}",
                ExchangeTokenResponse.class);

        assertThat(parsed.getIdToken()).isEqualTo("header.payload.");
    }

    @Test
    void theTokenResponsePrintsNoToken() {
        String printed = new ExchangeTokenResponse("access-secret", 3599L, "refresh-secret", "openid email", "Bearer",
                "id-secret").toString();

        assertThat(printed).doesNotContain("access-secret", "refresh-secret", "id-secret").contains("openid email");
        // No Lombok builder either: its toString ignores @ToString.Exclude and would print all three.
        assertThat(ExchangeTokenResponse.class.getDeclaredClasses()).isEmpty();
    }

    /** The id token's signature is not checked: only TLS to Google's token endpoint proves who issued it. */
    @Test
    void theTokenUriMustBeHttps() {
        assertThatCode(authService::requireHttpsTokenUri).doesNotThrowAnyException();

        ReflectionTestUtils.setField(authService, "tokenUri", "http://oauth2.googleapis.com/token");
        assertThatThrownBy(authService::requireHttpsTokenUri)
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("https");
    }

    /** Anyone can send a made-up code to the callback: Google's refusal is a WARN with its reason, no stack trace. */
    @Test
    void googleRefusingTheCode_isAWarnWithItsError_andNoStackTrace(CapturedOutput output) {
        when(restTemplate.postForEntity(eq(TOKEN_URI), any(HttpEntity.class), eq(ExchangeTokenResponse.class)))
                .thenThrow(HttpClientErrorException.create(HttpStatus.BAD_REQUEST, "Bad Request", HttpHeaders.EMPTY,
                        "{\"error\":\"invalid_grant\",\"error_description\":\"Bad Request\"}"
                                .getBytes(StandardCharsets.UTF_8), StandardCharsets.UTF_8));

        assertThatThrownBy(() -> authService.authenticateGoogleUser(CODE, VERIFIER, NONCE, META))
                .isInstanceOfSatisfying(AppException.class,
                        e -> assertThat(e.getErrorCode()).isEqualTo(ErrorCode.UNCATEGORIZED_EXCEPTION));
        assertThat(output).contains("WARN", "Google refused the authorization code", "400", "invalid_grant")
                .doesNotContain("ERROR", "HttpClientErrorException", "\tat ");
    }

    /** A Google that cannot be reached (I/O failure, timeout) is ours to look at: an ERROR with its cause. */
    @Test
    void aGoogleThatCannotBeReached_isAnErrorWithItsCause(CapturedOutput output) {
        when(restTemplate.postForEntity(eq(TOKEN_URI), any(HttpEntity.class), eq(ExchangeTokenResponse.class)))
                .thenThrow(new ResourceAccessException("I/O error on POST request",
                        new SocketTimeoutException("request timed out")));

        assertThatThrownBy(() -> authService.authenticateGoogleUser(CODE, VERIFIER, NONCE, META))
                .isInstanceOfSatisfying(AppException.class,
                        e -> assertThat(e.getErrorCode()).isEqualTo(ErrorCode.UNCATEGORIZED_EXCEPTION));
        assertThat(output).contains("ERROR", "Failed to exchange token with Google",
                "SocketTimeoutException");
    }

    @Test
    void unverifiedEmail_is403_andTouchesNoUser() {
        googleAnswers(idToken(false));

        assertThatThrownBy(() -> authService.authenticateGoogleUser(CODE, VERIFIER, NONCE, META))
                .isInstanceOfSatisfying(AppException.class, e -> {
                    assertThat(e.getErrorCode()).isEqualTo(ErrorCode.GOOGLE_EMAIL_UNVERIFIED);
                    assertThat(e.getErrorCode().getStatusCode()).isEqualTo(HttpStatus.FORBIDDEN);
                });
        verifyNoInteractions(userRepository, roleRepository, tokenRepository, jwtUtil, transactionManager);
        verify(loginAttemptService).record(EMAIL, META, false, "GOOGLE_EMAIL_UNVERIFIED");
    }

    @Test
    void otherGoogleId_is403Mismatch() {
        googleAnswers(idToken(true));
        User u = existingAccount("google-sub-OTHER");

        assertThatThrownBy(() -> authService.authenticateGoogleUser(CODE, VERIFIER, NONCE, META))
                .isInstanceOfSatisfying(AppException.class, e -> {
                    assertThat(e.getErrorCode()).isEqualTo(ErrorCode.GOOGLE_ACCOUNT_MISMATCH);
                    assertThat(e.getErrorCode().getStatusCode()).isEqualTo(HttpStatus.FORBIDDEN);
                });
        assertThat(u.getGoogleId()).isEqualTo("google-sub-OTHER");
        verify(userRepository, never()).save(any());
        verifyNoInteractions(tokenRepository, jwtUtil);
        // Audited once the transaction has rolled back, i.e. with the user's row lock released.
        InOrder order = inOrder(transactionManager, loginAttemptService);
        order.verify(transactionManager).rollback(any());
        order.verify(loginAttemptService).record(EMAIL, META, false, "GOOGLE_ACCOUNT_MISMATCH");
    }

    @Test
    void accountWithoutGoogleId_isLinked() {
        // A Workspace account (hd): Google is authoritative for its address.
        googleAnswers(idToken(true, EMAIL, "example.com"));
        User u = existingAccount(null);
        mints(u);

        AuthResponse res = authService.authenticateGoogleUser(CODE, VERIFIER, NONCE, META);

        assertThat(res.getAccessToken()).isEqualTo("AT");
        assertThat(res.getRefreshToken()).isEqualTo("RT");
        assertThat(u.getGoogleId()).isEqualTo(SUB);
        assertThat(u.getAvatar()).isEqualTo("https://example.com/alice.png");
        verify(userRepository).save(u);
        verify(loginAttemptService).record(EMAIL, META, true, null);
    }

    @Test
    void aGmailAccountWithoutGoogleId_isLinked_whateverTheCase() {
        googleAnswers(idToken(true, "Alice@GMail.com", null));
        User u = existingAccount(null, "Alice@GMail.com");
        mints(u);

        authService.authenticateGoogleUser(CODE, VERIFIER, NONCE, META);

        assertThat(u.getGoogleId()).isEqualTo(SUB);
        verify(userRepository).save(u);
    }

    /**
     * Google vouches for an address only on gmail.com and on Workspace domains (hd). Elsewhere email_verified may date
     * from when the Google account was made, and the address may have changed hands since: an existing password account
     * is not handed to whoever holds such a Google account. Creating a new account (no match) is unaffected.
     */
    @Test
    void anAddressGoogleIsNotAuthoritativeFor_isNotLinked() {
        googleAnswers(idToken(true, EMAIL, null));
        User u = existingAccount(null);

        assertRefusedAndAudited(ErrorCode.GOOGLE_LINK_NOT_ALLOWED, EMAIL);
        assertThat(u.getGoogleId()).isNull();
        assertThat(ErrorCode.GOOGLE_LINK_NOT_ALLOWED.getStatusCode()).isEqualTo(HttpStatus.FORBIDDEN);
    }

    @Test
    void aBlankHostedDomain_isNotAuthoritative() {
        googleAnswers(idToken(true, EMAIL, " "));
        User u = existingAccount(null);

        assertRefusedAndAudited(ErrorCode.GOOGLE_LINK_NOT_ALLOWED, EMAIL);
        assertThat(u.getGoogleId()).isNull();
    }

    /** Found by email, then changed (an admin edited the email) before the lock: the locked row is not that account. */
    @Test
    void anAccountWhoseEmailChangedBeforeTheLock_isNotLinked() {
        googleAnswers(idToken(true, EMAIL, "example.com"));
        User found = account(null);
        User locked = account(null, "someone.else@example.com");
        locked.setId(found.getId());
        when(userRepository.findLiveByEmail(EMAIL)).thenReturn(Optional.of(found));
        when(userRepository.lockById(found.getId())).thenReturn(Optional.of(locked));

        assertRefusedAndAudited(ErrorCode.USER_NOT_EXISTED, EMAIL);
        assertThat(locked.getGoogleId()).isNull();
    }

    /**
     * Google identity is its sub (OIDC Core 5.7): a linked user whose Google email changed signs in to the same
     * account, keeps its email, and gets no second account. Google's say on the new address does not matter here.
     */
    @Test
    void aLinkedUserWhoseGoogleEmailChanged_signsInToTheSameAccount_andNoAccountIsCreated() {
        googleAnswers(idToken(true, EMAIL, null));
        User u = account(SUB, "alice.old@example.org");
        when(userRepository.findLiveByGoogleId(SUB)).thenReturn(Optional.of(u));
        when(userRepository.lockById(u.getId())).thenReturn(Optional.of(u));
        mints(u);

        AuthResponse res = authService.authenticateGoogleUser(CODE, VERIFIER, NONCE, META);

        assertThat(res.getAccessToken()).isEqualTo("AT");
        assertThat(u.getEmail()).isEqualTo("alice.old@example.org");
        assertThat(u.getGoogleId()).isEqualTo(SUB);
        verify(userRepository).save(u);
        verify(userRepository, never()).findLiveByEmail(any());
        verifyNoInteractions(roleRepository);
        verify(loginAttemptService).record(EMAIL, META, true, null);
    }

    /** Found by its Google id, then unlinked before the lock: the locked row is no longer that Google account's. */
    @Test
    void anAccountUnlinkedBeforeTheLock_isNotSignedIn() {
        googleAnswers(idToken(true));
        User found = account(SUB);
        User locked = account(null);
        locked.setId(found.getId());
        when(userRepository.findLiveByGoogleId(SUB)).thenReturn(Optional.of(found));
        when(userRepository.lockById(found.getId())).thenReturn(Optional.of(locked));

        assertRefusedAndAudited(ErrorCode.USER_NOT_EXISTED, EMAIL);
        assertThat(locked.getGoogleId()).isNull();
    }

    /** Only a soft-deleted account has the email or the Google id: blocked as before, and nothing is created. */
    @Test
    void aMatchOnlyOnADeletedAccount_isBlocked_andCreatesNothing() {
        googleAnswers(idToken(true));
        when(userRepository.existsByGoogleIdOrEmailIgnoreCase(SUB, EMAIL)).thenReturn(true);

        assertLoginFailsWith(ErrorCode.USER_BLOCKED);
        verify(userRepository, never()).save(any());
        verifyNoInteractions(roleRepository, tokenRepository, jwtUtil);
        verify(loginAttemptService).record(EMAIL, META, false, "USER_BLOCKED");
    }

    @Test
    void newVerifiedUser_isCreated() {
        googleAnswers(idToken(true));
        when(userRepository.findLiveByEmail(EMAIL)).thenReturn(Optional.empty());
        Role userRole = Role.builder().name("USER").build();
        when(roleRepository.findByName("USER")).thenReturn(Optional.of(userRole));
        UUID newId = UUID.randomUUID();
        // Flushed at once, so a unique index that refuses the new account does so inside the transaction.
        when(userRepository.saveAndFlush(any(User.class))).thenAnswer(invocation -> {
            User saved = invocation.getArgument(0);
            if (saved.getId() == null) {
                saved.setId(newId);
            }
            return saved;
        });
        when(handleAllocator.allocate("Alice")).thenReturn("alice");
        ArgumentCaptor<User> created = ArgumentCaptor.forClass(User.class);
        when(jwtUtil.generateToken(created.capture(), anyLong())).thenReturn("AT");
        when(jwtUtil.generateRefreshToken(any(User.class))).thenReturn("RT");

        AuthResponse res = authService.authenticateGoogleUser(CODE, VERIFIER, NONCE, META);

        assertThat(res.getAccessToken()).isEqualTo("AT");
        User user = created.getValue();
        assertThat(user.getId()).isEqualTo(newId);
        assertThat(user.getEmail()).isEqualTo(EMAIL);
        assertThat(user.getUsername()).isEqualTo("alice");
        assertThat(user.getGoogleId()).isEqualTo(SUB);
        assertThat(user.getName()).isEqualTo("Alice");
        assertThat(user.getAvatar()).isEqualTo("https://example.com/alice.png");
        assertThat(user.getStatus()).isEqualTo(CommonStatus.ACTIVE.getValue());
        assertThat(user.getRoles()).containsExactly(userRole);
        // The new row is locked like any other before its tokens are written.
        InOrder order = inOrder(userRepository, tokenRepository);
        order.verify(userRepository).lockById(newId);
        order.verify(tokenRepository).deleteAllByUserId(newId);
    }

    /**
     * Two first sign-ins for one new account race: the second insert waits on V6's unique index and fails once the
     * first commits. That is a refusal with the index's reason, audited after the rollback, not a bare 500.
     */
    @Test
    void aNewAccountThatAUniqueIndexRefuses_isRefusedWithItsReason() {
        googleAnswers(idToken(true));
        when(roleRepository.findByName("USER")).thenReturn(Optional.of(Role.builder().name("USER").build()));
        when(userRepository.saveAndFlush(any(User.class))).thenThrow(new DataIntegrityViolationException(
                "could not execute statement", new ConstraintViolationException("could not execute statement",
                        new SQLException("duplicate key value violates unique constraint", "23505"),
                        "ux_users_email_lower")));

        assertRefusedAndAudited(ErrorCode.EMAIL_EXISTED, EMAIL);
    }

    @Test
    void googleLogin_locksTheUserRowBeforeReplacingItsTokens() {
        googleAnswers(idToken(true, EMAIL, "example.com"));
        User u = existingAccount(null);
        mints(u);

        authService.authenticateGoogleUser(CODE, VERIFIER, NONCE, META);

        // Serialises this login with any refresh, logout or other login of the same user: the link and the token
        // replacement run in one transaction, under the user's row lock, on the row as locked (not the copy read
        // before it). The call to Google holds no transaction.
        InOrder order = inOrder(restTemplate, userRepository, transactionManager, tokenRepository);
        order.verify(restTemplate).postForEntity(eq(TOKEN_URI), any(HttpEntity.class), eq(ExchangeTokenResponse.class));
        order.verify(userRepository).findLiveByGoogleId(SUB);
        order.verify(userRepository).findLiveByEmail(EMAIL);
        order.verify(transactionManager).getTransaction(any());
        order.verify(userRepository).lockById(u.getId());
        order.verify(tokenRepository).deleteAllByUserId(u.getId());
        order.verify(tokenRepository, times(2)).save(any(Token.class));
        order.verify(userRepository).save(u);
        order.verify(transactionManager).commit(any());
        // The audit's own connection is taken after the commit has released the lock.
        InOrder audit = inOrder(transactionManager, loginAttemptService);
        audit.verify(transactionManager).commit(any());
        audit.verify(loginAttemptService).record(EMAIL, META, true, null);
    }

    @Test
    void blockedAccount_isRefused_andMintsNothing() {
        googleAnswers(idToken(true));
        User u = existingAccount(SUB);
        u.setStatus(CommonStatus.INACTIVE.getValue());

        assertThatThrownBy(() -> authService.authenticateGoogleUser(CODE, VERIFIER, NONCE, META))
                .isInstanceOfSatisfying(AppException.class,
                        e -> assertThat(e.getErrorCode()).isEqualTo(ErrorCode.USER_BLOCKED));
        verifyNoInteractions(tokenRepository, jwtUtil);
        InOrder order = inOrder(transactionManager, loginAttemptService);
        order.verify(transactionManager).rollback(any());
        order.verify(loginAttemptService).record(EMAIL, META, false, "USER_BLOCKED");
    }

    @Test
    void aTokenForAnotherNonce_isRefused_beforeAnyAccountIsTouched() {
        googleAnswers(idToken(true));

        assertThatThrownBy(() -> authService.authenticateGoogleUser(CODE, VERIFIER, "another-nonce", META))
                .isInstanceOfSatisfying(AppException.class,
                        e -> assertThat(e.getErrorCode()).isEqualTo(ErrorCode.GOOGLE_ID_TOKEN_INVALID));
        verifyNoInteractions(userRepository, tokenRepository, transactionManager);
    }

    /**
     * New accounts as the session's writes save them; ids are assigned on save, like the database does. The first
     * {@code refusals} saves are refused by the username index instead.
     */
    private List<User> newAccountsAreSaved(int refusals) {
        when(roleRepository.findByName("USER")).thenReturn(Optional.of(Role.builder().name("USER").build()));
        List<User> saved = new java.util.ArrayList<>();
        java.util.concurrent.atomic.AtomicInteger calls = new java.util.concurrent.atomic.AtomicInteger();
        when(userRepository.saveAndFlush(any(User.class))).thenAnswer(invocation -> {
            if (calls.getAndIncrement() < refusals) {
                throw usernameTaken();
            }
            User user = invocation.getArgument(0);
            user.setId(UUID.randomUUID());
            saved.add(user);
            return user;
        });
        when(jwtUtil.generateToken(any(User.class), anyLong())).thenReturn("AT");
        when(jwtUtil.generateRefreshToken(any(User.class))).thenReturn("RT");
        return saved;
    }

    private static DataIntegrityViolationException usernameTaken() {
        return new DataIntegrityViolationException("could not execute statement",
                new ConstraintViolationException("could not execute statement",
                        new SQLException("duplicate key value violates unique constraint", "23505"),
                        "ux_users_username_lower"));
    }

    /** The handle is made from the Google display name (Q1); the email stays private. */
    @Test
    void aNewGoogleAccountGetsAHandleNotItsEmail() {
        ReflectionTestUtils.setField(authService, "handleAllocator", new HandleAllocator(userRepository));
        googleAnswers(idToken(true, "Nguyen.Van.A@gmail.com", null, "Nguyễn Văn A"));
        List<User> saved = newAccountsAreSaved(0);

        authService.authenticateGoogleUser(CODE, VERIFIER, NONCE, META);

        assertThat(saved).singleElement().satisfies(user -> {
            assertThat(user.getUsername()).isEqualTo("nguyen_van_a");
            assertThat(user.getEmail()).isEqualTo("Nguyen.Van.A@gmail.com");
            assertThat(user.getName()).isEqualTo("Nguyễn Văn A");
        });
        verify(userRepository).existsLiveByUsername("nguyen_van_a");
    }

    /** Two sign-ups picked the same free handle at once: the index refuses the second, which takes the next one. */
    @Test
    void aRaceOnTheHandleRetriesWithTheNextFreeOne(CapturedOutput output) {
        googleAnswers(idToken(true));
        List<User> saved = newAccountsAreSaved(1);
        when(handleAllocator.allocate("Alice")).thenReturn("alice", "alice_2");

        AuthResponse res = authService.authenticateGoogleUser(CODE, VERIFIER, NONCE, META);

        assertThat(res.getAccessToken()).isEqualTo("AT");
        assertThat(saved).singleElement().extracting(User::getUsername).isEqualTo("alice_2");
        verify(transactionManager).rollback(any());
        verify(transactionManager).commit(any());
        verify(loginAttemptService).record(EMAIL, META, true, null);
        assertThat(output).contains("Google sign-up lost a handle race; trying the next free one");
    }

    @Test
    void threeLostRacesAreRefused() {
        googleAnswers(idToken(true));
        when(roleRepository.findByName("USER")).thenReturn(Optional.of(Role.builder().name("USER").build()));
        when(handleAllocator.allocate("Alice")).thenReturn("alice", "alice_2", "alice_3");
        when(userRepository.saveAndFlush(any(User.class))).thenThrow(usernameTaken());

        assertLoginFailsWith(ErrorCode.USERNAME_EXISTED);
        verify(userRepository, times(3)).saveAndFlush(any(User.class));
        verify(transactionManager, times(3)).rollback(any());
        verify(transactionManager, never()).commit(any());
        verifyNoInteractions(tokenRepository, jwtUtil);
        verify(loginAttemptService).record(EMAIL, META, false, "USERNAME_EXISTED");
    }

    /**
     * An account that signed up before handles existed (its username is its email) gets its handle at its next
     * sign-in, before the tokens are minted, so this login's access token already names it by the handle.
     */
    @Test
    void aStragglerGetsItsHandleAtSignIn() {
        googleAnswers(idToken(true));
        User u = account(SUB, "old@gmail.com");
        u.setUsername("old@gmail.com");
        when(userRepository.findLiveByGoogleId(SUB)).thenReturn(Optional.of(u));
        when(userRepository.lockById(u.getId())).thenReturn(Optional.of(u));
        when(handleAllocator.allocate("Alice")).thenReturn("alice");
        AtomicReference<String> mintedFor = new AtomicReference<>();
        when(jwtUtil.generateToken(any(User.class), anyLong())).thenAnswer(invocation -> {
            mintedFor.set(invocation.<User>getArgument(0).getUsername());
            return "AT";
        });
        when(jwtUtil.generateRefreshToken(any(User.class))).thenReturn("RT");

        authService.authenticateGoogleUser(CODE, VERIFIER, NONCE, META);

        assertThat(u.getUsername()).isEqualTo("alice");
        assertThat(u.getEmail()).isEqualTo("old@gmail.com");
        assertThat(mintedFor.get()).isEqualTo("alice");
        // Flushed at once, so a unique index that refuses the handle does so inside the transaction.
        InOrder order = inOrder(userRepository, jwtUtil);
        order.verify(userRepository).saveAndFlush(u);
        order.verify(jwtUtil).generateToken(eq(u), anyLong());
    }

    /** The straggler's handle lost a race: the sign-in reads the account again and takes the next free handle. */
    @Test
    void aStragglersLostHandleRaceRetriesToo() {
        googleAnswers(idToken(true));
        UUID id = UUID.randomUUID();
        // Each transaction reads the row afresh, as the database has it: the rolled-back rename is not there.
        when(userRepository.findLiveByGoogleId(SUB)).thenAnswer(invocation -> Optional.of(straggler(id)));
        when(userRepository.lockById(id)).thenAnswer(invocation -> Optional.of(straggler(id)));
        when(handleAllocator.allocate("Alice")).thenReturn("alice", "alice_2");
        List<User> flushed = new java.util.ArrayList<>();
        when(userRepository.saveAndFlush(any(User.class))).thenThrow(usernameTaken()).thenAnswer(invocation -> {
            flushed.add(invocation.getArgument(0));
            return invocation.getArgument(0);
        });
        when(jwtUtil.generateToken(any(User.class), anyLong())).thenReturn("AT");
        when(jwtUtil.generateRefreshToken(any(User.class))).thenReturn("RT");

        assertThat(authService.authenticateGoogleUser(CODE, VERIFIER, NONCE, META).getAccessToken()).isEqualTo("AT");

        assertThat(flushed).singleElement().extracting(User::getUsername).isEqualTo("alice_2");
        verify(transactionManager).rollback(any());
        verify(transactionManager).commit(any());
    }

    private static User straggler(UUID id) {
        User u = account(SUB, "old@gmail.com");
        u.setId(id);
        u.setUsername("old@gmail.com");
        return u;
    }

    /** The access token's issue time is read before the lock that loads the account's roles (see I1). */
    @Test
    void theAccessTokenIsIssuedAtTheReadBeforeTheAccountsStateIsLoaded() {
        googleAnswers(idToken(true));
        User u = account(SUB);
        when(userRepository.findLiveByGoogleId(SUB)).thenReturn(Optional.of(u));
        when(userRepository.lockById(u.getId())).thenAnswer(invocation -> {
            // Lenient: an implementation that reads the clock in the right place never asks again.
            lenient().doReturn(NOW.toEpochMilli() + 5).when(clock).millis();
            return Optional.of(u);
        });
        mints(u);

        authService.authenticateGoogleUser(CODE, VERIFIER, NONCE, META);

        verify(jwtUtil).generateToken(u, NOW.toEpochMilli());
    }
}
