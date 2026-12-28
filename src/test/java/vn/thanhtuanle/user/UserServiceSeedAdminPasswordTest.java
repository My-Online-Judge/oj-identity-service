package vn.thanhtuanle.user;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.InjectMocks;
import org.mockito.Mock;
import org.mockito.Spy;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.security.crypto.password.PasswordEncoder;
import vn.thanhtuanle.auth.SessionRevoker;
import vn.thanhtuanle.entity.User;
import vn.thanhtuanle.repository.TokenRepository;
import vn.thanhtuanle.user.mapper.UserMapper;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class UserServiceSeedAdminPasswordTest {

    @Mock UserRepository userRepository;
    @Mock RoleRepository roleRepository;
    @Mock UserMapper userMapper;
    @Spy PasswordEncoder passwordEncoder = new BCryptPasswordEncoder(4);
    @Mock SessionRevoker sessionRevoker;
    @Mock TokenRepository tokenRepository;
    @Mock DefaultAdminPasswordGauge gauge;

    @Mock vn.thanhtuanle.security.TrustedDeviceService trustedDevices;
    @InjectMocks UserService userService;

    private User admin(String password) {
        User u = User.builder().username("admin").password(passwordEncoder.encode(password)).build();
        u.setId(UUID.randomUUID());
        when(userRepository.findByUsername("admin")).thenReturn(Optional.of(u));
        return u;
    }

    @Test
    void seedReplacedAndSessionsEnded() {
        User admin = admin(DefaultAdminPasswordGauge.SEED_PASSWORD);

        assertThat(userService.replaceSeedAdminPassword("Real1Password")).isTrue();

        assertThat(passwordEncoder.matches("Real1Password", admin.getPassword())).isTrue();
        verify(userRepository).save(admin);
        verify(tokenRepository).deleteAllByUserId(admin.getId());
        verify(sessionRevoker).revokeAccessTokensAfterCommit(List.of(admin.getId()));
        verify(gauge).refresh();
    }

    @Test
    void changedPasswordIsLeftAloneEvenWithoutSetting() {
        User admin = admin("Changed1Already");
        String hash = admin.getPassword();

        assertThat(userService.replaceSeedAdminPassword("")).isFalse();
        assertThat(userService.replaceSeedAdminPassword("Other1Password")).isFalse();

        assertThat(admin.getPassword()).isEqualTo(hash);
        verify(userRepository, never()).save(any());
    }

    @Test
    void noAdminChangesNothing() {
        when(userRepository.findByUsername("admin")).thenReturn(Optional.empty());

        assertThat(userService.replaceSeedAdminPassword(null)).isFalse();
        verify(userRepository, never()).save(any());
    }

    @Test
    void seedWithoutUsableSettingRefusesToStart() {
        admin(DefaultAdminPasswordGauge.SEED_PASSWORD);

        for (String bad : new String[] {null, "", "   ", DefaultAdminPasswordGauge.SEED_PASSWORD}) {
            assertThatThrownBy(() -> userService.replaceSeedAdminPassword(bad))
                    .isInstanceOf(IllegalStateException.class)
                    .hasMessageContaining("OJ_ADMIN_PASSWORD");
        }
        assertThatThrownBy(() -> userService.replaceSeedAdminPassword("nodigits"))
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("letter and a digit");
        verify(userRepository, never()).save(any());
    }
}
