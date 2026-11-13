package vn.thanhtuanle.user;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.ApplicationArguments;
import org.springframework.boot.ApplicationRunner;
import org.springframework.stereotype.Component;

/**
 * Before the service takes traffic: the root admin's published seed password (V2 migration) is replaced with
 * {@code OJ_ADMIN_PASSWORD}, or the service refuses to start. Once the password has been changed, the setting is
 * ignored.
 */
@Component
public class AdminPasswordBootstrap implements ApplicationRunner {

    private final UserService userService;
    private final String password;

    public AdminPasswordBootstrap(UserService userService, @Value("${oj.admin.password:}") String password) {
        this.userService = userService;
        this.password = password;
    }

    @Override
    public void run(ApplicationArguments args) {
        userService.replaceSeedAdminPassword(password);
    }
}
