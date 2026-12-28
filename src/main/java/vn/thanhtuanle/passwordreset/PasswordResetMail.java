package vn.thanhtuanle.passwordreset;

import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.scheduling.annotation.Async;
import org.springframework.stereotype.Component;
import vn.thanhtuanle.entity.User;
import vn.thanhtuanle.mail.Mailer;
import vn.thanhtuanle.user.UserRepository;
import vn.thanhtuanle.user.UserService;

import java.util.Optional;

/**
 * Looks the account up and mails its link, on another thread: the request has been answered by then, so neither the
 * answer nor its time tells whether the address has an account.
 */
@Component
@Slf4j
@RequiredArgsConstructor
class PasswordResetMail {

    private final UserRepository userRepository;
    private final PasswordResetLinks links;
    private final Mailer mailer;

    /** The portal's address from the configuration, never the request's Host header, which the sender chooses. */
    @Value("${app.base-url:http://localhost:5173}")
    private String portalUrl;

    @Async
    public void sendLink(String email) {
        try {
            Optional<User> user = userRepository.findLiveByEmail(email).filter(UserService::mayResetByEmail);
            if (user.isEmpty()) {
                log.info("A password reset was asked for an address no account can reset by email");
                return;
            }
            // In the fragment: a browser sends it to no server, so it stays out of access logs and Referer headers.
            String link = portalUrl + "/reset-password#token=" + links.create(user.get());
            mailer.send(user.get().getEmail(), "Reset your My Online Judge password", """
                    Hello %s,

                    Someone asked to reset the password of your My Online Judge account. To choose a new one, open:

                    %s

                    The link works once, for %d minutes. If it was not you, ignore this message: nothing has changed.
                    """.formatted(user.get().getUsername(), link, PasswordResetLinks.LIFETIME.toMinutes()));
            log.info("Mailed a password reset link to user {}", user.get().getId());
        } catch (RuntimeException e) {
            // Nobody is waiting for this answer, and telling the caller would tell them the account exists.
            log.error("Could not mail a password reset link", e);
        }
    }
}
