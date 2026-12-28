package vn.thanhtuanle.mail;

import jakarta.mail.internet.AddressException;
import jakarta.mail.internet.InternetAddress;
import lombok.extern.slf4j.Slf4j;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.mail.SimpleMailMessage;
import org.springframework.mail.javamail.JavaMailSenderImpl;
import org.springframework.stereotype.Component;
import vn.thanhtuanle.mail.MailProperties.Security;

import java.nio.charset.StandardCharsets;
import java.util.Properties;

/**
 * Sends plain-text mail through whatever SMTP server {@link MailProperties} names. The sender is not a bean on purpose:
 * Spring Boot would add the SMTP server to this service's health, and a mail outage must not take sign-in down with it.
 */
@Component
@Slf4j
@EnableConfigurationProperties(MailProperties.class)
public class Mailer {

    private static final String CONNECT_TIMEOUT_MS = "5000";
    private static final String IO_TIMEOUT_MS = "30000";

    private final MailProperties properties;
    private final JavaMailSenderImpl sender;

    public Mailer(MailProperties properties) {
        this.properties = properties;
        this.sender = properties.host() == null ? null : senderFor(properties);
        log.info(sender == null ? "Mail is off: OJ_MAIL_HOST is not set" : "Mail goes out through {}", properties);
    }

    public boolean isEnabled() {
        return sender != null;
    }

    /** Blocks until the server took the message, or throws a {@link org.springframework.mail.MailException}. */
    public void send(String to, String subject, String text) {
        SimpleMailMessage message = new SimpleMailMessage();
        message.setFrom(properties.from());
        message.setTo(to);
        message.setSubject(subject);
        message.setText(text);
        sender.send(message);
    }

    private static JavaMailSenderImpl senderFor(MailProperties p) {
        requireSender(p.from());
        if (p.username() != null && (p.password() == null || p.password().isEmpty())) {
            throw new IllegalStateException("OJ_MAIL_USERNAME is set, so OJ_MAIL_PASSWORD must be set too");
        }
        if (p.username() != null && p.security() == Security.NONE) {
            log.warn("OJ_MAIL_SECURITY=NONE sends the SMTP password in plain text");
        }
        JavaMailSenderImpl sender = new JavaMailSenderImpl();
        sender.setHost(p.host());
        sender.setPort(p.port());
        sender.setUsername(p.username());
        sender.setPassword(p.username() == null ? null : p.password());
        sender.setDefaultEncoding(StandardCharsets.UTF_8.name());
        Properties smtp = sender.getJavaMailProperties();
        smtp.setProperty("mail.smtp.auth", String.valueOf(p.username() != null));
        smtp.setProperty("mail.smtp.starttls.enable", String.valueOf(p.security() == Security.STARTTLS));
        // Required, not only offered: someone in the middle could otherwise hide the offer and read the mail.
        smtp.setProperty("mail.smtp.starttls.required", String.valueOf(p.security() == Security.STARTTLS));
        smtp.setProperty("mail.smtp.ssl.enable", String.valueOf(p.security() == Security.TLS));
        smtp.setProperty("mail.smtp.ssl.checkserveridentity", "true");
        smtp.setProperty("mail.smtp.connectiontimeout", CONNECT_TIMEOUT_MS);
        smtp.setProperty("mail.smtp.timeout", IO_TIMEOUT_MS);
        smtp.setProperty("mail.smtp.writetimeout", IO_TIMEOUT_MS);
        return sender;
    }

    private static void requireSender(String from) {
        try {
            if (from != null) {
                new InternetAddress(from, true);
                return;
            }
        } catch (AddressException e) {
            throw new IllegalStateException("OJ_MAIL_FROM is not an email address", e);
        }
        throw new IllegalStateException("OJ_MAIL_HOST is set, so OJ_MAIL_FROM must be set too");
    }
}
