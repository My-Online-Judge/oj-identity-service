package vn.thanhtuanle.mail;

import org.springframework.boot.context.properties.ConfigurationProperties;

/**
 * The SMTP server mail goes out through ({@code OJ_MAIL_HOST}, {@code OJ_MAIL_PORT}, ...). Without a host there is no
 * mail, and whatever needs it says so.
 *
 * @param port     by default the usual one of {@code security}
 * @param username empty for a server that asks for no login
 * @param from     {@code oj@example.com} or {@code My OJ <oj@example.com>}
 */
@ConfigurationProperties("oj.mail")
public record MailProperties(String host, Integer port, Security security, String username, String password,
                             String from) {

    /** How the connection is protected. */
    public enum Security {
        /** Plain text: only for a server on this machine or network (smtp4dev, a local relay). */
        NONE(25),
        /** Starts plain and must switch to TLS before anything is sent (Gmail, SES, Mailgun, Outlook on 587). */
        STARTTLS(587),
        /** TLS from the first byte (465). */
        TLS(465);

        private final int defaultPort;

        Security(int defaultPort) {
            this.defaultPort = defaultPort;
        }
    }

    public MailProperties {
        host = trimToNull(host);
        security = security == null ? Security.STARTTLS : security;
        port = port == null ? security.defaultPort : port;
        username = trimToNull(username);
        from = trimToNull(from);
    }

    private static String trimToNull(String value) {
        return value == null || value.isBlank() ? null : value.trim();
    }

    /** Without the password. */
    @Override
    public String toString() {
        return "MailProperties[host=" + host + ", port=" + port + ", security=" + security + ", from=" + from + "]";
    }
}
