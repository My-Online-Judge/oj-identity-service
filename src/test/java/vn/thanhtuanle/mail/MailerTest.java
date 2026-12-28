package vn.thanhtuanle.mail;

import org.junit.jupiter.api.Test;
import org.springframework.mail.MailException;
import vn.thanhtuanle.mail.MailProperties.Security;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStreamReader;
import java.io.PrintWriter;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/** Mail over plain sockets. TLS against a real server is walked by hand: this service trusts no test certificate. */
class MailerTest {

    private static final String FROM = "My OJ <oj@example.com>";

    /** Speaks just enough SMTP for one message, and keeps every line the client sent. */
    private static final class SmtpServer implements AutoCloseable {
        final List<String> lines = new CopyOnWriteArrayList<>();
        private final ServerSocket socket = new ServerSocket(0);
        private final boolean auth;

        SmtpServer(boolean auth) throws IOException {
            this.auth = auth;
            Thread thread = new Thread(this::serve);
            thread.setDaemon(true);
            thread.start();
        }

        int port() {
            return socket.getLocalPort();
        }

        private void serve() {
            try (Socket client = socket.accept();
                 BufferedReader in = new BufferedReader(
                         new InputStreamReader(client.getInputStream(), StandardCharsets.UTF_8));
                 PrintWriter out = new PrintWriter(client.getOutputStream(), true, StandardCharsets.UTF_8)) {
                out.print("220 test\r\n");
                out.flush();
                boolean data = false;
                for (String line = in.readLine(); line != null; line = in.readLine()) {
                    lines.add(line);
                    String answer = "250 ok";
                    if (data) {
                        data = !line.equals(".");
                        if (data) {
                            continue;
                        }
                    } else if (line.startsWith("EHLO")) {
                        answer = auth ? "250-test\r\n250 AUTH PLAIN" : "250 test";
                    } else if (line.startsWith("AUTH")) {
                        answer = "235 ok";
                    } else if (line.equals("DATA")) {
                        data = true;
                        answer = "354 go";
                    }
                    out.print(answer + "\r\n");
                    out.flush();
                }
            } catch (IOException e) {
                // The test closed the server.
            }
        }

        @Override
        public void close() throws IOException {
            socket.close();
        }
    }

    private static Mailer mailer(int port, Security security, String username, String password) {
        return new Mailer(new MailProperties("127.0.0.1", port, security, username, password, FROM));
    }

    @Test
    void sendsThroughAServerWithoutLoginOrTls() throws Exception {
        try (SmtpServer server = new SmtpServer(false)) {
            mailer(server.port(), Security.NONE, "", "").send("alice@example.com", "Hello", "The text");

            assertThat(server.lines).contains("MAIL FROM:<oj@example.com>", "RCPT TO:<alice@example.com>",
                    "Subject: Hello", "The text");
            assertThat(server.lines).noneMatch(l -> l.startsWith("AUTH"));
        }
    }

    @Test
    void logsInWhenAUsernameIsSet() throws Exception {
        try (SmtpServer server = new SmtpServer(true)) {
            mailer(server.port(), Security.NONE, "user", "pass").send("alice@example.com", "Hello", "The text");

            assertThat(server.lines).anyMatch(l -> l.startsWith("AUTH PLAIN"));
        }
    }

    @Test
    void sendsNothingWhenAServerDoesNotOfferTheTlsAskedFor() throws Exception {
        try (SmtpServer server = new SmtpServer(true)) {
            Mailer mailer = mailer(server.port(), Security.STARTTLS, "user", "pass");

            assertThatThrownBy(() -> mailer.send("alice@example.com", "Hello", "The text"))
                    .isInstanceOf(MailException.class);
            assertThat(server.lines).noneMatch(l -> l.startsWith("AUTH") || l.startsWith("MAIL"));
        }
    }

    @Test
    void isOffWithoutAHost() {
        assertThat(new Mailer(new MailProperties(" ", null, null, null, null, null)).isEnabled()).isFalse();
    }

    @Test
    void usesTheUsualPortOfTheSecurityMode() {
        assertThat(new MailProperties("h", null, null, null, null, FROM).port()).isEqualTo(587);
        assertThat(new MailProperties("h", null, Security.TLS, null, null, FROM).port()).isEqualTo(465);
        assertThat(new MailProperties("h", null, Security.NONE, null, null, FROM).port()).isEqualTo(25);
        assertThat(new MailProperties("h", 2525, Security.NONE, null, null, FROM).port()).isEqualTo(2525);
    }

    @Test
    void refusesToStartWithHalfAConfiguration() {
        assertThatThrownBy(() -> new Mailer(new MailProperties("h", null, null, null, null, "")))
                .isInstanceOf(IllegalStateException.class).hasMessageContaining("OJ_MAIL_FROM");
        assertThatThrownBy(() -> new Mailer(new MailProperties("h", null, null, null, null, "not an address")))
                .isInstanceOf(IllegalStateException.class).hasMessageContaining("OJ_MAIL_FROM");
        assertThatThrownBy(() -> new Mailer(new MailProperties("h", null, null, "user", "", FROM)))
                .isInstanceOf(IllegalStateException.class).hasMessageContaining("OJ_MAIL_PASSWORD");
    }

    @Test
    void neverPrintsThePassword() {
        assertThat(new MailProperties("h", null, null, "user", "s3cret", FROM).toString()).doesNotContain("s3cret");
    }
}
