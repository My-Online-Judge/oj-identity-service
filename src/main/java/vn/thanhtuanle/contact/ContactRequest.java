package vn.thanhtuanle.contact;

import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Pattern;
import jakarta.validation.constraints.Size;

/**
 * Postgres cannot store a NUL, so one is refused here instead of failing the insert.
 *
 * @param replyTo an email address, or any other way to answer the sender
 */
public record ContactRequest(
        @NotBlank(message = "Message is required")
        @Size(max = ContactMessage.MESSAGE_MAX, message = "Message must be at most {max} characters")
        @Pattern(regexp = NO_NUL, message = "Message contains an invalid character")
        String message,
        @NotBlank(message = "A way to reply is required")
        @Size(max = ContactMessage.REPLY_TO_MAX, message = "The reply address must be at most {max} characters")
        @Pattern(regexp = NO_NUL, message = "The reply address contains an invalid character")
        String replyTo) {

    private static final String NO_NUL = "[^\\x00]*";
}
