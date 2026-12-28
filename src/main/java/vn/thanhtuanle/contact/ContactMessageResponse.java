package vn.thanhtuanle.contact;

import java.time.LocalDateTime;
import java.util.UUID;

public record ContactMessageResponse(UUID id, String message, String replyTo, String username, String ip,
                                     boolean handled, LocalDateTime createdAt) {

    static ContactMessageResponse of(ContactMessage m) {
        return new ContactMessageResponse(m.getId(), m.getMessage(), m.getReplyTo(), m.getUsername(), m.getIp(),
                m.isHandled(), m.getCreatedAt());
    }
}
