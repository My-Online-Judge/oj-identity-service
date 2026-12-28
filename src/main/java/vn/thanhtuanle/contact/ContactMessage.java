package vn.thanhtuanle.contact;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Table;
import lombok.AllArgsConstructor;
import lombok.EqualsAndHashCode;
import lombok.Getter;
import lombok.NoArgsConstructor;
import lombok.Setter;
import lombok.experimental.SuperBuilder;
import vn.thanhtuanle.entity.BaseEntity;

/** What a visitor wrote to the admins. Plain text from anyone: whoever shows it must escape it. */
@Entity
@Table(name = "t_contact_messages")
@Getter
@Setter
@NoArgsConstructor
@AllArgsConstructor
@SuperBuilder
@EqualsAndHashCode(callSuper = true)
public class ContactMessage extends BaseEntity {

    static final int MESSAGE_MAX = 2000;
    static final int REPLY_TO_MAX = 254;

    @Column(nullable = false, length = MESSAGE_MAX)
    private String message;

    @Column(name = "reply_to", nullable = false, length = REPLY_TO_MAX)
    private String replyTo;

    /** Who was signed in while writing; null for a visitor. */
    @Column(length = 64)
    private String username;

    @Column(length = 45)
    private String ip;

    @Column(nullable = false)
    private boolean handled;
}
