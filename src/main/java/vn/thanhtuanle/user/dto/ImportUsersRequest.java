package vn.thanhtuanle.user.dto;

import jakarta.validation.constraints.NotEmpty;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Size;

import java.util.List;

/** Accounts to create together, all or none. There is no role here: an imported account is always a plain USER. */
public record ImportUsersRequest(
        @NotEmpty(message = "There is no account to create")
        @Size(max = 100, message = "At most {max} accounts at once")
        List<@NotNull(message = "An account is empty") Row> users) {

    public record Row(String username, String name, String email, String password) {

        /** Without the password. */
        @Override
        public String toString() {
            return "Row[username=" + username + "]";
        }
    }
}
