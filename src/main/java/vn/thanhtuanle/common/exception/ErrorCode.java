package vn.thanhtuanle.common.exception;

import lombok.Getter;
import vn.thanhtuanle.oj.common.web.error.ErrorCodeSpec;
import org.springframework.http.HttpStatus;

@Getter
public enum ErrorCode implements ErrorCodeSpec {
    USER_NOT_EXISTED("Invalid credentials", HttpStatus.UNAUTHORIZED),
    USER_EXISTED("User existed", HttpStatus.BAD_REQUEST),
    ACCESS_DENIED("Access denied", HttpStatus.FORBIDDEN),
    USER_BLOCKED("User is blocked", HttpStatus.FORBIDDEN),
    INVALID_CREDENTIALS("Invalid credentials", HttpStatus.UNAUTHORIZED),
    REFRESH_TOKEN_REUSED("Refresh token was already used; every session has been signed out", HttpStatus.UNAUTHORIZED),
    GOOGLE_EMAIL_UNVERIFIED("Google account email is not verified", HttpStatus.FORBIDDEN),
    GOOGLE_ACCOUNT_MISMATCH("This email is linked to a different Google account", HttpStatus.FORBIDDEN),
    GOOGLE_ID_TOKEN_INVALID("Google sign-in could not be verified", HttpStatus.UNAUTHORIZED),
    GOOGLE_LINK_NOT_ALLOWED("This email can't be linked to Google automatically; sign in with your password", HttpStatus.FORBIDDEN),
    CURRENT_PASSWORD_INCORRECT("Current password is incorrect", HttpStatus.BAD_REQUEST),
    ROLE_NOT_EXISTED("Role not found", HttpStatus.NOT_FOUND),
    PERMISSION_NOT_EXISTED("One or more permissions do not exist", HttpStatus.BAD_REQUEST),
    ROLE_IMMUTABLE("This role's permissions cannot be modified", HttpStatus.CONFLICT),
    ROLE_EXISTED("Role name already exists", HttpStatus.CONFLICT),
    ROLE_PROTECTED("This system role cannot be deleted", HttpStatus.CONFLICT),
    ROLE_IN_USE("This role is still assigned to one or more users", HttpStatus.CONFLICT),
    ROLE_NAME_INVALID("Role name must be uppercase letters, digits, or underscore and start with a letter", HttpStatus.BAD_REQUEST),
    USER_NOT_FOUND("User not found", HttpStatus.NOT_FOUND),
    USERNAME_EXISTED("Username already exists", HttpStatus.CONFLICT),
    EMAIL_EXISTED("Email already exists", HttpStatus.CONFLICT),
    GOOGLE_ACCOUNT_EXISTED("This Google account is already linked to another account", HttpStatus.CONFLICT),
    USER_PROTECTED("This is a protected system account and cannot be modified", HttpStatus.CONFLICT),
    ROLE_NOT_ASSIGNABLE("This role cannot be assigned to a user", HttpStatus.CONFLICT),
    USER_SELF_MODIFY("You cannot change your own roles, status, or delete your own account", HttpStatus.CONFLICT),
    USERNAME_INVALID("Username must be 3-32 characters: letters, digits, or underscore", HttpStatus.BAD_REQUEST),
    PASSWORD_INVALID("Password must be at least 8 characters and include letters and digits", HttpStatus.BAD_REQUEST),
    PASSWORD_TOO_LONG("Password must be at most 72 bytes", HttpStatus.BAD_REQUEST),
    NAME_INVALID("Display name must be 1-100 characters", HttpStatus.BAD_REQUEST),
    PASSWORD_UNCHANGED("New password must differ from the current one", HttpStatus.BAD_REQUEST),
    EMAIL_INVALID("Email is not valid", HttpStatus.BAD_REQUEST),
    USER_STATUS_INVALID("Status must be ACTIVE or DISABLED", HttpStatus.BAD_REQUEST),
    RATE_LIMITED("Too many failed login attempts. Try again later", HttpStatus.TOO_MANY_REQUESTS),
    PASSWORD_CHANGE_RATE_LIMITED("Too many wrong current passwords. Try again later", HttpStatus.TOO_MANY_REQUESTS),
    ACCESS_BANNED("Access from this address or device is banned", HttpStatus.FORBIDDEN),
    BAN_EXISTED("This value is already banned", HttpStatus.CONFLICT),
    BAN_SELF("You cannot ban your own current IP or device", HttpStatus.CONFLICT),
    BAN_INVALID("Ban type must be IP or DEVICE and value must not be blank", HttpStatus.BAD_REQUEST),
    BAN_NOT_FOUND("Ban not found", HttpStatus.NOT_FOUND),
    CONTACT_RATE_LIMITED("Too many messages from this address. Try again later", HttpStatus.TOO_MANY_REQUESTS),
    CONTACT_UNAVAILABLE("Messages can't be sent right now. Try again later", HttpStatus.SERVICE_UNAVAILABLE),
    CONTACT_NOT_FOUND("Message not found", HttpStatus.NOT_FOUND),
    PASSWORD_RESET_RATE_LIMITED("Too many reset requests. Try again later", HttpStatus.TOO_MANY_REQUESTS),
    PASSWORD_RESET_UNAVAILABLE("Password reset by email is not available. Contact an admin", HttpStatus.SERVICE_UNAVAILABLE),
    PASSWORD_RESET_INVALID("This reset link has expired or was already used. Ask for a new one", HttpStatus.BAD_REQUEST),
    USERS_IMPORT_INVALID("Some rows are not valid, so no account was created", HttpStatus.BAD_REQUEST),
    ACCOUNT_BUSY("This account is busy. Try again in a moment", HttpStatus.SERVICE_UNAVAILABLE),
    UNCATEGORIZED_EXCEPTION("Uncategorized error", HttpStatus.INTERNAL_SERVER_ERROR);

    private final String message;
    private final HttpStatus statusCode;

    ErrorCode(String message, HttpStatus statusCode) {
        this.message = message;
        this.statusCode = statusCode;
    }
}
