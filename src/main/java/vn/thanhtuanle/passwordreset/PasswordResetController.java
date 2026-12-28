package vn.thanhtuanle.passwordreset;

import io.swagger.v3.oas.annotations.Operation;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.validation.Valid;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;
import lombok.RequiredArgsConstructor;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;
import vn.thanhtuanle.common.constant.Routes;
import vn.thanhtuanle.common.util.ClientMeta;
import vn.thanhtuanle.oj.common.web.payload.ApiResponse;

@RestController
@RequestMapping(Routes.AUTH + "/password-reset")
@RequiredArgsConstructor
public class PasswordResetController {

    private final PasswordResetService passwordResetService;

    record ResetRequest(
            @NotBlank(message = "Email is required")
            @Size(max = 254, message = "Email must be at most {max} characters")
            String email) {
    }

    record ConfirmRequest(
            @NotBlank(message = "The reset link is incomplete")
            @Size(max = 128, message = "The reset link is not valid")
            String token,
            @NotBlank(message = "A new password is required")
            String newPassword) {

        /** Without the secrets. */
        @Override
        public String toString() {
            return "ConfirmRequest[]";
        }
    }

    @Operation(summary = "Mail a password reset link; the answer is the same whether or not the address has an account")
    @PostMapping
    public ApiResponse<Void> request(@Valid @RequestBody ResetRequest request, HttpServletRequest httpRequest) {
        passwordResetService.request(request.email(), ClientMeta.from(httpRequest).ip());
        return ApiResponse.success();
    }

    @Operation(summary = "Set a new password with the token of a reset link; ends every session of the account")
    @PostMapping("/confirm")
    public ApiResponse<Void> confirm(@Valid @RequestBody ConfirmRequest request) {
        passwordResetService.confirm(request.token(), request.newPassword());
        return ApiResponse.success();
    }
}
