package vn.thanhtuanle.contact;

import io.swagger.v3.oas.annotations.Operation;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.validation.Valid;
import lombok.RequiredArgsConstructor;
import org.springframework.http.HttpStatus;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.ResponseStatus;
import org.springframework.web.bind.annotation.RestController;
import vn.thanhtuanle.common.constant.Routes;
import vn.thanhtuanle.common.util.ClientMeta;
import vn.thanhtuanle.oj.common.web.payload.ApiResponse;

import java.util.List;
import java.util.UUID;

/** Most messages ask for a ban to be lifted, so the ban permissions cover reading and settling them. */
@RestController
@RequiredArgsConstructor
public class ContactController {

    private final ContactService contactService;

    @Operation(summary = "Write to the admins (anyone; the gateway lets a banned client through to this one endpoint)")
    @PostMapping(Routes.CONTACT)
    @ResponseStatus(HttpStatus.CREATED)
    public ApiResponse<Void> send(@Valid @RequestBody ContactRequest request, HttpServletRequest httpRequest) {
        contactService.send(request, ClientMeta.from(httpRequest).ip());
        return ApiResponse.created(null);
    }

    @GetMapping(Routes.SECURITY + "/contacts")
    @PreAuthorize("hasAuthority('ban:read')")
    public ApiResponse<List<ContactMessageResponse>> list(@RequestParam(defaultValue = "0") int page,
                                                          @RequestParam(defaultValue = "20") int size) {
        return ApiResponse.success(contactService.list(page, size));
    }

    @PutMapping(Routes.SECURITY + "/contacts/{id}/handled")
    @PreAuthorize("hasAuthority('ban:delete')")
    public ApiResponse<Void> markHandled(@PathVariable UUID id) {
        contactService.markHandled(id);
        return ApiResponse.success();
    }
}
