package vn.thanhtuanle.audit;

import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;
import vn.thanhtuanle.common.constant.Routes;
import vn.thanhtuanle.oj.common.audit.AuditLog;
import vn.thanhtuanle.oj.common.audit.OjAuditController;

/** Turns on oj-common's admin audit log ({@code t_admin_audit}) and reads this service's part of it. */
@RestController
@RequestMapping(Routes.AUDIT)
public class AuditController extends OjAuditController {

    public AuditController(AuditLog auditLog) {
        super(auditLog);
    }
}
