package vn.thanhtuanle.user;

import lombok.Getter;

import java.util.Map;

/** Some rows of an import are wrong, so nothing was created. {@code errors}: the row's number, from 1, to its reason. */
@Getter
public class ImportRejectedException extends RuntimeException {

    private final transient Map<String, String> errors;

    public ImportRejectedException(Map<String, String> errors) {
        super(errors.size() + " row(s) refused");
        this.errors = errors;
    }
}
