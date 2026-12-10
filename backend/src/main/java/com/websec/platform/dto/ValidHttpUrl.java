package com.websec.platform.dto;

import jakarta.validation.Constraint;
import jakarta.validation.Payload;

import java.lang.annotation.Documented;
import java.lang.annotation.ElementType;
import java.lang.annotation.Retention;
import java.lang.annotation.RetentionPolicy;
import java.lang.annotation.Target;

/**
 * Validates that a string is a syntactically valid HTTP or HTTPS URL with a host.
 * Validation is purely local and never connects to the target URL.
 */
@Documented
@Constraint(validatedBy = HttpUrlValidator.class)
@Target({ElementType.FIELD, ElementType.RECORD_COMPONENT, ElementType.PARAMETER})
@Retention(RetentionPolicy.RUNTIME)
public @interface ValidHttpUrl {

    String message() default "Target URL must be a valid HTTP or HTTPS URL (for example, http://localhost:3000).";

    Class<?>[] groups() default {};

    Class<? extends Payload>[] payload() default {};
}
