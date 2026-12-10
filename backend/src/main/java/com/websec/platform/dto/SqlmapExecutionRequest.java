package com.websec.platform.dto;

import jakarta.validation.constraints.AssertTrue;
import jakarta.validation.constraints.NotNull;

/**
 * Launch request for a controlled Local Lab SQLmap execution requiring explicit authorization confirmation.
 */
public record SqlmapExecutionRequest(
        @NotNull(message = "Explicit authorization confirmation is required before running SQLmap.")
        @AssertTrue(message = "Explicit authorization confirmation is required before running SQLmap.")
        Boolean authorizationConfirmed
) {
}
