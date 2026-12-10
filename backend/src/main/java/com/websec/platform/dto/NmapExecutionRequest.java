package com.websec.platform.dto;

import jakarta.validation.constraints.AssertTrue;
import jakarta.validation.constraints.NotNull;

/**
 * Request payload to initiate a controlled Nmap execution.
 * Deliberately rejects custom flags, paths, or target overrides.
 */
public record NmapExecutionRequest(
        @NotNull(message = "Authorization confirmation is required.")
        @AssertTrue(message = "Explicit execution-time authorization confirmation is required before running Nmap.")
        Boolean authorizationConfirmed
) {
}
