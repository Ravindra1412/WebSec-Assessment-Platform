package com.websec.platform.dto;

import com.websec.platform.entity.FindingStatus;
import jakarta.validation.constraints.NotNull;

/**
 * Request payload for updating only a finding's triage/remediation status.
 */
public record FindingStatusUpdateRequest(
        @NotNull(message = "Finding status is required.")
        FindingStatus status
) {
}
