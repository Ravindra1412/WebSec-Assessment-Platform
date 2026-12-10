package com.websec.platform.dto;

import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;

/**
 * Request payload for updating permitted assessment metadata (name and description only).
 */
public record AssessmentUpdateRequest(
        @NotBlank(message = "Assessment name is required.")
        @Size(max = 150, message = "Assessment name must not exceed 150 characters.")
        String assessmentName,

        @Size(max = 1000, message = "Description must not exceed 1000 characters.")
        String description
) {
}
