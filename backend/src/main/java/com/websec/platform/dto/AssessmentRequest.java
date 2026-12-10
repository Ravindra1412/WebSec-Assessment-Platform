package com.websec.platform.dto;

import com.websec.platform.entity.AssessmentMode;
import com.websec.platform.entity.AssessmentTool;
import jakarta.validation.constraints.AssertTrue;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Positive;
import jakarta.validation.constraints.Size;

/**
 * Request payload for creating a new assessment record.
 * Status is intentionally excluded because new assessments always start as PENDING.
 */
public record AssessmentRequest(
        @NotBlank(message = "Assessment name is required.")
        @Size(max = 150, message = "Assessment name must not exceed 150 characters.")
        String assessmentName,

        @NotNull(message = "Target ID is required.")
        @Positive(message = "Target ID must be a positive number.")
        Long targetId,

        @NotNull(message = "Assessment tool is required (Nmap, Burp Suite, OpenVAS, SQLmap, or Wireshark).")
        AssessmentTool assessmentTool,

        @NotNull(message = "Assessment mode is required (Direct Execution or Report Import).")
        AssessmentMode assessmentMode,

        @Size(max = 1000, message = "Description must not exceed 1000 characters.")
        String description,

        @NotNull(message = "Authorization confirmation is required.")
        @AssertTrue(message = "Explicit authorization confirmation is required before creating an assessment.")
        Boolean authorizationConfirmed
) {
}
