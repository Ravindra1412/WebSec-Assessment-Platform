package com.websec.platform.dto;

import com.websec.platform.entity.FindingSeverity;
import com.websec.platform.entity.FindingStatus;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Pattern;
import jakarta.validation.constraints.Positive;
import jakarta.validation.constraints.Size;

/**
 * Request payload for creating a manual vulnerability finding.
 */
public record FindingRequest(
        @NotNull(message = "Assessment ID is required.")
        @Positive(message = "Assessment ID must be a positive number.")
        Long assessmentId,

        @Positive(message = "Report ID must be a positive number.")
        Long reportId,

        @NotBlank(message = "Finding title is required.")
        @Size(max = 255, message = "Title must not exceed 255 characters.")
        String title,

        @NotNull(message = "Severity is required (Critical, High, Medium, Low, or Informational).")
        FindingSeverity severity,

        @NotBlank(message = "Description is required.")
        @Size(max = 4000, message = "Description must not exceed 4000 characters.")
        String description,

        @Size(max = 120, message = "Category must not exceed 120 characters.")
        String category,

        @Size(max = 500, message = "Affected asset must not exceed 500 characters.")
        String affectedAsset,

        @Size(max = 4000, message = "Evidence must not exceed 4000 characters.")
        String evidence,

        @Size(max = 2000, message = "Recommendation must not exceed 2000 characters.")
        String recommendation,

        @Pattern(
                regexp = "^$|^(?i)CVE-\\d{4}-\\d{4,}$",
                message = "CVE ID must follow standard format such as CVE-2024-1234."
        )
        @Size(max = 50, message = "CVE ID must not exceed 50 characters.")
        String cveId,

        FindingStatus status
) {
}
