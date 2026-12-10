package com.websec.platform.dto;

import com.websec.platform.entity.EnvironmentType;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Size;

/**
 * Request payload for registering or updating an authorized web application target.
 */
public record TargetRequest(
        @NotBlank(message = "Target name is required.")
        @Size(max = 150, message = "Target name must not exceed 150 characters.")
        String targetName,

        @NotBlank(message = "Target URL is required.")
        @Size(max = 500, message = "Target URL must not exceed 500 characters.")
        @ValidHttpUrl
        String targetUrl,

        @NotNull(message = "Environment type is required (Local Lab, Staging, or Production).")
        EnvironmentType environmentType,

        @NotNull(message = "Authorization confirmation is required.")
        Boolean authorizationConfirmed,

        @Size(max = 1000, message = "Authorization notes must not exceed 1000 characters.")
        String authorizationNotes
) {
}
