package com.websec.platform.dto;

import java.time.Instant;

/**
 * Response payload returned by the backend health check endpoint.
 */
public record HealthResponse(
        String status,
        String application,
        String message,
        Instant timestamp
) {
}
