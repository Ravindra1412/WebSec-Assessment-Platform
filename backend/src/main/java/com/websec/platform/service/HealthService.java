package com.websec.platform.service;

import com.websec.platform.dto.HealthResponse;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;

import java.time.Instant;

/**
 * Service responsible for reporting basic backend health status.
 */
@Service
public class HealthService {

    @Value("${spring.application.name:websec-platform}")
    private String applicationName;

    public HealthResponse getHealthStatus() {
        return new HealthResponse(
                "UP",
                applicationName,
                "Backend API is running.",
                Instant.now()
        );
    }
}
