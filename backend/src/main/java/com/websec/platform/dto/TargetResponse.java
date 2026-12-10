package com.websec.platform.dto;

import com.websec.platform.entity.EnvironmentType;
import com.websec.platform.entity.Target;

import java.time.LocalDateTime;

/**
 * Response payload representing a registered testing target.
 */
public record TargetResponse(
        Long id,
        String targetName,
        String targetUrl,
        EnvironmentType environmentType,
        Boolean authorizationConfirmed,
        String authorizationNotes,
        LocalDateTime createdAt,
        LocalDateTime updatedAt
) {
    public static TargetResponse fromEntity(Target target) {
        return new TargetResponse(
                target.getId(),
                target.getTargetName(),
                target.getTargetUrl(),
                target.getEnvironmentType(),
                target.getAuthorizationConfirmed(),
                target.getAuthorizationNotes(),
                target.getCreatedAt(),
                target.getUpdatedAt()
        );
    }
}
