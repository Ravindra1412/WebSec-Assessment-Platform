package com.websec.platform.dto;

import com.websec.platform.entity.Assessment;
import com.websec.platform.entity.AssessmentMode;
import com.websec.platform.entity.AssessmentStatus;
import com.websec.platform.entity.AssessmentTool;
import com.websec.platform.entity.EnvironmentType;

import java.time.LocalDateTime;

/**
 * Response payload representing a persisted security assessment record.
 */
public record AssessmentResponse(
        Long id,
        String assessmentName,
        Long targetId,
        String targetName,
        String targetUrl,
        EnvironmentType targetEnvironment,
        AssessmentTool assessmentTool,
        AssessmentMode assessmentMode,
        AssessmentStatus status,
        String description,
        Boolean authorizationConfirmed,
        LocalDateTime createdAt,
        LocalDateTime updatedAt,
        LocalDateTime startedAt,
        LocalDateTime completedAt
) {
    public static AssessmentResponse fromEntity(Assessment assessment) {
        return new AssessmentResponse(
                assessment.getId(),
                assessment.getAssessmentName(),
                assessment.getTarget().getId(),
                assessment.getTarget().getTargetName(),
                assessment.getTarget().getTargetUrl(),
                assessment.getTarget().getEnvironmentType(),
                assessment.getAssessmentTool(),
                assessment.getAssessmentMode(),
                assessment.getStatus(),
                assessment.getDescription(),
                assessment.getAuthorizationConfirmed(),
                assessment.getCreatedAt(),
                assessment.getUpdatedAt(),
                assessment.getStartedAt(),
                assessment.getCompletedAt()
        );
    }
}
