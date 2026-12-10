package com.websec.platform.dto;

import com.websec.platform.entity.AssessmentExecution;
import com.websec.platform.entity.AssessmentStatus;
import com.websec.platform.entity.AssessmentTool;

import java.time.LocalDateTime;

/**
 * Safe public representation of a SQLmap execution status and history record.
 */
public record SqlmapExecutionResponse(
        Long id,
        Long assessmentId,
        AssessmentTool tool,
        AssessmentStatus status,
        String targetHost,
        String scanProfile,
        LocalDateTime startedAt,
        LocalDateTime completedAt,
        Integer exitCode,
        String summaryMessage,
        Long generatedReportId,
        String generatedReportFilename,
        Integer extractedFindingCount,
        LocalDateTime createdAt,
        LocalDateTime updatedAt
) {
    public static SqlmapExecutionResponse fromEntity(AssessmentExecution execution) {
        return new SqlmapExecutionResponse(
                execution.getId(),
                execution.getAssessment().getId(),
                execution.getTool(),
                execution.getStatus(),
                execution.getTargetHost(),
                execution.getScanProfile(),
                execution.getStartedAt(),
                execution.getCompletedAt(),
                execution.getExitCode(),
                execution.getSummaryMessage(),
                execution.getGeneratedReport() != null ? execution.getGeneratedReport().getId() : null,
                execution.getGeneratedReport() != null ? execution.getGeneratedReport().getOriginalFilename() : null,
                execution.getExtractedFindingCount(),
                execution.getCreatedAt(),
                execution.getUpdatedAt()
        );
    }
}
