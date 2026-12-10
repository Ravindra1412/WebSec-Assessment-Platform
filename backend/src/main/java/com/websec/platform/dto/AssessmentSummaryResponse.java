package com.websec.platform.dto;

import com.websec.platform.entity.AssessmentMode;
import com.websec.platform.entity.AssessmentStatus;
import com.websec.platform.entity.AssessmentTool;
import com.websec.platform.entity.EnvironmentType;
import com.websec.platform.entity.FindingSeverity;
import com.websec.platform.entity.FindingSourceType;
import com.websec.platform.entity.FindingStatus;
import com.websec.platform.entity.ReportParsingStatus;

import java.time.LocalDateTime;
import java.util.List;

/**
 * Consolidated assessment report summary DTO assembled from existing database records.
 */
public record AssessmentSummaryResponse(
        LocalDateTime generatedAt,
        String disclaimer,
        TargetSummary target,
        AssessmentInfo assessment,
        List<UploadedReportSummary> uploadedReports,
        FindingStatistics statistics,
        List<FindingSummaryItem> findings
) {

    public record TargetSummary(
            Long id,
            String targetName,
            String targetUrl,
            EnvironmentType environmentType,
            Boolean authorizationConfirmed,
            String authorizationDeclarationNote
    ) {
    }

    public record AssessmentInfo(
            Long id,
            String assessmentName,
            AssessmentTool assessmentTool,
            AssessmentMode assessmentMode,
            AssessmentStatus status,
            String description,
            LocalDateTime createdAt,
            LocalDateTime updatedAt,
            LocalDateTime startedAt,
            LocalDateTime completedAt
    ) {
    }

    public record UploadedReportSummary(
            Long id,
            String originalFilename,
            String fileExtension,
            String contentType,
            Long fileSize,
            LocalDateTime uploadedAt,
            ReportParsingStatus parsingStatus,
            String parsingMessage,
            Integer extractedFindingCount
    ) {
    }

    public record FindingStatistics(
            long totalFindings,
            long criticalCount,
            long highCount,
            long mediumCount,
            long lowCount,
            long informationalCount,
            long openCount,
            long inProgressCount,
            long resolvedCount,
            long falsePositiveCount,
            long confirmedCount,
            long fixedCount,
            long acceptedRiskCount
    ) {
    }

    public record FindingSummaryItem(
            Long id,
            String title,
            FindingSeverity severity,
            FindingStatus status,
            String category,
            String affectedAsset,
            String description,
            String evidence,
            String recommendation,
            String cveId,
            FindingSourceType sourceType,
            Long reportId,
            String reportFilename,
            LocalDateTime createdAt
    ) {
    }
}
