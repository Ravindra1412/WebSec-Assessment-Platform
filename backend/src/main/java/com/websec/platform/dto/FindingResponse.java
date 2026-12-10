package com.websec.platform.dto;

import com.websec.platform.entity.AssessmentTool;
import com.websec.platform.entity.Finding;
import com.websec.platform.entity.FindingSeverity;
import com.websec.platform.entity.FindingSourceType;
import com.websec.platform.entity.FindingStatus;

import java.time.LocalDateTime;

/**
 * Public response DTO for a persisted vulnerability finding.
 */
public record FindingResponse(
        Long id,
        Long assessmentId,
        String assessmentName,
        AssessmentTool assessmentTool,
        Long reportId,
        String reportFilename,
        String title,
        String description,
        FindingSeverity severity,
        String category,
        String affectedAsset,
        String evidence,
        String recommendation,
        String cveId,
        FindingSourceType sourceType,
        String externalFindingId,
        String fingerprint,
        FindingStatus status,
        LocalDateTime createdAt,
        LocalDateTime updatedAt
) {
    public static FindingResponse fromEntity(Finding finding) {
        return new FindingResponse(
                finding.getId(),
                finding.getAssessment().getId(),
                finding.getAssessment().getAssessmentName(),
                finding.getAssessment().getAssessmentTool(),
                finding.getReport() != null ? finding.getReport().getId() : null,
                finding.getReport() != null ? finding.getReport().getOriginalFilename() : null,
                finding.getTitle(),
                finding.getDescription(),
                finding.getSeverity(),
                finding.getCategory(),
                finding.getAffectedAsset(),
                finding.getEvidence(),
                finding.getRecommendation(),
                finding.getCveId(),
                finding.getSourceType(),
                finding.getExternalFindingId(),
                finding.getFingerprint(),
                finding.getStatus(),
                finding.getCreatedAt(),
                finding.getUpdatedAt()
        );
    }
}
