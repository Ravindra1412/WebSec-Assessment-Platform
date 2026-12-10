package com.websec.platform.dto;

import com.websec.platform.entity.AssessmentTool;
import com.websec.platform.entity.Report;
import com.websec.platform.entity.ReportParsingStatus;

import java.time.LocalDateTime;

/**
 * Public metadata DTO for an uploaded report.
 * Deliberately excludes internal storage keys, UUID filenames, and filesystem paths.
 */
public record ReportResponse(
        Long id,
        Long assessmentId,
        String originalFilename,
        AssessmentTool tool,
        String fileExtension,
        String contentType,
        Long fileSize,
        LocalDateTime uploadedAt,
        ReportParsingStatus parsingStatus,
        String parsingMessage,
        LocalDateTime parsedAt,
        Integer extractedFindingCount
) {
    public static ReportResponse fromEntity(Report report) {
        return new ReportResponse(
                report.getId(),
                report.getAssessment().getId(),
                report.getOriginalFilename(),
                report.getTool(),
                report.getFileExtension(),
                report.getContentType(),
                report.getFileSize(),
                report.getUploadedAt(),
                report.getParsingStatus() != null ? report.getParsingStatus() : ReportParsingStatus.NOT_APPLICABLE,
                report.getParsingMessage(),
                report.getParsedAt(),
                report.getExtractedFindingCount() != null ? report.getExtractedFindingCount() : 0
        );
    }
}
