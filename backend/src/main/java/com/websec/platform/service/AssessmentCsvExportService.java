package com.websec.platform.service;

import com.websec.platform.dto.AssessmentSummaryResponse;
import com.websec.platform.dto.AssessmentSummaryResponse.AssessmentInfo;
import com.websec.platform.dto.AssessmentSummaryResponse.FindingStatistics;
import com.websec.platform.dto.AssessmentSummaryResponse.FindingSummaryItem;
import com.websec.platform.dto.AssessmentSummaryResponse.TargetSummary;
import com.websec.platform.dto.AssessmentSummaryResponse.UploadedReportSummary;
import org.springframework.stereotype.Service;

import java.nio.charset.StandardCharsets;
import java.time.LocalDateTime;
import java.time.format.DateTimeFormatter;
import java.util.List;

/**
 * Generates RFC 4180 compliant UTF-8 CSV exports for both assessment findings
 * and consolidated assessment summaries with spreadsheet formula-injection neutralization.
 */
@Service
public class AssessmentCsvExportService {

    private static final DateTimeFormatter ISO_DATE_TIME = DateTimeFormatter.ISO_LOCAL_DATE_TIME;

    private static final String CSV_HEADER = String.join(",",
            "Finding ID",
            "Title",
            "Severity",
            "Status",
            "Category",
            "Description",
            "Evidence",
            "Remediation",
            "Source Type",
            "Report ID",
            "Created At"
    );

    private static final String SUMMARY_HEADER = "Section,Metric / Field,Value";
    private static final String ARTIFACT_HEADER = String.join(",",
            "Report ID",
            "Filename",
            "File Type",
            "File Size (Bytes)",
            "Parsing Status",
            "Extracted Finding Count"
    );

    public byte[] exportFindingsCsv(AssessmentSummaryResponse summary) {
        StringBuilder csv = new StringBuilder();
        csv.append(CSV_HEADER).append("\r\n");

        List<FindingSummaryItem> findings = summary.findings();
        for (FindingSummaryItem item : findings) {
            csv.append(formatRow(item)).append("\r\n");
        }

        return csv.toString().getBytes(StandardCharsets.UTF_8);
    }

    /**
     * Generates a consolidated Assessment Summary CSV including target/assessment metadata,
     * timestamps, severity/status statistics, and evidence artifact details even when
     * an assessment has zero vulnerability findings.
     */
    public byte[] exportSummaryCsv(AssessmentSummaryResponse summary) {
        AssessmentInfo assessment = summary.assessment();
        TargetSummary target = summary.target();
        FindingStatistics stats = summary.statistics();
        List<UploadedReportSummary> artifacts = summary.uploadedReports() != null
                ? summary.uploadedReports()
                : List.of();

        StringBuilder csv = new StringBuilder();
        csv.append(SUMMARY_HEADER).append("\r\n");

        appendSummaryRow(csv, "Assessment", "Assessment ID",
                assessment.id() != null ? assessment.id().toString() : "");
        appendSummaryRow(csv, "Assessment", "Assessment Name", assessment.assessmentName());
        appendSummaryRow(csv, "Target", "Target Name", target.targetName());
        appendSummaryRow(csv, "Target", "Target URL", target.targetUrl());
        appendSummaryRow(csv, "Target", "Environment",
                target.environmentType() != null ? target.environmentType().getDisplayName() : "");
        appendSummaryRow(csv, "Assessment", "Security Tool",
                assessment.assessmentTool() != null ? assessment.assessmentTool().getDisplayName() : "");
        appendSummaryRow(csv, "Assessment", "Assessment Mode",
                assessment.assessmentMode() != null ? assessment.assessmentMode().getDisplayName() : "");
        appendSummaryRow(csv, "Assessment", "Assessment Status",
                assessment.status() != null ? assessment.status().getDisplayName() : "");
        appendSummaryRow(csv, "Authorization", "Authorization Declaration",
                (Boolean.TRUE.equals(target.authorizationConfirmed()) ? "Confirmed" : "Unconfirmed")
                        + " (" + nonNull(target.authorizationDeclarationNote()) + ")");
        appendSummaryRow(csv, "Timestamps", "Created At", formatTimestamp(assessment.createdAt()));
        appendSummaryRow(csv, "Timestamps", "Started At", formatTimestamp(assessment.startedAt()));
        appendSummaryRow(csv, "Timestamps", "Completed At", formatTimestamp(assessment.completedAt()));

        appendSummaryRow(csv, "Finding Statistics", "Total Findings", String.valueOf(stats.totalFindings()));
        appendSummaryRow(csv, "Finding Statistics", "Critical", String.valueOf(stats.criticalCount()));
        appendSummaryRow(csv, "Finding Statistics", "High", String.valueOf(stats.highCount()));
        appendSummaryRow(csv, "Finding Statistics", "Medium", String.valueOf(stats.mediumCount()));
        appendSummaryRow(csv, "Finding Statistics", "Low", String.valueOf(stats.lowCount()));
        appendSummaryRow(csv, "Finding Statistics", "Informational", String.valueOf(stats.informationalCount()));
        appendSummaryRow(csv, "Finding Statistics", "Open", String.valueOf(stats.openCount()));
        appendSummaryRow(csv, "Finding Statistics", "In Progress", String.valueOf(stats.inProgressCount()));
        appendSummaryRow(csv, "Finding Statistics", "Resolved", String.valueOf(stats.resolvedCount()));
        appendSummaryRow(csv, "Finding Statistics", "False Positive", String.valueOf(stats.falsePositiveCount()));

        csv.append("\r\n");
        csv.append(ARTIFACT_HEADER).append("\r\n");

        if (artifacts.isEmpty()) {
            csv.append(String.join(",",
                    escapeCsvCell("None"),
                    escapeCsvCell("No evidence artifacts recorded"),
                    escapeCsvCell(""),
                    escapeCsvCell("0"),
                    escapeCsvCell("Not Applicable"),
                    escapeCsvCell("0")
            )).append("\r\n");
        } else {
            for (UploadedReportSummary artifact : artifacts) {
                csv.append(formatArtifactRow(artifact)).append("\r\n");
            }
        }

        return csv.toString().getBytes(StandardCharsets.UTF_8);
    }

    private void appendSummaryRow(StringBuilder csv, String section, String field, String value) {
        csv.append(escapeCsvCell(section))
                .append(",")
                .append(escapeCsvCell(field))
                .append(",")
                .append(escapeCsvCell(value))
                .append("\r\n");
    }

    private String formatArtifactRow(UploadedReportSummary artifact) {
        return String.join(",",
                escapeCsvCell(artifact.id() != null ? artifact.id().toString() : ""),
                escapeCsvCell(artifact.originalFilename()),
                escapeCsvCell(artifact.fileExtension()),
                escapeCsvCell(artifact.fileSize() != null ? artifact.fileSize().toString() : "0"),
                escapeCsvCell(artifact.parsingStatus() != null ? artifact.parsingStatus().getDisplayName() : ""),
                escapeCsvCell(artifact.extractedFindingCount() != null
                        ? artifact.extractedFindingCount().toString()
                        : "0")
        );
    }

    private String formatTimestamp(LocalDateTime timestamp) {
        return timestamp != null ? timestamp.format(ISO_DATE_TIME) : "";
    }

    private String nonNull(String text) {
        return text != null ? text : "";
    }

    private String formatRow(FindingSummaryItem item) {
        return String.join(",",
                escapeCsvCell(item.id() != null ? item.id().toString() : ""),
                escapeCsvCell(item.title()),
                escapeCsvCell(item.severity() != null ? item.severity().getDisplayName() : ""),
                escapeCsvCell(item.status() != null ? item.status().getDisplayName() : ""),
                escapeCsvCell(item.category()),
                escapeCsvCell(item.description()),
                escapeCsvCell(item.evidence()),
                escapeCsvCell(item.recommendation()),
                escapeCsvCell(item.sourceType() != null ? item.sourceType().getDisplayName() : ""),
                escapeCsvCell(item.reportId() != null ? item.reportId().toString() : ""),
                escapeCsvCell(item.createdAt() != null ? item.createdAt().format(ISO_DATE_TIME) : "")
        );
    }

    /**
     * Neutralizes spreadsheet formula injection (leading =, +, -, @, tab, CR/LF)
     * and applies RFC 4180 quoting/escaping.
     */
    public String escapeCsvCell(String rawValue) {
        if (rawValue == null) {
            return "";
        }

        String sanitized = neutralizeFormulaPrefix(rawValue);
        boolean needsQuoting = sanitized.contains(",")
                || sanitized.contains("\"")
                || sanitized.contains("\n")
                || sanitized.contains("\r")
                || sanitized.startsWith("'");

        if (!needsQuoting) {
            return sanitized;
        }

        return "\"" + sanitized.replace("\"", "\"\"") + "\"";
    }

    private String neutralizeFormulaPrefix(String value) {
        if (value.isEmpty()) {
            return value;
        }

        char first = value.charAt(0);
        if (isDangerousStartChar(first)) {
            return "'" + value;
        }

        String trimmed = value.trim();
        if (!trimmed.isEmpty() && isDangerousStartChar(trimmed.charAt(0))) {
            return "'" + value;
        }

        return value;
    }

    private boolean isDangerousStartChar(char ch) {
        return ch == '=' || ch == '+' || ch == '-' || ch == '@' || ch == '\t' || ch == '\r' || ch == '\n';
    }
}
