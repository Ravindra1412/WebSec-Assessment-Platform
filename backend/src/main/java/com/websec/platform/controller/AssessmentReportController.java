package com.websec.platform.controller;

import com.websec.platform.dto.AssessmentSummaryResponse;
import com.websec.platform.service.AssessmentCsvExportService;
import com.websec.platform.service.AssessmentPdfExportService;
import com.websec.platform.service.AssessmentReportService;
import org.springframework.http.ContentDisposition;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.nio.charset.StandardCharsets;

/**
 * Read-only REST endpoints for consolidated assessment summaries and PDF/CSV report exports.
 */
@RestController
@RequestMapping("/api/assessments")
public class AssessmentReportController {

    private final AssessmentReportService reportService;
    private final AssessmentPdfExportService pdfExportService;
    private final AssessmentCsvExportService csvExportService;

    public AssessmentReportController(
            AssessmentReportService reportService,
            AssessmentPdfExportService pdfExportService,
            AssessmentCsvExportService csvExportService
    ) {
        this.reportService = reportService;
        this.pdfExportService = pdfExportService;
        this.csvExportService = csvExportService;
    }

    @GetMapping("/{assessmentId}/summary")
    public ResponseEntity<AssessmentSummaryResponse> getAssessmentSummary(@PathVariable Long assessmentId) {
        return ResponseEntity.ok(reportService.buildSummary(assessmentId));
    }

    @GetMapping("/{assessmentId}/export/pdf")
    public ResponseEntity<byte[]> exportAssessmentPdf(@PathVariable Long assessmentId) {
        AssessmentSummaryResponse summary = reportService.buildSummary(assessmentId);
        byte[] pdfBytes = pdfExportService.exportPdf(summary);

        String filename = "websec-assessment-" + assessmentId + "-report.pdf";
        ContentDisposition disposition = ContentDisposition.attachment()
                .filename(filename, StandardCharsets.UTF_8)
                .build();

        return ResponseEntity.ok()
                .header(HttpHeaders.CONTENT_DISPOSITION, disposition.toString())
                .header("X-Content-Type-Options", "nosniff")
                .contentType(MediaType.APPLICATION_PDF)
                .contentLength(pdfBytes.length)
                .body(pdfBytes);
    }

    @GetMapping("/{assessmentId}/export/csv")
    public ResponseEntity<byte[]> exportAssessmentCsv(@PathVariable Long assessmentId) {
        AssessmentSummaryResponse summary = reportService.buildSummary(assessmentId);
        byte[] csvBytes = csvExportService.exportFindingsCsv(summary);
        return buildCsvDownloadResponse(csvBytes, "websec-assessment-" + assessmentId + "-findings.csv");
    }

    @GetMapping("/{assessmentId}/export/summary/csv")
    public ResponseEntity<byte[]> exportAssessmentSummaryCsv(@PathVariable Long assessmentId) {
        AssessmentSummaryResponse summary = reportService.buildSummary(assessmentId);
        byte[] csvBytes = csvExportService.exportSummaryCsv(summary);
        return buildCsvDownloadResponse(csvBytes, "websec-assessment-" + assessmentId + "-summary.csv");
    }

    private ResponseEntity<byte[]> buildCsvDownloadResponse(byte[] csvBytes, String filename) {
        ContentDisposition disposition = ContentDisposition.attachment()
                .filename(filename, StandardCharsets.UTF_8)
                .build();

        return ResponseEntity.ok()
                .header(HttpHeaders.CONTENT_DISPOSITION, disposition.toString())
                .header("X-Content-Type-Options", "nosniff")
                .contentType(new MediaType("text", "csv", StandardCharsets.UTF_8))
                .contentLength(csvBytes.length)
                .body(csvBytes);
    }
}
