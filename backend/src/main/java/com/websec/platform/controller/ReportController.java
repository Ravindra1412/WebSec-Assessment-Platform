package com.websec.platform.controller;

import com.websec.platform.dto.ReportResponse;
import com.websec.platform.service.ReportService;
import org.springframework.core.io.Resource;
import org.springframework.http.ContentDisposition;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.multipart.MultipartFile;

import java.nio.charset.StandardCharsets;
import java.util.List;

/**
 * REST endpoints for secure report upload, metadata retrieval, download, and deletion.
 * Does not parse vulnerability findings or execute security tools.
 */
@RestController
@RequestMapping("/api")
public class ReportController {

    private final ReportService reportService;

    public ReportController(ReportService reportService) {
        this.reportService = reportService;
    }

    @PostMapping(value = "/assessments/{assessmentId}/reports", consumes = MediaType.MULTIPART_FORM_DATA_VALUE)
    public ResponseEntity<ReportResponse> uploadReport(
            @PathVariable Long assessmentId,
            @RequestParam("file") MultipartFile file
    ) {
        ReportResponse created = reportService.uploadReport(assessmentId, file);
        return ResponseEntity.status(HttpStatus.CREATED).body(created);
    }

    @GetMapping("/assessments/{assessmentId}/reports")
    public ResponseEntity<List<ReportResponse>> listReportsForAssessment(@PathVariable Long assessmentId) {
        return ResponseEntity.ok(reportService.getReportsForAssessment(assessmentId));
    }

    @GetMapping("/reports/{reportId}")
    public ResponseEntity<ReportResponse> getReportMetadata(@PathVariable Long reportId) {
        return ResponseEntity.ok(reportService.getReportMetadata(reportId));
    }

    @GetMapping("/reports/{reportId}/download")
    public ResponseEntity<Resource> downloadReport(@PathVariable Long reportId) {
        ReportService.ReportDownload download = reportService.loadReportForDownload(reportId);
        ReportResponse metadata = download.metadata();

        ContentDisposition disposition = ContentDisposition.attachment()
                .filename(metadata.originalFilename(), StandardCharsets.UTF_8)
                .build();

        return ResponseEntity.ok()
                .header(HttpHeaders.CONTENT_DISPOSITION, disposition.toString())
                .header("X-Content-Type-Options", "nosniff")
                .contentType(MediaType.parseMediaType(metadata.contentType()))
                .contentLength(metadata.fileSize())
                .body(download.resource());
    }

    @DeleteMapping("/reports/{reportId}")
    public ResponseEntity<Void> deleteReport(@PathVariable Long reportId) {
        reportService.deleteReport(reportId);
        return ResponseEntity.noContent().build();
    }
}
