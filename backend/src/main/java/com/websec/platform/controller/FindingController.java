package com.websec.platform.controller;

import com.websec.platform.dto.FindingRequest;
import com.websec.platform.dto.FindingResponse;
import com.websec.platform.dto.FindingStatusUpdateRequest;
import com.websec.platform.dto.FindingUpdateRequest;
import com.websec.platform.entity.FindingSeverity;
import com.websec.platform.entity.FindingSourceType;
import com.websec.platform.entity.FindingStatus;
import com.websec.platform.service.FindingService;
import jakarta.validation.Valid;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PatchMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import java.util.List;

/**
 * REST endpoints for Vulnerability Findings Management.
 */
@RestController
@RequestMapping("/api")
public class FindingController {

    private final FindingService findingService;

    public FindingController(FindingService findingService) {
        this.findingService = findingService;
    }

    @GetMapping("/findings")
    public ResponseEntity<List<FindingResponse>> getFindings(
            @RequestParam(required = false) Long assessmentId,
            @RequestParam(required = false) Long reportId,
            @RequestParam(required = false) String severity,
            @RequestParam(required = false) String status,
            @RequestParam(required = false) String sourceType,
            @RequestParam(required = false) String category,
            @RequestParam(required = false) String search
    ) {
        FindingSeverity parsedSeverity = FindingSeverity.fromValue(severity);
        FindingStatus parsedStatus = FindingStatus.fromValue(status);
        FindingSourceType parsedSourceType = FindingSourceType.fromValue(sourceType);
        return ResponseEntity.ok(findingService.getFindings(
                assessmentId,
                reportId,
                parsedSeverity,
                parsedStatus,
                parsedSourceType,
                category,
                search
        ));
    }

    @GetMapping("/findings/{id}")
    public ResponseEntity<FindingResponse> getFindingById(@PathVariable Long id) {
        return ResponseEntity.ok(findingService.getFindingById(id));
    }

    @GetMapping("/assessments/{assessmentId}/findings")
    public ResponseEntity<List<FindingResponse>> getFindingsForAssessment(@PathVariable Long assessmentId) {
        return ResponseEntity.ok(findingService.getFindingsForAssessment(assessmentId));
    }

    @GetMapping("/reports/{reportId}/findings")
    public ResponseEntity<List<FindingResponse>> getFindingsForReport(@PathVariable Long reportId) {
        return ResponseEntity.ok(findingService.getFindingsForReport(reportId));
    }

    @PostMapping("/findings")
    public ResponseEntity<FindingResponse> createManualFinding(@Valid @RequestBody FindingRequest request) {
        FindingResponse created = findingService.createManualFinding(request);
        return ResponseEntity.status(HttpStatus.CREATED).body(created);
    }

    @PutMapping("/findings/{id}")
    public ResponseEntity<FindingResponse> updateFinding(
            @PathVariable Long id,
            @Valid @RequestBody FindingUpdateRequest request
    ) {
        return ResponseEntity.ok(findingService.updateFinding(id, request));
    }

    @PatchMapping("/findings/{id}/status")
    public ResponseEntity<FindingResponse> updateFindingStatus(
            @PathVariable Long id,
            @Valid @RequestBody FindingStatusUpdateRequest request
    ) {
        return ResponseEntity.ok(findingService.updateFindingStatus(id, request));
    }

    @DeleteMapping("/findings/{id}")
    public ResponseEntity<Void> deleteFinding(@PathVariable Long id) {
        findingService.deleteFinding(id);
        return ResponseEntity.noContent().build();
    }
}
