package com.websec.platform.controller;

import com.websec.platform.dto.AssessmentRequest;
import com.websec.platform.dto.AssessmentResponse;
import com.websec.platform.dto.AssessmentUpdateRequest;
import com.websec.platform.entity.AssessmentStatus;
import com.websec.platform.entity.AssessmentTool;
import com.websec.platform.service.AssessmentService;
import jakarta.validation.Valid;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import java.util.List;

/**
 * REST API endpoints for Assessment Management.
 * Phase 4.1 manages database records only and does not trigger scans or imports.
 */
@RestController
@RequestMapping("/api/assessments")
public class AssessmentController {

    private final AssessmentService assessmentService;

    public AssessmentController(AssessmentService assessmentService) {
        this.assessmentService = assessmentService;
    }

    @GetMapping
    public ResponseEntity<List<AssessmentResponse>> getAllAssessments(
            @RequestParam(required = false) Long targetId,
            @RequestParam(required = false) String tool,
            @RequestParam(required = false) String status
    ) {
        AssessmentTool parsedTool = AssessmentTool.fromValue(tool);
        AssessmentStatus parsedStatus = AssessmentStatus.fromValue(status);
        return ResponseEntity.ok(assessmentService.getAssessments(targetId, parsedTool, parsedStatus));
    }

    @GetMapping("/{id}")
    public ResponseEntity<AssessmentResponse> getAssessmentById(@PathVariable Long id) {
        return ResponseEntity.ok(assessmentService.getAssessmentById(id));
    }

    @PostMapping
    public ResponseEntity<AssessmentResponse> createAssessment(@Valid @RequestBody AssessmentRequest request) {
        AssessmentResponse created = assessmentService.createAssessment(request);
        return ResponseEntity.status(HttpStatus.CREATED).body(created);
    }

    @PutMapping("/{id}")
    public ResponseEntity<AssessmentResponse> updateAssessment(
            @PathVariable Long id,
            @Valid @RequestBody AssessmentUpdateRequest request
    ) {
        return ResponseEntity.ok(assessmentService.updateAssessment(id, request));
    }

    @DeleteMapping("/{id}")
    public ResponseEntity<Void> deleteAssessment(@PathVariable Long id) {
        assessmentService.deleteAssessment(id);
        return ResponseEntity.noContent().build();
    }
}
