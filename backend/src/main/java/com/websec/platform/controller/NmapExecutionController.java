package com.websec.platform.controller;

import com.websec.platform.dto.NmapExecutionRequest;
import com.websec.platform.dto.NmapExecutionResponse;
import com.websec.platform.dto.NmapStatusResponse;
import com.websec.platform.service.NmapExecutionService;
import jakarta.validation.Valid;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.List;

/**
 * REST endpoints for checking Nmap availability and launching or monitoring controlled Local Lab scans.
 */
@RestController
@RequestMapping("/api")
public class NmapExecutionController {

    private final NmapExecutionService executionService;

    public NmapExecutionController(NmapExecutionService executionService) {
        this.executionService = executionService;
    }

    @GetMapping("/tools/nmap/status")
    public ResponseEntity<NmapStatusResponse> getNmapStatus() {
        return ResponseEntity.ok(executionService.getNmapStatus());
    }

    @PostMapping("/assessments/{assessmentId}/nmap-executions")
    public ResponseEntity<NmapExecutionResponse> startExecution(
            @PathVariable Long assessmentId,
            @Valid @RequestBody NmapExecutionRequest request
    ) {
        NmapExecutionResponse response = executionService.startNmapExecution(assessmentId, request);
        return ResponseEntity.status(HttpStatus.ACCEPTED).body(response);
    }

    @GetMapping("/assessments/{assessmentId}/nmap-executions")
    public ResponseEntity<List<NmapExecutionResponse>> listExecutions(@PathVariable Long assessmentId) {
        return ResponseEntity.ok(executionService.getExecutionsForAssessment(assessmentId));
    }

    @GetMapping("/nmap-executions/{executionId}")
    public ResponseEntity<NmapExecutionResponse> getExecution(@PathVariable Long executionId) {
        return ResponseEntity.ok(executionService.getExecutionById(executionId));
    }

    @PostMapping("/nmap-executions/{executionId}/cancel")
    public ResponseEntity<NmapExecutionResponse> cancelExecution(@PathVariable Long executionId) {
        return ResponseEntity.ok(executionService.cancelExecution(executionId));
    }
}
