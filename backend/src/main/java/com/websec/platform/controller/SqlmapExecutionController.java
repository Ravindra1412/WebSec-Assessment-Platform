package com.websec.platform.controller;

import com.websec.platform.dto.SqlmapExecutionRequest;
import com.websec.platform.dto.SqlmapExecutionResponse;
import com.websec.platform.dto.SqlmapStatusResponse;
import com.websec.platform.service.SqlmapExecutionService;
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
 * REST endpoints for checking SQLmap (WSL) availability and managing controlled Local Lab executions.
 */
@RestController
@RequestMapping("/api")
public class SqlmapExecutionController {

    private final SqlmapExecutionService executionService;

    public SqlmapExecutionController(SqlmapExecutionService executionService) {
        this.executionService = executionService;
    }

    @GetMapping("/tools/sqlmap/status")
    public ResponseEntity<SqlmapStatusResponse> getSqlmapStatus() {
        return ResponseEntity.ok(executionService.getSqlmapStatus());
    }

    @PostMapping("/assessments/{assessmentId}/sqlmap-executions")
    public ResponseEntity<SqlmapExecutionResponse> startExecution(
            @PathVariable Long assessmentId,
            @Valid @RequestBody SqlmapExecutionRequest request
    ) {
        SqlmapExecutionResponse response = executionService.startSqlmapExecution(assessmentId, request);
        return ResponseEntity.status(HttpStatus.ACCEPTED).body(response);
    }

    @GetMapping("/assessments/{assessmentId}/sqlmap-executions")
    public ResponseEntity<List<SqlmapExecutionResponse>> listExecutions(@PathVariable Long assessmentId) {
        return ResponseEntity.ok(executionService.getExecutionsForAssessment(assessmentId));
    }

    @GetMapping("/sqlmap-executions/{executionId}")
    public ResponseEntity<SqlmapExecutionResponse> getExecution(@PathVariable Long executionId) {
        return ResponseEntity.ok(executionService.getExecutionById(executionId));
    }

    @PostMapping("/sqlmap-executions/{executionId}/cancel")
    public ResponseEntity<SqlmapExecutionResponse> cancelExecution(@PathVariable Long executionId) {
        return ResponseEntity.ok(executionService.cancelExecution(executionId));
    }
}
