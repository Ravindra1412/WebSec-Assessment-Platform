package com.websec.platform.controller;

import com.websec.platform.dto.TargetRequest;
import com.websec.platform.dto.TargetResponse;
import com.websec.platform.service.TargetService;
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
import org.springframework.web.bind.annotation.RestController;

import java.util.List;

/**
 * REST API endpoints for Target Management CRUD operations.
 */
@RestController
@RequestMapping("/api/targets")
public class TargetController {

    private final TargetService targetService;

    public TargetController(TargetService targetService) {
        this.targetService = targetService;
    }

    @GetMapping
    public ResponseEntity<List<TargetResponse>> getAllTargets() {
        return ResponseEntity.ok(targetService.getAllTargets());
    }

    @GetMapping("/{id}")
    public ResponseEntity<TargetResponse> getTargetById(@PathVariable Long id) {
        return ResponseEntity.ok(targetService.getTargetById(id));
    }

    @PostMapping
    public ResponseEntity<TargetResponse> createTarget(@Valid @RequestBody TargetRequest request) {
        TargetResponse created = targetService.createTarget(request);
        return ResponseEntity.status(HttpStatus.CREATED).body(created);
    }

    @PutMapping("/{id}")
    public ResponseEntity<TargetResponse> updateTarget(
            @PathVariable Long id,
            @Valid @RequestBody TargetRequest request
    ) {
        return ResponseEntity.ok(targetService.updateTarget(id, request));
    }

    @DeleteMapping("/{id}")
    public ResponseEntity<Void> deleteTarget(@PathVariable Long id) {
        targetService.deleteTarget(id);
        return ResponseEntity.noContent().build();
    }
}
