package com.websec.platform.service;

import com.websec.platform.dto.TargetRequest;
import com.websec.platform.dto.TargetResponse;
import com.websec.platform.entity.Target;
import com.websec.platform.exception.DuplicateTargetException;
import com.websec.platform.exception.TargetInUseException;
import com.websec.platform.exception.TargetNotFoundException;
import com.websec.platform.repository.AssessmentRepository;
import com.websec.platform.repository.TargetRepository;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.util.List;

/**
 * Business logic for registering, viewing, updating, and deleting authorized targets.
 * Never makes outbound network calls or executes security tools against registered URLs.
 */
@Service
public class TargetService {

    private final TargetRepository targetRepository;
    private final AssessmentRepository assessmentRepository;

    public TargetService(TargetRepository targetRepository, AssessmentRepository assessmentRepository) {
        this.targetRepository = targetRepository;
        this.assessmentRepository = assessmentRepository;
    }

    @Transactional(readOnly = true)
    public List<TargetResponse> getAllTargets() {
        return targetRepository.findAllByOrderByCreatedAtDesc().stream()
                .map(TargetResponse::fromEntity)
                .toList();
    }

    @Transactional(readOnly = true)
    public TargetResponse getTargetById(Long id) {
        return TargetResponse.fromEntity(findTargetOrThrow(id));
    }

    @Transactional
    public TargetResponse createTarget(TargetRequest request) {
        String normalizedUrl = normalizeUrl(request.targetUrl());
        if (targetRepository.existsByTargetUrlIgnoreCase(normalizedUrl)) {
            throw new DuplicateTargetException(normalizedUrl);
        }

        Target target = new Target();
        applyRequest(target, request, normalizedUrl);
        Target saved = targetRepository.save(target);
        return TargetResponse.fromEntity(saved);
    }

    @Transactional
    public TargetResponse updateTarget(Long id, TargetRequest request) {
        Target existing = findTargetOrThrow(id);
        String normalizedUrl = normalizeUrl(request.targetUrl());

        if (targetRepository.existsByTargetUrlIgnoreCaseAndIdNot(normalizedUrl, id)) {
            throw new DuplicateTargetException(normalizedUrl);
        }

        applyRequest(existing, request, normalizedUrl);
        Target updated = targetRepository.save(existing);
        return TargetResponse.fromEntity(updated);
    }

    @Transactional
    public void deleteTarget(Long id) {
        Target existing = findTargetOrThrow(id);
        if (assessmentRepository.existsByTargetId(id)) {
            throw new TargetInUseException(id);
        }
        targetRepository.delete(existing);
    }

    private Target findTargetOrThrow(Long id) {
        return targetRepository.findById(id)
                .orElseThrow(() -> new TargetNotFoundException(id));
    }

    private void applyRequest(Target target, TargetRequest request, String normalizedUrl) {
        target.setTargetName(request.targetName().trim());
        target.setTargetUrl(normalizedUrl);
        target.setEnvironmentType(request.environmentType());
        target.setAuthorizationConfirmed(request.authorizationConfirmed());

        String notes = request.authorizationNotes();
        target.setAuthorizationNotes((notes == null || notes.isBlank()) ? null : notes.trim());
    }

    private String normalizeUrl(String rawUrl) {
        String trimmed = rawUrl.trim();
        while (trimmed.endsWith("/") && trimmed.length() > "https://".length()) {
            trimmed = trimmed.substring(0, trimmed.length() - 1);
        }
        return trimmed;
    }
}
