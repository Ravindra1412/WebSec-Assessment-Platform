package com.websec.platform.service;

import com.websec.platform.dto.AssessmentRequest;
import com.websec.platform.dto.AssessmentResponse;
import com.websec.platform.dto.AssessmentUpdateRequest;
import com.websec.platform.entity.Assessment;
import com.websec.platform.entity.AssessmentStatus;
import com.websec.platform.entity.AssessmentTool;
import com.websec.platform.entity.Target;
import com.websec.platform.exception.AssessmentInUseException;
import com.websec.platform.exception.AssessmentNotFoundException;
import com.websec.platform.exception.TargetAuthorizationException;
import com.websec.platform.exception.TargetNotFoundException;
import com.websec.platform.repository.AssessmentExecutionRepository;
import com.websec.platform.repository.AssessmentRepository;
import com.websec.platform.repository.FindingRepository;
import com.websec.platform.repository.ReportRepository;
import com.websec.platform.repository.TargetRepository;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.util.List;

/**
 * Business logic for managing assessment records.
 * Phase 4.1 creates database records only and never launches security tools or contacts targets.
 */
@Service
public class AssessmentService {

    private final AssessmentRepository assessmentRepository;
    private final TargetRepository targetRepository;
    private final ReportRepository reportRepository;
    private final FindingRepository findingRepository;
    private final AssessmentExecutionRepository executionRepository;

    public AssessmentService(
            AssessmentRepository assessmentRepository,
            TargetRepository targetRepository,
            ReportRepository reportRepository,
            FindingRepository findingRepository,
            AssessmentExecutionRepository executionRepository
    ) {
        this.assessmentRepository = assessmentRepository;
        this.targetRepository = targetRepository;
        this.reportRepository = reportRepository;
        this.findingRepository = findingRepository;
        this.executionRepository = executionRepository;
    }

    @Transactional(readOnly = true)
    public List<AssessmentResponse> getAssessments(Long targetId, AssessmentTool tool, AssessmentStatus status) {
        return assessmentRepository.findFiltered(targetId, tool, status).stream()
                .map(AssessmentResponse::fromEntity)
                .toList();
    }

    @Transactional(readOnly = true)
    public AssessmentResponse getAssessmentById(Long id) {
        Assessment assessment = assessmentRepository.findWithTargetById(id)
                .orElseThrow(() -> new AssessmentNotFoundException(id));
        return AssessmentResponse.fromEntity(assessment);
    }

    @Transactional
    public AssessmentResponse createAssessment(AssessmentRequest request) {
        Target target = targetRepository.findById(request.targetId())
                .orElseThrow(() -> new TargetNotFoundException(request.targetId()));

        if (!Boolean.TRUE.equals(target.getAuthorizationConfirmed())) {
            throw new TargetAuthorizationException(
                    "Target '" + target.getTargetName()
                            + "' does not have an authorization confirmation declaration. "
                            + "Confirm target authorization before creating an assessment.");
        }

        if (!Boolean.TRUE.equals(request.authorizationConfirmed())) {
            throw new TargetAuthorizationException(
                    "Explicit authorization confirmation is required before creating an assessment.");
        }

        Assessment assessment = new Assessment();
        assessment.setAssessmentName(request.assessmentName().trim());
        assessment.setTarget(target);
        assessment.setAssessmentTool(request.assessmentTool());
        assessment.setAssessmentMode(request.assessmentMode());
        // Always initialize new assessments as PENDING; never execute tools in Phase 4.1.
        assessment.setStatus(AssessmentStatus.PENDING);
        assessment.setAuthorizationConfirmed(Boolean.TRUE);
        assessment.setDescription(normalizeNotes(request.description()));

        Assessment saved = assessmentRepository.save(assessment);
        return AssessmentResponse.fromEntity(saved);
    }

    @Transactional
    public AssessmentResponse updateAssessment(Long id, AssessmentUpdateRequest request) {
        Assessment existing = assessmentRepository.findWithTargetById(id)
                .orElseThrow(() -> new AssessmentNotFoundException(id));

        // Only permitted metadata (name and description) can be updated through this endpoint.
        existing.setAssessmentName(request.assessmentName().trim());
        existing.setDescription(normalizeNotes(request.description()));

        Assessment updated = assessmentRepository.save(existing);
        return AssessmentResponse.fromEntity(updated);
    }

    @Transactional
    public void deleteAssessment(Long id) {
        Assessment existing = assessmentRepository.findById(id)
                .orElseThrow(() -> new AssessmentNotFoundException(id));
        if (reportRepository.existsByAssessmentId(id)
                || findingRepository.existsByAssessmentId(id)
                || executionRepository.existsByAssessmentId(id)) {
            throw new AssessmentInUseException(id);
        }
        assessmentRepository.delete(existing);
    }

    private String normalizeNotes(String value) {
        return (value == null || value.isBlank()) ? null : value.trim();
    }
}
