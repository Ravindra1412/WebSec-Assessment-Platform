package com.websec.platform.service;

import com.websec.platform.dto.FindingRequest;
import com.websec.platform.dto.FindingResponse;
import com.websec.platform.dto.FindingStatusUpdateRequest;
import com.websec.platform.dto.FindingUpdateRequest;
import com.websec.platform.entity.Assessment;
import com.websec.platform.entity.Finding;
import com.websec.platform.entity.FindingSeverity;
import com.websec.platform.entity.FindingSourceType;
import com.websec.platform.entity.FindingStatus;
import com.websec.platform.entity.Report;
import com.websec.platform.exception.AssessmentNotFoundException;
import com.websec.platform.exception.FindingNotFoundException;
import com.websec.platform.exception.InvalidFindingReferenceException;
import com.websec.platform.exception.ReportNotFoundException;
import com.websec.platform.repository.AssessmentRepository;
import com.websec.platform.repository.FindingRepository;
import com.websec.platform.repository.ReportRepository;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.util.List;
import java.util.Locale;

/**
 * Business logic for creating, filtering, updating, triaging, and deleting vulnerability findings.
 */
@Service
public class FindingService {

    private final FindingRepository findingRepository;
    private final AssessmentRepository assessmentRepository;
    private final ReportRepository reportRepository;

    public FindingService(
            FindingRepository findingRepository,
            AssessmentRepository assessmentRepository,
            ReportRepository reportRepository
    ) {
        this.findingRepository = findingRepository;
        this.assessmentRepository = assessmentRepository;
        this.reportRepository = reportRepository;
    }

    @Transactional(readOnly = true)
    public List<FindingResponse> getFindings(
            Long assessmentId,
            Long reportId,
            FindingSeverity severity,
            FindingStatus status,
            FindingSourceType sourceType,
            String category,
            String search
    ) {
        String normalizedCategory = normalizeBlank(category);
        String normalizedSearch = normalizeBlank(search);
        return findingRepository.findFiltered(
                        assessmentId,
                        reportId,
                        severity,
                        status,
                        sourceType,
                        normalizedCategory,
                        normalizedSearch
                ).stream()
                .map(FindingResponse::fromEntity)
                .toList();
    }

    @Transactional(readOnly = true)
    public List<FindingResponse> getFindingsForAssessment(Long assessmentId) {
        if (!assessmentRepository.existsById(assessmentId)) {
            throw new AssessmentNotFoundException(assessmentId);
        }
        return getFindings(assessmentId, null, null, null, null, null, null);
    }

    @Transactional(readOnly = true)
    public List<FindingResponse> getFindingsForReport(Long reportId) {
        if (!reportRepository.existsById(reportId)) {
            throw new ReportNotFoundException(reportId);
        }
        return getFindings(null, reportId, null, null, null, null, null);
    }

    @Transactional(readOnly = true)
    public FindingResponse getFindingById(Long id) {
        Finding finding = findingRepository.findWithRelationsById(id)
                .orElseThrow(() -> new FindingNotFoundException(id));
        return FindingResponse.fromEntity(finding);
    }

    @Transactional
    public FindingResponse createManualFinding(FindingRequest request) {
        Assessment assessment = assessmentRepository.findById(request.assessmentId())
                .orElseThrow(() -> new AssessmentNotFoundException(request.assessmentId()));

        Report report = null;
        if (request.reportId() != null) {
            report = reportRepository.findById(request.reportId())
                    .orElseThrow(() -> new ReportNotFoundException(request.reportId()));
            if (!report.getAssessment().getId().equals(assessment.getId())) {
                throw new InvalidFindingReferenceException(
                        "Report ID " + report.getId() + " does not belong to assessment ID " + assessment.getId() + ".");
            }
        }

        String title = request.title().trim();
        String description = request.description().trim();
        String category = normalizeBlank(request.category());
        String affectedAsset = normalizeBlank(request.affectedAsset());
        String evidence = normalizeBlank(request.evidence());
        String recommendation = normalizeBlank(request.recommendation());
        String cveId = normalizeCve(request.cveId());

        String fingerprint = FingerprintUtils.computeManualFingerprint(category, title, affectedAsset, evidence);
        boolean duplicate = report != null
                ? findingRepository.existsByAssessmentIdAndReportIdAndFingerprint(assessment.getId(), report.getId(), fingerprint)
                : findingRepository.existsByAssessmentIdAndReportIsNullAndFingerprint(assessment.getId(), fingerprint);
        if (duplicate) {
            throw new InvalidFindingReferenceException(
                    "A matching manual finding already exists for this assessment"
                            + (report != null ? " and report." : "."));
        }

        Finding finding = new Finding();
        finding.setAssessment(assessment);
        finding.setReport(report);
        finding.setTitle(title);
        finding.setDescription(description);
        finding.setSeverity(request.severity());
        finding.setCategory(category);
        finding.setAffectedAsset(affectedAsset);
        finding.setEvidence(evidence);
        finding.setRecommendation(recommendation);
        finding.setCveId(cveId);
        finding.setSourceType(FindingSourceType.MANUAL);
        finding.setFingerprint(fingerprint);
        finding.setStatus(request.status() != null ? request.status() : FindingStatus.OPEN);

        Finding saved = findingRepository.save(finding);
        return FindingResponse.fromEntity(saved);
    }

    @Transactional
    public FindingResponse updateFinding(Long id, FindingUpdateRequest request) {
        Finding existing = findingRepository.findWithRelationsById(id)
                .orElseThrow(() -> new FindingNotFoundException(id));

        // Permitted metadata fields only; assessment, report, and sourceType stay immutable.
        existing.setTitle(request.title().trim());
        existing.setSeverity(request.severity());
        existing.setDescription(request.description().trim());
        existing.setCategory(normalizeBlank(request.category()));
        existing.setAffectedAsset(normalizeBlank(request.affectedAsset()));
        existing.setEvidence(normalizeBlank(request.evidence()));
        existing.setRecommendation(normalizeBlank(request.recommendation()));
        existing.setCveId(normalizeCve(request.cveId()));
        if (request.status() != null) {
            existing.setStatus(request.status());
        }

        Finding updated = findingRepository.save(existing);
        return FindingResponse.fromEntity(updated);
    }

    @Transactional
    public FindingResponse updateFindingStatus(Long id, FindingStatusUpdateRequest request) {
        Finding existing = findingRepository.findWithRelationsById(id)
                .orElseThrow(() -> new FindingNotFoundException(id));

        existing.setStatus(request.status());
        Finding updated = findingRepository.save(existing);
        return FindingResponse.fromEntity(updated);
    }

    @Transactional
    public void deleteFinding(Long id) {
        Finding existing = findingRepository.findById(id)
                .orElseThrow(() -> new FindingNotFoundException(id));
        findingRepository.delete(existing);
    }

    private String normalizeBlank(String value) {
        if (value == null || value.isBlank()) {
            return null;
        }
        return value.trim();
    }

    private String normalizeCve(String rawCve) {
        String normalized = normalizeBlank(rawCve);
        return normalized == null ? null : normalized.toUpperCase(Locale.ROOT);
    }
}
